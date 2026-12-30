// SPDX-License-Identifier: GPL-2.0-only
#include "layeredfs_controller.hpp"

#include <cstdio>
#include <new>
#include <switch/arm/counter.h>
#include "config.hpp"
#include "layeredfs_install_plan.hpp"
#include "layeredfs_snapshot.hpp"
#include "layeredfs_view_prep.hpp"
#include "layeredfs_program_context.hpp"
#include "../../common/plugin_folder.hpp"
#include "../../common/result.hpp"
#include "../../common/ro_dmnt.h"
#include "../../layeredfs/program_id.hpp"
#include "../../layeredfs/storage_bindings.hpp"
#include "../../common/sd_writer.hpp"
#include "layeredfs_heap_channel.hpp"

namespace {

/// How long preparing one title's view may take. Checked between stages;
/// past it, the game starts without its view.
constexpr u64 OverlayPreparationBudgetNs = 10000000000ull;
/// How long a launch may stay held before the launch watchdog starts the
/// game without its view. Longer than the preparation budget, which is only
/// checked between stages, so that it catches a stage that blocks.
constexpr u64 LaunchHoldLimitNs = 15000000000ull;
/// Its existence switches LayeredFS off at the next start of HEN.
/// HEN's account of LayeredFS for the user, rewritten when the state changes.
constexpr char LayeredFsStatusPath[] = "/kaihen/layeredfs/status.txt";
constexpr Result FsPathNotFound = MAKERESULT(2, 1); // FS: path not found
constexpr u64 OverlayExitPollNs = 250000000ull;
constexpr u32 ReloadRetireAttempts = 5;
constexpr u64 ReloadRetryNs = 100000000ull;
constexpr Result ProcessNotFound = MAKERESULT(15, 1);
constexpr Result OverlayRetireBusy =
    MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

enum OverlayStage : u32 {
    OverlayStage_None,
    OverlayStage_Scan,
    OverlayStage_OpenBase = 3, // Keep status values stable after removing the NCM step.
    OverlayStage_Plan,
    OverlayStage_BuildSnapshot,
    OverlayStage_Publish,
    OverlayStage_Done,
    OverlayStage_Retire,
};

struct OverlayPreparationResources {
    LayeredFsLooseCatalog* catalog = nullptr;
    FsStorage base = {};
    Service program_root = {};

    ~OverlayPreparationResources() {
        if (serviceIsActive(&base.s)) fsStorageClose(&base);
        if (serviceIsActive(&program_root)) serviceClose(&program_root);
        delete catalog;
    }
};

} // namespace

LayeredFsController::LayeredFsController(GameArm& game, SmProxy& sm_proxy)
    : game_(game), sm_proxy_(sm_proxy) {}

LayeredFsController::~LayeredFsController() {
    closeInstallation();
}

void LayeredFsController::closeInstallation() {
    delete installation_;
    installation_ = nullptr;
    if (serviceIsActive(&ro_)) serviceClose(&ro_);
}

void LayeredFsController::setFilesystemRoot(Handle fs_root) {
    fs_root_ = fs_root;
}

void LayeredFsController::setConfig(const KaihenConfig& config) {
    enabled_ = config.layeredfs_enabled;
    module_settings_ = {};
    uint32_t global_flags = 0;
    if (config.modules_attach)    global_flags |= LayeredFs::CodeFsModule_Attach;
    if (config.modules_libinject) global_flags |= LayeredFs::CodeFsModule_LibInject;
    if (config.modules_dropin)    global_flags |= LayeredFs::CodeFsModule_DropIn;
    if (config.modules_creport)   global_flags |= LayeredFs::CodeFsModule_Creport;
    module_settings_.attach = global_flags;
    static_assert(KaihenMaxGameSections <= LayeredFs::CodeFsModuleOverrideCapacity);
    for (size_t index = 0; index < config.game_count; index++) {
        const KaihenGameSettings& game = config.games[index];
        uint32_t mask = 0;
        uint32_t vals = 0;
        if (game.has_attach) {
            mask |= LayeredFs::CodeFsModule_Attach;
            if (game.attach) vals |= LayeredFs::CodeFsModule_Attach;
        }
        if (game.has_libinject) {
            mask |= LayeredFs::CodeFsModule_LibInject;
            if (game.libinject) vals |= LayeredFs::CodeFsModule_LibInject;
        }
        if (game.has_dropin) {
            mask |= LayeredFs::CodeFsModule_DropIn;
            if (game.dropin) vals |= LayeredFs::CodeFsModule_DropIn;
        }
        if (game.has_layeredfs) {
            mask |= LayeredFs::CodeFsModule_DisableLayeredFs;
            if (!game.layeredfs) vals |= LayeredFs::CodeFsModule_DisableLayeredFs;
        }
        if (!mask) continue;
        LayeredFs::CodeFsModuleOverride& entry =
            module_settings_.overrides[module_settings_.override_count++];
        entry = {game.program_id, vals, mask};
    }
}

bool LayeredFsController::isGameLayeredFsDisabled(u64 program_id) const {
    const u64 base_id = program_id & ~u64(0xfff);
    const LayeredFs::CodeFsModuleOverride* base_match = nullptr;
    for (u32 i = 0; i < module_settings_.override_count; i++) {
        const auto& entry = module_settings_.overrides[i];
        if ((entry.mask & LayeredFs::CodeFsModule_DisableLayeredFs) == 0)
            continue;
        if (entry.program_id == program_id)
            return (entry.attach & LayeredFs::CodeFsModule_DisableLayeredFs) != 0;
        if (entry.program_id == base_id && !base_match)
            base_match = &entry;
    }
    if (base_match)
        return (base_match->attach & LayeredFs::CodeFsModule_DisableLayeredFs) != 0;
    return false;
}

Result LayeredFsController::reloadConfig(const KaihenConfig& config) {
    const bool keep_enabled = enabled_;
    setConfig(config);
    enabled_ = keep_enabled;
    if (status_.phase == HenLayeredFsPhase_Ready && installation_ &&
        installation_->plan() && installation_->plan()->codefs_binding_table) {
        return publishModuleSettings(installation_->plan()->codefs_binding_table);
    }
    return 0;
}

/// Writes the [modules] settings into the resident's CodeFS binding table,
/// before forwarding starts, so that the first code mount already sees them.
Result LayeredFsController::publishModuleSettings(u64 binding_table) {
    const u64 address = binding_table +
        offsetof(LayeredFs::CodeFsBindingTable, modules);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    LayeredFsHeapChannel channel(memory.storage, memory.pointer_offset,
                                 memory.data_offset);
    R_TRY(channel.begin());
    Result result = channel.write(address, &module_settings_,
                                  sizeof(module_settings_));
    if (R_SUCCEEDED(result)) {
        LayeredFs::CodeFsModuleSettings observed = {};
        result = channel.read(address, &observed, sizeof(observed));
        if (R_SUCCEEDED(result) &&
            __builtin_memcmp(&observed, &module_settings_, sizeof(observed)))
            result = MAKERESULT(Module_Libnx, LibnxError_IoError);
    }
    const Result restore = channel.restore();
    return R_FAILED(result) ? result : restore;
}

void LayeredFsController::setModuleFolders(const HenGameModuleFolder* folders, u32 count) {
    static_assert(HEN_MAX_GAME_MODULE_FOLDERS == LayeredFs::CodeFsMaxModuleFolders);
    static_assert(sizeof(HenGameModuleFolder::path) == LayeredFs::CodeFsModuleFolderCapacity);
    module_folders_ = {};
    module_folders_.count = count;
    for (u32 index = 0; index < count; index++)
        __builtin_memcpy(module_folders_.paths[index], folders[index].path,
                         sizeof(folders[index].path));
    module_folders_changed_ = true;
    module_folders_next_ = 0;
}

/// Writes the module folders into the resident's CodeFS binding table. FS may
/// be reading them for a game that starts, so the sequence number is odd
/// meanwhile (readCodeFsModuleFolders).
Result LayeredFsController::publishModuleFolders(u64 binding_table) {
    const u64 address = binding_table +
        offsetof(LayeredFs::CodeFsBindingTable, module_folders);
    constexpr size_t Contents = offsetof(LayeredFs::CodeFsModuleFolders, count);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    LayeredFsHeapChannel channel(memory.storage, memory.pointer_offset,
                                 memory.data_offset);
    R_TRY(channel.begin());
    const u32 writing = module_folders_sequence_ | 1;
    Result result = channel.write(address, &writing, sizeof(writing));
    if (R_SUCCEEDED(result))
        result = channel.write(address + Contents, &module_folders_.count,
                               sizeof(module_folders_) - Contents);
    const u32 written = writing + 1;
    if (R_SUCCEEDED(result))
        result = channel.write(address, &written, sizeof(written));
    if (R_SUCCEEDED(result)) module_folders_sequence_ = written;
    const Result restore = channel.restore();
    if (R_FAILED(restore)) {
        // FS's own pointer is not back in place.
        status_.phase = HenLayeredFsPhase_Unsafe;
        writeStatusFile();
        return restore;
    }
    return result;
}

/// Publishes a change of the module folders once LayeredFS is Ready. While
/// game arming holds Loader, a game is starting: the change is for the next.
void LayeredFsController::stepModuleFolders() {
    constexpr u64 ModuleFoldersRetryNs = 1000000000ull;
    if (!module_folders_changed_ || status_.phase != HenLayeredFsPhase_Ready ||
        game_.holdsLoader() || armGetSystemTick() < module_folders_next_)
        return;
    if (R_SUCCEEDED(publishModuleFolders(status_.codefs_binding_table)))
        module_folders_changed_ = false;
    else
        module_folders_next_ = armGetSystemTick() + armNsToTicks(ModuleFoldersRetryNs);
}

void LayeredFsController::setServiceManager(Handle sm_session) {
    sm_session_ = sm_session;
}

bool LayeredFsController::step() {
    retireExitedOverlay();
    stepModuleFolders();
    if (status_.phase == HenLayeredFsPhase_Ready ||
        application_hook_.active()) {
        stepApplicationLaunch();
    }
    if (status_.phase == HenLayeredFsPhase_Unsafe) return false;
    if (installing()) {
        stepInstallation();
        return false;
    }
    return true;
}

bool LayeredFsController::canPause() const {
    return status_.phase != HenLayeredFsPhase_Unsafe && !installing() &&
        !application_hook_.holdingLaunch();
}

bool LayeredFsController::settled() const {
    return status_.phase == HenLayeredFsPhase_Ready ||
        status_.phase == HenLayeredFsPhase_Failed ||
        status_.phase == HenLayeredFsPhase_Unsafe ||
        status_.phase == HenLayeredFsPhase_Disabled ||
        R_FAILED(status_.result);
}

bool LayeredFsController::handoffReady() const {
    return status_.phase == HenLayeredFsPhase_Ready && installation_ &&
        installation_->handoffReady();
}

void LayeredFsController::retireViews() {
    if (!installation_ || !overlay_process_id_) return;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    for (u32 attempt = 0; attempt < ReloadRetireAttempts; attempt++) {
        if (attempt) svcSleepThread(ReloadRetryNs);
        const Result result = installation_->retireLooseSnapshots(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result)) overlay_process_id_ = 0;
        if (result != OverlayRetireBusy) return;
    }
}

Result LayeredFsController::remove(HenLayeredFsCarry* carry, bool* changed) {
    *changed = false;
    *carry = carry_;
    if (!installation_) return 0;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    const Result result = installation_->uninstall(
        memory.storage, memory.pointer_offset, memory.data_offset,
        carry, changed);
    if (*changed) {
        status_.phase = HenLayeredFsPhase_Disabled;
        status_.result = result;
        status_.disabled_reason = HenLayeredFsDisabledReason_ReloadNeedsRestart;
    }
    return result;
}

void LayeredFsController::lastBusyMask(u32* slots, u32* dirs, u32* files) const {
    if (installation_) {
        installation_->lastBusyMask(slots, dirs, files);
    } else {
        if (slots) *slots = 0;
        if (dirs) *dirs = 0;
        if (files) *files = 0;
    }
}

HenLayeredFsStatus LayeredFsController::status() const {
    return status_;
}

HenApplicationLaunchStatus LayeredFsController::launchStatus() const {
    return application_hook_.status();
}

/// Prepares a held application's view and starts the application. PM holds
/// each new application until StartProcess; the launch watchdog starts it
/// instead when this thread takes too long.
void LayeredFsController::stepApplicationLaunch() {
    application_hook_.step(false);
    if (!application_hook_.holdingLaunch()) return;
    if (launch_watchdog_.idle()) launch_watchdog_.arm(LaunchHoldLimitNs);

    // Only this launch goes without its view: the preparation already
    // recorded TimedOut when it lost publication to the watchdog, and later
    // launches are prepared as usual.
    if (launch_watchdog_.fired()) {
        application_hook_.finishStartedElsewhere(
            launch_watchdog_.firedProcess(), launch_watchdog_.firedResult());
        launch_watchdog_.disarm();
        return;
    }
    if (!application_hook_.readyToResume()) return;

    const HenApplicationLaunchStatus launch = application_hook_.status();
    launch_watchdog_.setProcess(launch.process_id);
    if (launch.process_id != last_prepared_process_) {
        last_prepared_process_ = launch.process_id;
        const Result result = prepareApplicationOverlay(launch.program_id);
        const HenApplicationLaunchStatus observed =
            application_hook_.status();
        const bool published = R_SUCCEEDED(result) &&
            observed.overlay_stage == OverlayStage_Publish;
        application_hook_.recordOverlay(
            R_SUCCEEDED(result) ? OverlayStage_Done : observed.overlay_stage,
            result, observed.overlay_files, published);
        if (published) overlay_process_id_ = launch.process_id;
        checkHealth();
    }

    // A preparation failure always resumes the native process. When the
    // watchdog started it meanwhile, the next pass ends the launch.
    if (!launch_watchdog_.claimResume()) return;
    application_hook_.step(true);
    if (application_hook_.holdingLaunch()) {
        launch_watchdog_.resumeFailed();
    } else {
        launch_watchdog_.disarm();
    }
}

bool LayeredFsController::installing() const {
    switch (status_.phase) {
    case HenLayeredFsPhase_Ready:
    case HenLayeredFsPhase_Failed:
    case HenLayeredFsPhase_Unsafe:
    case HenLayeredFsPhase_Disabled:
        return false;
    default:
        return game_.canInstallLayeredFs() &&
            R_SUCCEEDED(status_.result);
    }
}

void LayeredFsController::retireExitedOverlay() {
    if (!installation_ || !overlay_process_id_) return;
    // A launch that waits for the parked Loader keeps PM from answering.
    if (game_.holdsLoader()) return;
    if (status_.phase != HenLayeredFsPhase_Ready &&
        status_.phase != HenLayeredFsPhase_Disabled)
        return;

    const u64 now = armGetSystemTick();
    if (now < next_overlay_exit_check_) return;
    next_overlay_exit_check_ = now + armNsToTicks(OverlayExitPollNs);

    u64 program_id = 0;
    if (pmdmntGetProgramId(&program_id, overlay_process_id_) !=
        ProcessNotFound)
        return;

    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    const Result result = installation_->retireLooseSnapshots(
        memory.storage, memory.pointer_offset, memory.data_offset);
    if (R_SUCCEEDED(result)) {
        overlay_process_id_ = 0;
        retired_exits_++;
        prepareSystemAppletOverlays();
    } else if (result != OverlayRetireBusy) {
        overlay_process_id_ = 0;
        retired_exits_++;
        const HenApplicationLaunchStatus status =
            application_hook_.status();
        application_hook_.recordOverlay(
            OverlayStage_Retire, result, status.overlay_files,
            false);
    }
    checkHealth();
}

Result LayeredFsController::prepareApplicationOverlay(u64 program_id) {
    if (status_.phase != HenLayeredFsPhase_Ready ||
        !installation_ || !LayeredFs::isApplicationProgramId(program_id) ||
        isGameLayeredFsDisabled(program_id))
        return 0;

    const u64 deadline = armGetSystemTick() +
        armNsToTicks(OverlayPreparationBudgetNs);
    OverlayPreparationResources resources;
    resources.catalog = new (std::nothrow) LayeredFsLooseCatalog;
    if (!resources.catalog)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    application_hook_.recordOverlay(OverlayStage_Scan, 0, 0);
    const LayeredFs::SdTreeScanResult scan =
        installation_->scanLooseFiles(program_id, resources.catalog);
    if (scan.status != LayeredFs::SdTreeScanStatus::Success)
        return scan.fs_result ? scan.fs_result :
            MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const u32 file_count = static_cast<u32>(resources.catalog->count());
    application_hook_.recordOverlay(OverlayStage_Scan, 0, file_count);
    LayeredFs::RomfsImageLayout image = {};
    const bool has_image = installation_->describeRomfsImage(program_id,
                                                             &image);
    const bool image_replaces =
        has_image && installation_->romfsImageReplaces(program_id);
    last_folder_id_ = LayeredFs::contentsFolderId(program_id);
    last_loose_files_ = file_count;
    last_has_image_ = has_image;
    last_image_parts_ = static_cast<u32>(image.part_count);
    last_image_replaces_ = image_replaces;
    writeStatusFile();
    // A title with only a romfs.bin has no loose files but still gets a view.
    if (!file_count && !has_image) return 0;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(OverlayStage_OpenBase, 0, file_count);
    const ounce::RetainedMemoryConfig& channel = game_.memoryChannel();
    GameMemory process_memory(channel, ro_.session,
                              game_.filesystemProcessHandle());
    Result result = process_memory.begin();
    if (R_FAILED(result)) return result;
    result = openGameRomfs(process_memory, &resources.program_root,
                           &resources.base);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(OverlayStage_Plan, 0, file_count);
    LayeredFsPreparedRomfs prepared = {};
    result = planLayeredFsRomfs(&resources.base, &prepared);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(
        OverlayStage_BuildSnapshot, 0, file_count);
    LayeredFsSnapshot* snapshot = nullptr;
    result = buildLayeredFsSnapshot(
        *installation_, program_id, *resources.catalog,
        has_image ? &image : nullptr, image_replaces, prepared,
        &resources.base, installation_->nextVersionAddress(), &snapshot);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) {
        installation_->discardSnapshot(snapshot);
        return KERNELRESULT(TimedOut);
    }

    if (!launch_watchdog_.claimPublication()) {
        installation_->discardSnapshot(snapshot);
        return KERNELRESULT(TimedOut);
    }
    application_hook_.recordOverlay(
        OverlayStage_Publish, 0, static_cast<u32>(snapshot->input_count));
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    return installation_->publishLooseSnapshot(
        memory.storage, memory.pointer_offset, memory.data_offset,
        &resources.base, snapshot);
}

void LayeredFsController::prepareSystemAppletOverlays() {
    if (status_.phase != HenLayeredFsPhase_Ready || !installation_) return;
    // On-demand library applets that launch after HEN and mount their own RomFS.
    constexpr u64 AppletIds[] = {
        0x040000000000100eull, // Setting
        0x040000000000100dull, // Album
        0x0400000000001013ull, // MyPage
    };
    for (const u64 program_id : AppletIds) {
        (void)prepareSystemAppletOverlay(program_id);
    }
}

Result LayeredFsController::prepareSystemAppletOverlay(u64 program_id) {
    if (status_.phase != HenLayeredFsPhase_Ready ||
        !installation_ || !LayeredFs::isSystemProgramId(program_id))
        return 0;

    OverlayPreparationResources resources;
    resources.catalog = new (std::nothrow) LayeredFsLooseCatalog;
    if (!resources.catalog)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    const LayeredFs::SdTreeScanResult scan =
        installation_->scanLooseFiles(program_id, resources.catalog);
    if (scan.status != LayeredFs::SdTreeScanStatus::Success) {
        if (program_id == 0x040000000000100eull) {
            last_applet_id_ = program_id;
            last_applet_stage_ = "scan";
            last_applet_result_ = scan.fs_result ? scan.fs_result :
                static_cast<Result>(scan.status);
            last_applet_files_ = 0;
        }
        return 0;
    }
    const u32 file_count = static_cast<u32>(resources.catalog->count());
    LayeredFs::RomfsImageLayout image = {};
    const bool has_image = installation_->describeRomfsImage(program_id,
                                                             &image);
    const bool image_replaces =
        has_image && installation_->romfsImageReplaces(program_id);
    if (!file_count && !has_image) {
        if (program_id == 0x040000000000100eull) {
            last_applet_id_ = program_id;
            last_applet_stage_ = "empty";
            last_applet_result_ = 0;
            last_applet_files_ = 0;
        }
        return 0;
    }

    last_applet_id_ = program_id;
    last_applet_files_ = file_count;
    last_applet_stage_ = "ncm_open";
    Handle ncm_handle = INVALID_HANDLE;
    Result result = sm_proxy_.openService("ncm", &ncm_handle);
    if (R_FAILED(result)) { last_applet_result_ = result; return result; }
    Service ncm = {};
    serviceCreate(&ncm, ncm_handle);

    const u8 sys_storage_id = static_cast<u8>(NcmStorageId_BuiltInSystem);
    NcmContentMetaDatabase db = {};
    NcmContentStorage cs = {};
    char content_path[FS_MAX_PATH] = {};
    u8 content_attr = 0;
    bool found_program = false;

    last_applet_stage_ = "ncm_db";
    result = serviceDispatchIn(&ncm, 5, sys_storage_id,
        .out_num_objects = 1, .out_objects = &db.s);
    if (R_SUCCEEDED(result)) {
        last_applet_stage_ = "ncm_cs";
        result = serviceDispatchIn(&ncm, 4, sys_storage_id,
            .out_num_objects = 1, .out_objects = &cs.s);
    }
    if (R_SUCCEEDED(result)) {
        last_applet_stage_ = "ncm_key";
        NcmContentMetaKey meta_key = {};
        result = ncmContentMetaDatabaseGetLatestContentMetaKey(
            &db, &meta_key, program_id);
        if (R_SUCCEEDED(result)) {
            last_applet_stage_ = "ncm_info";
            NcmContentInfo infos[16] = {};
            s32 info_count = 0;
            result = ncmContentMetaDatabaseListContentInfo(
                &db, &info_count, infos, 16, &meta_key, 0);
            if (R_SUCCEEDED(result)) {
                for (s32 i = 0; i < info_count; i++) {
                    if (infos[i].content_type == NcmContentType_Program &&
                        infos[i].id_offset == 0) {
                        last_applet_stage_ = "ncm_path";
                        result = ncmContentStorageGetPath(
                            &cs, content_path, sizeof(content_path),
                            &infos[i].content_id);
                        content_attr = infos[i].attr & 15;
                        found_program = R_SUCCEEDED(result);
                        break;
                    }
                }
                if (!found_program && R_SUCCEEDED(result))
                    result = MAKERESULT(Module_Libnx, LibnxError_NotFound);
            }
        }
    }
    if (serviceIsActive(&cs.s)) ncmContentStorageClose(&cs);
    if (serviceIsActive(&db.s)) ncmContentMetaDatabaseClose(&db);
    serviceClose(&ncm);
    if (R_FAILED(result)) { last_applet_result_ = result; return result; }

    // FS command 206 on fs_root_ (same read-only RomFS open as layeredfs_trigger.cpp)
    last_applet_stage_ = "open206";
    Service fs_svc = {};
    serviceCreate(&fs_svc, fs_root_);
    fs_svc.own_handle = false;
    const struct {
        u8 attributes;
        u8 padding[3];
        u32 filesystem_type;
    } open_in = {content_attr, {}, 1};
    result = serviceDispatchIn(&fs_svc, 206, open_in,
        .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
        .buffers = {{content_path, FS_MAX_PATH}},
        .out_num_objects = 1,
        .out_objects = &resources.base.s);
    if (R_FAILED(result)) { last_applet_result_ = result; return result; }

    last_applet_stage_ = "plan";
    LayeredFsPreparedRomfs prepared = {};
    result = planLayeredFsRomfs(&resources.base, &prepared);
    if (R_FAILED(result)) { last_applet_result_ = result; return result; }

    last_applet_stage_ = "build";
    LayeredFsSnapshot* snapshot = nullptr;
    result = buildLayeredFsSnapshot(
        *installation_, program_id, *resources.catalog,
        has_image ? &image : nullptr, image_replaces, prepared,
        &resources.base, installation_->nextVersionAddress(), &snapshot);
    if (R_FAILED(result)) { last_applet_result_ = result; return result; }

    last_applet_stage_ = "publish";
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    result = installation_->publishLooseSnapshot(
        memory.storage, memory.pointer_offset, memory.data_offset,
        &resources.base, snapshot);
    last_applet_result_ = result;
    if (R_SUCCEEDED(result)) last_applet_stage_ = "ok";
    return result;
}

/// Opens the held game's RomFS as FS gives it to the game, with its update
/// applied. Each route gets a fresh clone of the FS root, since a clone
/// becomes a domain for the identity swap.
Result LayeredFsController::openGameRomfs(GameMemory& memory,
                                          Service* program_root,
                                          FsStorage* storage) {
    constexpr LayeredFsGameRomfsRoute routes[] = {
        LayeredFsGameRomfsRoute::ProgramIndexZero,
        LayeredFsGameRomfsRoute::CurrentProcess,
    };
    Result result = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    for (const LayeredFsGameRomfsRoute route : routes) {
        if (serviceIsActive(program_root)) serviceClose(program_root);
        Handle clone = INVALID_HANDLE;
        result = cmifCloneCurrentObject(fs_root_, &clone);
        if (R_FAILED(result)) return result;
        serviceCreate(program_root, clone);

        result = layeredFsOpenRetainedGameRomfs(
            program_root, memory, &ro_,
            game_.filesystemProcessHandle(), game_.memoryChannel(),
            game_.filesystemDomainTable(),
            application_hook_.status().process_id, route, storage);
        if (R_SUCCEEDED(result)) {
            application_hook_.recordOverlayRoute(static_cast<u32>(route));
            return 0;
        }
    }
    return result;
}

Result LayeredFsController::prepareInstallation() {
    if (fs_root_ == INVALID_HANDLE || sm_session_ == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    installation_ = new (std::nothrow) LayeredFsInstallation;
    if (!installation_)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    // Install FS's handoff broker hook so plugins run on all cores by default.
    installation_->requestHandoff();

    Handle ro_handle = INVALID_HANDLE;
    R_TRY(sm_proxy_.openService("ro:dmnt", &ro_handle));
    serviceCreate(&ro_, ro_handle);

    Handle patch_root = INVALID_HANDLE;
    R_TRY(cmifCloneCurrentObject(fs_root_, &patch_root));
    Result patch_result = serviceDispatch(&ro_,
        RoAdoptPatchFilesystemCommand,
        .in_num_handles = 1,
        .in_handles = {patch_root});
    svcCloseHandle(patch_root);
    // RO keeps the filesystem that a HEN before a reload gave it.
    if (patch_result != MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized))
        R_TRY(patch_result);

    Handle ncm_handle = INVALID_HANDLE;
    R_TRY(sm_proxy_.openService("ncm", &ncm_handle));
    const Result result = installation_->prepare(
        &ro_, game_.filesystemProcessHandle(), fs_root_,
        ncm_handle, game_.filesystemDomainTable(), carry_);
    svcCloseHandle(ncm_handle);
    R_TRY(result);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    return installation_->clearReusedRegion(
        memory.storage, memory.pointer_offset, memory.data_offset);
}

void LayeredFsController::failInstallation(Result result) {
    status_.result = result;
    if (installation_ &&
        status_.phase == HenLayeredFsPhase_Preparing) {
        status_.failure_step =
            static_cast<u64>(installation_->prepareStep());
    }
    if (installation_) {
        const Result restore = installation_->restoreNativeEntries();
        if (R_FAILED(restore) || !installation_->memoryChannelSafe()) {
            status_.phase = HenLayeredFsPhase_Unsafe;
            if (R_FAILED(restore)) status_.result = restore;
            writeStatusFile();
            return;
        }
    }
    // Preserve the operation that failed. A nonzero result stops later
    // installation steps; replacing the phase with Failed would discard the
    // only useful location for a failure in the public status reply.
    writeStatusFile();
}

/// Turns mods off for the rest of this boot. Launches stop being held once
/// the current one is released, and views already bound stay until their
/// games exit.
void LayeredFsController::disable(HenLayeredFsDisabledReason reason,
                                  Result result) {
    if (status_.phase == HenLayeredFsPhase_Disabled ||
        status_.phase == HenLayeredFsPhase_Unsafe)
        return;
    status_.phase = HenLayeredFsPhase_Disabled;
    status_.result = result;
    status_.disabled_reason = reason;
    writeStatusFile();
}

/// After Ready, failures only clear flags in the installation. This turns
/// them into the status: an untrusted memory channel is Unsafe, as at boot;
/// a stopped publication disables mods.
void LayeredFsController::checkHealth() {
    if (!installation_) return;
    if (status_.phase != HenLayeredFsPhase_Ready &&
        status_.phase != HenLayeredFsPhase_Disabled)
        return;
    if (!installation_->memoryChannelSafe()) {
        status_.phase = HenLayeredFsPhase_Unsafe;
        writeStatusFile();
        return;
    }
    if (installation_->publicationDisabled()) {
        disable(HenLayeredFsDisabledReason_PublicationFailed,
                         application_hook_.status().overlay_result);
    }
}

/// Writes one line that says whether mods are on, and if not, why.
void LayeredFsController::writeStatusFile() const {
    char text[256];
    const HenLayeredFsStatus& status = status_;
    int length = 0;
    switch (status.phase) {
    case HenLayeredFsPhase_Ready:
        // Where the last game's mods were looked for, so that a misnamed
        // folder shows here.
        if (!last_folder_id_) {
            length = std::snprintf(text, sizeof(text), "LayeredFS: on\n");
        } else {
            char image[80] = "";
            if (last_has_image_ && last_image_parts_) {
                std::snprintf(image, sizeof(image), ", romfs.bin in %u part%s",
                              static_cast<unsigned>(last_image_parts_),
                              last_image_parts_ == 1 ? "" : "s");
            } else if (last_has_image_) {
                std::snprintf(image, sizeof(image), ", romfs.bin");
            }
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: on\nLast game: mods read from "
                "sdmc:/kaihen/contents/%016lx/ (%u loose RomFS files%s%s)\n",
                last_folder_id_, static_cast<unsigned>(last_loose_files_),
                image,
                last_image_replaces_ ? ", replacing the game's RomFS" : "");
        }
        break;
    case HenLayeredFsPhase_Unsafe:
        length = std::snprintf(text, sizeof(text),
            "LayeredFS: off. FS could not be restored safely (result 0x%x); "
            "restart the console before launching games.\n",
            static_cast<unsigned>(status.result));
        break;
    case HenLayeredFsPhase_Disabled:
        switch (status.disabled_reason) {
        case HenLayeredFsDisabledReason_UserSwitch:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off, because [layeredfs] enabled = 0 in sdmc:%s.\n",
                KaihenConfigPath);
            break;
        case HenLayeredFsDisabledReason_PublicationFailed:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off. Giving a game its mods failed "
                "(result 0x%x).\n", static_cast<unsigned>(status.result));
            break;
        case HenLayeredFsDisabledReason_ReloadNeedsRestart:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off after reloading kaiHEN. Restart the console "
                "to use mods.\n");
            break;
        default:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off (result 0x%x).\n",
                static_cast<unsigned>(status.result));
            break;
        }
        break;
    default:
        length = std::snprintf(text, sizeof(text),
            "LayeredFS: off. Installing it failed in step %u "
            "(result 0x%x).\n", static_cast<unsigned>(status.phase),
            static_cast<unsigned>(status.result));
        break;
    }
    if (length <= 0) return;
    if (last_applet_stage_ && length < static_cast<int>(sizeof(text)) - 1) {
        const int extra = std::snprintf(
            text + length, sizeof(text) - static_cast<size_t>(length),
            "Applet %016llx: stage=%s rc=0x%x files=%u\n",
            static_cast<unsigned long long>(last_applet_id_),
            last_applet_stage_, static_cast<unsigned>(last_applet_result_),
            last_applet_files_);
        if (extra > 0) length += extra;
    }
    const size_t size = static_cast<size_t>(length) < sizeof(text) ?
        static_cast<size_t>(length) : sizeof(text) - 1;

    // The status is for the user; HEN does not depend on writing it.
    SdWriter writer;
    if (R_SUCCEEDED(writer.begin(fs_root_, LayeredFsStatusPath, size)) &&
        R_SUCCEEDED(writer.write(text, size)))
        writer.finish();
}

void LayeredFsController::stepInstallation() {
    Result result = 0;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    switch (status_.phase) {
    case HenLayeredFsPhase_Waiting: {
        if (!enabled_) {
            disable(HenLayeredFsDisabledReason_UserSwitch, 0);
            return;
        }
        if (carry_.state == HenLayeredFsCarryState_Unusable) {
            disable(HenLayeredFsDisabledReason_ReloadNeedsRestart, 0);
            return;
        }
        status_.phase = HenLayeredFsPhase_Preparing;
        result = prepareInstallation();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_InstallingTail;
        break;
    }
    case HenLayeredFsPhase_InstallingTail:
        result = installation_->installTail();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_GrowingHeap;
        break;
    case HenLayeredFsPhase_GrowingHeap:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_StagingImage;
        break;
    case HenLayeredFsPhase_StagingImage:
        result = installation_->stageMapped(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_CleaningImage;
        break;
    case HenLayeredFsPhase_CleaningImage:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_MappingCode;
        break;
    case HenLayeredFsPhase_MappingCode:
        result = installation_->mapResident(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_TestingCode;
        break;
    case HenLayeredFsPhase_TestingCode:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_VerifyingCode;
        break;
    case HenLayeredFsPhase_VerifyingCode:
        result = installation_->verifyMapped(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_Activating;
        break;
    case HenLayeredFsPhase_Activating:
        // Launches are held only once LayeredFS is Ready, and never without
        // the watchdog that bounds the hold.
        result = launch_watchdog_.start();
        if (R_SUCCEEDED(result))
            result = publishModuleSettings(
                installation_->plan()->codefs_binding_table);
        // An earlier HEN's list may still be there.
        if (R_SUCCEEDED(result))
            result = publishModuleFolders(
                installation_->plan()->codefs_binding_table);
        if (R_SUCCEEDED(result))
            result = installation_->activateForwarding();
        if (R_SUCCEEDED(result)) {
            const LayeredFsInstallPlan* plan = installation_->plan();
            result = game_.setLayeredFsBindingTable(
                plan->codefs_binding_table);
            if (R_SUCCEEDED(result)) {
                status_.codefs_binding_table =
                    plan->codefs_binding_table;
                status_.phase = HenLayeredFsPhase_Ready;
                prepareSystemAppletOverlays();
                writeStatusFile();
            }
        }
        break;
    default:
        return;
    }
    if (R_FAILED(result)) failInstallation(result);
}
