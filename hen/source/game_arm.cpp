// SPDX-License-Identifier: GPL-2.0-only
#include <cstring>
#include <switch.h>
#include "game_arm.hpp"
#include "log.hpp"
#include "layeredfs_heap_channel.hpp"
#include "../../common/control.h"
#include "../../layeredfs/codefs_bindings.hpp"
#include "../../common/package.hpp"
#include "../../common/result.hpp"
#include "../../libkaihen/source/cmif_server.hpp"
#include "../../common/policy_package.hpp"
#include "game_title.hpp"
#include <switch/arm/counter.h>

namespace {

constexpr Result UnexpectedState = MAKERESULT(Module_Libnx, LibnxError_BadInput);
/// PM's result for a process ID or program ID that no process has.
constexpr Result ProcessNotFound = MAKERESULT(15, 1);
/// FS's result for a path that does not exist.
constexpr Result PathNotFound = MAKERESULT(2, 1);
constexpr u32 NativeNpadRevision = 5;
constexpr char GamePackagePath[] = "@Sdcard:/kaihen/bin/game/exefs.nsp";
constexpr char GameMainPath[] = "/kaihen/bin/game/main";
constexpr char GamePolicyPath[] = "/kaihen/bin/game/main.npdm";
constexpr char GamePackageFile[] = "/kaihen/bin/game/exefs.nsp";
/// The first launch tries to capture the game's policy this many times, once
/// a second, while the game runs.
constexpr u32 CaptureAttempts = 20;
constexpr u64 CaptureIntervalNs = 1000000000;
constexpr HidNpadIdType InputIds[] = {
    HidNpadIdType_No1, HidNpadIdType_No2, HidNpadIdType_No3,
    HidNpadIdType_No4, HidNpadIdType_No5, HidNpadIdType_No6,
    HidNpadIdType_No7, HidNpadIdType_No8, HidNpadIdType_Handheld,
};
/// How long sampleOverrideButton waits for each controller to post a new
/// sample.
constexpr u64 InputSampleIntervalNs = 50000000;
/// At most how often the pad settings are applied again while no pad answers.
constexpr u64 InputReapplyIntervalNs = 500000000;
/// The pad styles HEN reads (the override button comes from the system state).
constexpr u32 InputStyles = HidNpadStyleSet_NpadStandard | HidNpadStyleTag_NpadSystemExt;
/// How long Loader stays parked for a game's second code mount. It never
/// comes when Loader was parked between the two.
constexpr u64 SecondMountWaitNs = 5000000000;
/// How long an armed launch may take to complete its CodeFS mount train
/// or produce its process before the arm cycle resets. A failed launch never
/// reports an exit; without this budget one bad package wedges every later
/// launch.
constexpr u64 LaunchTimeoutNs = 15000000000ull;
/// How long an armed Switch 1 launch may have no process once Loader has
/// closed its code mount.
constexpr u64 Switch1ProcessTimeoutNs = 5000000000;
/// How often an armed Switch 1 launch without a process looks for its code
/// mount in Loader's domain.
constexpr u64 Switch1RefusalPollNs = 100000000;

/// Whether a signed policy can serve as the donor package: a Switch 2 (04)
/// program's ACID is signed with RSA-3072, so its signature block is 0x300
/// bytes, and its ACI0 lists 04 program IDs. A Switch 1 program's policy has
/// a 0x200 signature block and 01 IDs; mounting it in place of a native
/// game's code makes Loader reject the launch.
bool isNativePolicy(const SignedPolicy& policy) {
    const u8* bytes = policy.bytes;
    const u32 size = policy.size;
    // META: the magic, then the ACI and ACID offsets and sizes at 0x70.
    if (size < 0x80 || std::memcmp(bytes, "META", 4) != 0) {
        return false;
    }
    u32 aci_offset = 0, aci_size = 0, acid_offset = 0, acid_size = 0;
    std::memcpy(&aci_offset, bytes + 0x70, sizeof(u32));
    std::memcpy(&aci_size, bytes + 0x74, sizeof(u32));
    std::memcpy(&acid_offset, bytes + 0x78, sizeof(u32));
    std::memcpy(&acid_size, bytes + 0x7c, sizeof(u32));
    if (acid_offset > size || acid_size > size - acid_offset) return false;
    if (aci_offset > size || aci_size > size - aci_offset) return false;

    // The ACID's signature block comes before its magic.
    constexpr u32 NativeSignatureSize = 0x300;
    const u8* acid = bytes + acid_offset;
    u32 signature_size = 0;
    for (u32 index = 0; index + 4 <= acid_size; index++) {
        if (std::memcmp(acid + index, "ACID", 4) == 0) {
            signature_size = index;
            break;
        }
    }
    if (signature_size != NativeSignatureSize) return false;

    // ACI0: the magic, a reserved word, then the program ID range.
    const u8* aci = bytes + aci_offset;
    for (u32 index = 0; index + 24 <= aci_size; index++) {
        if (std::memcmp(aci + index, "ACI0", 4) != 0) continue;
        u64 program_id_max = 0;
        std::memcpy(&program_id_max, aci + index + 16, sizeof(u64));
        return (program_id_max >> 56) == 0x04;
    }
    return false;
}

/// The value of a fault trace: the trace point that preceded the fault in the
/// high half, and that point's value (or the gate step that failed) in the low.
u32 faultCause(u32 point, u32 value) {
    return (point << 16) | (value & 0xffff);
}

bool containsEntry(const ounce::DomainEntry entries[ounce::MaxDomainEntries], u32 count,
                   u64 address) {
    for (u32 index = 0; index < count; index++) {
        if (entries[index].address == address) {
            return true;
        }
    }
    return false;
}

} // namespace

GameArm::~GameArm() {
    if (input_ready_) {
        hidExit();
    }
    ounce::closeHandle(&filesystem_root_);
    ounce::closeHandle(&loader_root_);
    ounce::closeHandle(&monitor_);
    ounce::closeHandle(&reader_session_);
    ounce::closeHandle(&filesystem_process_);
    ounce::closeHandle(&filesystem_notifier_);
    ounce::closeHandle(&memory_config_.storage);
    for (Handle& worker : gate_config_.workers) {
        ounce::closeHandle(&worker);
    }
    ounce::closeHandle(&gate_config_.server_copy);
    ounce::closeHandle(&gate_config_.event_read);
    ounce::closeHandle(&gate_config_.event_write);
}

Result GameArm::configure(const HenGameConfig& config) {
    R_UNLESS(!started_, UnexpectedState);
    R_UNLESS(!configured_, UnexpectedState);
    R_UNLESS(config.bootstrap_restore_pending <= 1, UnexpectedState);

    configuration_ = config;
    bootstrap_restore_pending_ = config.bootstrap_restore_pending != 0;
    memory_config_.data_offset = config.data_offset;
    memory_config_.pointer_offset = config.pointer_offset;
    gate_config_.server = config.server;
    gate_config_.vptr = config.vptr;
    gate_config_.domain = config.domain;
    gate_config_.metadata = config.metadata;
    gate_config_.request = config.request;
    gate_config_.receive = config.receive;
    gate_config_.original_wait = config.original_wait;
    gate_config_.park = config.park;
    std::memcpy(gate_config_.waiters, config.waiters, sizeof(config.waiters));
    mount_config_.table = config.table;
    mount_config_.domain = config.domain;
    mount_config_.root_id = config.loader_root_id;
    configured_ = true;
    R_SUCCEED();
}

Result GameArm::adoptHandles0(const Handle handles[8]) {
    R_UNLESS(configured_, UnexpectedState);
    R_UNLESS(!started_, UnexpectedState);
    R_UNLESS(!handles0_, UnexpectedState);

    memory_config_.storage = handles[0];
    std::memcpy(gate_config_.workers, handles + 1, sizeof(gate_config_.workers));
    handles0_ = true;
    R_SUCCEED();
}

Result GameArm::adoptHandles1(const Handle handles[7]) {
    R_UNLESS(configured_, UnexpectedState);
    R_UNLESS(!started_, UnexpectedState);
    R_UNLESS(!handles1_, UnexpectedState);

    gate_config_.server_copy = handles[0];
    gate_config_.event_read = handles[1];
    gate_config_.event_write = handles[2];
    monitor_ = handles[3];
    reader_session_ = handles[4];
    filesystem_process_ = handles[5];
    filesystem_notifier_ = handles[6];
    handles1_ = true;
    R_SUCCEED();
}

bool GameArm::processExists(u64 process_id) {
    if (monitor_ == INVALID_HANDLE) {
        return true;
    }
    // The same session that openPackage installs for game arming. It is left
    // alone once installed: PluginLauncher's thread uses it too.
    if (!serviceIsActive(pmdmntGetServiceSession())) {
        serviceCreate(pmdmntGetServiceSession(), monitor_);
    }
    u64 program_id = 0;
    return pmdmntGetProgramId(&program_id, process_id) != ProcessNotFound;
}

Result GameArm::adoptLoaderRoot(Handle root) {
    R_UNLESS(configured_, UnexpectedState);
    R_UNLESS(!started_, UnexpectedState);
    R_UNLESS(loader_root_ == INVALID_HANDLE, UnexpectedState);
    R_UNLESS(root != INVALID_HANDLE, UnexpectedState);

    loader_root_ = root;
    R_SUCCEED();
}

Result GameArm::start(Handle filesystem_root, Handle bootstrap_process) {
    R_UNLESS(configured_, UnexpectedState);
    R_UNLESS(handles0_, UnexpectedState);
    R_UNLESS(handles1_, UnexpectedState);
    R_UNLESS(!started_, UnexpectedState);
    R_UNLESS(loader_root_ != INVALID_HANDLE, UnexpectedState);
    R_UNLESS(filesystem_root != INVALID_HANDLE, UnexpectedState);
    R_UNLESS(bootstrap_process != INVALID_HANDLE, UnexpectedState);

    SignedPolicy saved = {};
    Result rc = readSavedPolicy(filesystem_root, GamePolicyPath, &saved);
    if (R_SUCCEEDED(rc) && !isNativePolicy(saved)) {
        // A Switch 1 program's policy in the donor package breaks every
        // native launch. Ignore it, as if the SD had none: the next native R
        // launch then stays stock and captures a policy of its own, which
        // replaces both files.
        trace_.write(GameTracePoint_SavedPolicyRejected);
        rc = PathNotFound;
    }
    if (R_SUCCEEDED(rc)) {
        R_TRY(writeExeFsPackage(filesystem_root, GameMainPath, GamePackageFile, saved, true));
        policy_ready_ = true;
        trace_.write(GameTracePoint_SavedPolicyReady);
    } else if (rc != PathNotFound) {
        return rc;
    }
    R_TRY(initializeInput());
    filesystem_root_ = filesystem_root;
    svcCloseHandle(bootstrap_process);
    started_ = true;
    state_ = State::OpenPackage;
    status_.phase = HenGamePhase_OpeningPackage;
    return 0;
}

Result GameArm::handOver(Service* hen) const {
    R_UNLESS(started_, UnexpectedState);
    // This HEN has completed the bootstrap's pending restore.
    HenGameConfig config = configuration_;
    config.bootstrap_restore_pending = 0;
    R_TRY(henConfigureGame(hen, &config));
    R_TRY(henAdoptGameHandles0(hen, memory_config_.storage, gate_config_.workers));
    const Handle handles[] = {
        gate_config_.server_copy, gate_config_.event_read, gate_config_.event_write,
        monitor_, reader_session_, filesystem_process_, filesystem_notifier_,
    };
    R_TRY(henAdoptGameHandles1(hen, handles));
    R_TRY(henAdoptLoaderRoot(hen, loader_root_));
    return henStartGameArm(hen, CUR_PROCESS_HANDLE);
}

Result GameArm::setLayeredFsBindingTable(u64 address) {
    R_UNLESS(started_ && memory_ && state_ == State::WaitForInput,
             UnexpectedState);
    R_UNLESS(!layeredfs_binding_table_ && address && !(address & 7),
             UnexpectedState);
    layeredfs_binding_table_ = address;
    return 0;
}

Result GameArm::replaceReaderSession(Handle session) {
    if (!started_ || memory_) {
        svcCloseHandle(session);
        return UnexpectedState;
    }
    ounce::closeHandle(&reader_session_);
    reader_session_ = session;
    return 0;
}

bool GameArm::canInstallLayeredFs() const {
    return started_ && memory_ && state_ == State::WaitForInput;
}

bool GameArm::gateIsFree() const {
    return started_ && memory_ &&
        (state_ == State::WaitForInput || state_ == State::WaitExit);
}

bool GameArm::releasePackage() {
    if (!package_) return true;
    if (state_ != State::WaitExit) return false;
    ounce::DomainEntry entries[ounce::MaxDomainEntries];
    u32 count = 0;
    GameMount mount(*memory_, mount_config_);
    if (R_FAILED(mount.snapshot(entries, count)) ||
        containsEntry(entries, count, code_.address)) {
        return false;
    }
    package_->close();
    package_.reset();
    return R_SUCCEEDED(publishCodeFsDonor(0));
}

bool GameArm::holdsLoader() const {
    return state_ == State::ParkGate || state_ == State::WaitRequest ||
        state_ == State::RecoveringGate;
}

Handle GameArm::filesystemProcessHandle() const {
    return filesystem_process_;
}

u64 GameArm::filesystemDomainTable() const {
    return mount_config_.table;
}

const ounce::RetainedMemoryConfig& GameArm::memoryChannel() const {
    return memory_config_;
}

Result GameArm::publishCodeFsDonor(u64 object) {
    if (!layeredfs_binding_table_) return 0;
    const u64 address = layeredfs_binding_table_ +
        offsetof(LayeredFs::CodeFsBindingTable, excluded_donor_object);
    LayeredFsHeapChannel channel(memory_config_.storage,
                                 memory_config_.pointer_offset,
                                 memory_config_.data_offset);
    R_TRY(channel.begin());

    u64 observed = 0;
    Result rc = channel.read(address, &observed, sizeof(observed));
    // The resident clears it when Loader closes the package's object.
    if (R_SUCCEEDED(rc) && observed && observed != published_donor_object_)
        rc = UnexpectedState;
    if (R_SUCCEEDED(rc))
        rc = channel.write(address, &object, sizeof(object));
    if (R_SUCCEEDED(rc)) {
        rc = channel.read(address, &observed, sizeof(observed));
        if (R_SUCCEEDED(rc) && observed != object)
            rc = UnexpectedState;
    }
    const Result restore = channel.restore();
    if (R_FAILED(restore)) return restore;
    if (R_SUCCEEDED(rc)) published_donor_object_ = object;
    return rc;
}

Result GameArm::publishHomebrewProgram(u64 program_id) {
    if (!layeredfs_binding_table_) {
        return program_id ? MAKERESULT(Module_Libnx, LibnxError_NotInitialized) : 0;
    }
    const u64 address = layeredfs_binding_table_ +
        offsetof(LayeredFs::CodeFsBindingTable, homebrew_program_id);
    LayeredFsHeapChannel channel(memory_config_.storage,
                                 memory_config_.pointer_offset,
                                 memory_config_.data_offset);
    R_TRY(channel.begin());
    Result rc = channel.write(address, &program_id, sizeof(program_id));
    if (R_SUCCEEDED(rc)) {
        u64 observed = 0;
        rc = channel.read(address, &observed, sizeof(observed));
        if (R_SUCCEEDED(rc) && observed != program_id) rc = UnexpectedState;
    }
    const Result restore = channel.restore();
    if (R_FAILED(rc)) return rc;
    if (R_FAILED(restore)) return restore;
    published_homebrew_program_ = program_id;
    return 0;
}

HenGameStatus GameArm::status() const {
    return status_;
}

Result GameArm::setNextPackage(const HenNextPackage& next_package) {
    size_t length = 0;
    while (length < sizeof(next_package.path) && next_package.path[length] != '\0') {
        length++;
    }
    if (length < 10 || length >= sizeof(next_package.path) ||
        std::memcmp(next_package.path, "@Sdcard:/", 9) != 0) {
        return UnexpectedState;
    }
    std::memset(next_package_path_, 0, sizeof(next_package_path_));
    std::memcpy(next_package_path_, next_package.path, length);
    next_package_min_sysres_ = ounce::decodeMinSysRes2MiB(next_package.min_sysres_2mib, 0u);
    next_package_set_ = true;
    if (next_package.auto_arm) {
        auto_arm_pending_ = true;
    }
    return 0;
}

void GameArm::clearNextPackage() {
    next_package_set_ = false;
    next_package_min_sysres_ = 0;
    std::memset(next_package_path_, 0, sizeof(next_package_path_));
}

void GameArm::armNextLaunch() {
    auto_arm_pending_ = true;
}

void GameArm::fault(Result result) {
    const GameTraceSnapshot previous = trace_.snapshot();
    const u32 cause = gate_failure_step_
                          ? faultCause(GameTracePoint_AfterStep, gate_failure_step_)
                          : faultCause(previous.point, previous.value);
    trace_.write(GameTracePoint_Fault, result, cause);
    status_.result = result;
    status_.phase = HenGamePhase_Fault;
    state_ = State::Fault;
}

void GameArm::step() {
    Result rc = 0;
    switch (state_) {
    case State::Fault:
        rc = recoverFault();
        break;
    case State::Inactive:
        return;
    case State::OpenPackage:
        rc = openPackage();
        break;
    case State::WaitForInput:
        rc = waitForInput();
        break;
    case State::ParkGate:
        rc = parkGate();
        break;
    case State::WaitRequest:
        rc = receiveGameMount();
        break;
    case State::WaitProcess:
        rc = waitForProcess();
        break;
    case State::CapturePolicy:
        rc = capturePolicy();
        break;
    case State::BuildDonor:
        rc = buildDonor();
        break;
    case State::WaitExit:
        rc = pollProcessExit();
        break;
    case State::RecoveringGate: {
        const Result gate_result = gate_->restore(1);
        const Result memory_result = memory_->restore();
        const Result restore_result = R_FAILED(gate_result) ? gate_result : memory_result;
        if (restore_result != last_restore_result_) {
            trace_.write(GameTracePoint_GateRecovery, restore_result,
                         gate_->diagnosticStep());
            last_restore_result_ = restore_result;
        }
        if (R_SUCCEEDED(restore_result)) {
            trace_.write(GameTracePoint_GateRestored, 0, gate_->diagnosticStep());
            if (R_FAILED(recovery_primary_result_) && recovery_target_ == State::Fault) {
                fault(recovery_primary_result_);
            } else {
                status_.result = recovery_primary_result_;
                resumeAfterRestore(recovery_target_);
            }
        }
        break;
    }
    }
    if (R_FAILED(rc)) {
        fault(rc);
    }
}

Result GameArm::openPackage() {
    if (!memory_) {
        trace_.write(GameTracePoint_WorkerEntered);
        if (!serviceIsActive(pmdmntGetServiceSession())) {
            serviceCreate(pmdmntGetServiceSession(), monitor_);
        }
        trace_.write(GameTracePoint_MonitorReady);

        memory_.emplace(memory_config_, reader_session_, filesystem_process_);
        Result rc = memory_->begin();
        trace_.write(GameTracePoint_MemoryReady, rc);
        if (R_FAILED(rc)) {
            return rc;
        }
    }

    trace_.write(GameTracePoint_CycleEntered);
    // A launch that never made its process must not leave the next launch
    // of that game running nx-hbloader.
    if (published_homebrew_program_) R_TRY(publishHomebrewProgram(0));
    status_.phase = HenGamePhase_OpeningPackage;
    status_.result = 0;
    status_.mounts = 0;
    status_.process_id = 0;
    first_ = {};
    code_ = {};
    first_closed_ = false;
    active_title_ = 0;
    active_storage_ = 0;
    capture_pending_ = false;
    donor_build_pending_ = false;
    code_closed_tick_ = 0;
    refusal_next_tick_ = 0;
    wait_process_tick_ = 0;
    wait_request_tick_ = 0;
    gate_failure_step_ = 0;
    step_started_ = false;
    before_step_count_ = 0;
    current_mount_ = mount_config_;
    gate_.emplace(*memory_, gate_config_);
    mount_.emplace(*memory_, current_mount_);
    if (bootstrap_restore_pending_) {
        // Bootstrap left the original Loader wait installed and its park
        // event signalled. Keep that event until this server's receipt is
        // observed. The current application may be the SmileBASIC bridge or
        // the stock game that supplied the receipt; wait for it to exit.
        gate_->adoptPendingReceipt();
        bootstrap_restore_pending_ = false;
        allow_bridge_process_ = true;
        recovery_primary_result_ = 0;
        recovery_target_ = State::WaitProcess;
        state_ = State::RecoveringGate;
        status_.phase = HenGamePhase_RecoveringGate;
        return 0;
    }
    state_ = State::WaitForInput;
    auto_armed_ = false;
    status_.phase = HenGamePhase_WaitingForGame;
    return 0;
}

/// Only PM's answer that there is no application counts as none.
bool GameArm::applicationRunning() const {
    u64 process_id = 0;
    return pmdmntGetApplicationProcessId(&process_id) != ProcessNotFound;
}

/// Parks Loader while the button is held and no application runs. The button
/// must still be held when a game's first code mount arrives.
Result GameArm::waitForInput() {
    const bool auto_armed = auto_arm_pending_;
    if (auto_armed) {
        if (applicationRunning()) {
            return 0;
        }
        auto_arm_pending_ = false;
        auto_armed_ = true;
    } else {
        const InputChoice choice = sampleOverrideButton();
        if (choice == InputChoice::Unknown) {
            reapplyInputSettings();
        }
        const bool want_arm = override_inverted_
                                  ? (inverted_arm_allowed_ && choice == InputChoice::Released)
                                  : (choice == InputChoice::Pressed);
        if (!want_arm || applicationRunning()) {
            return 0;
        }
    }
    // R (or one-shot auto-arm) arms the next CodeFS swap.
    if (!policy_ready_) {
        // No native policy is saved yet. The launch is still armed: a Switch 1
        // title's donor carries its own policy, and a native title is let
        // through stock at its second code mount so that its live CodeFS can
        // supply the policy for later launches.
        // waitForProcess() gives up when the button is let go before that.
        capture_pending_ = true;
        capture_attempts_ = 0;
        capture_next_tick_ = 0;
        trace_.write(GameTracePoint_FirstLaunchCapture, 0, 1);
    }
    state_ = State::ParkGate;
    status_.phase = HenGamePhase_Parking;
    return 0;
}

Result GameArm::parkGate() {
    status_.phase = HenGamePhase_Parking;
    Result rc = gate_->park();
    trace_.write(GameTracePoint_GateParked, rc, gate_->diagnosticStep());
    if (R_FAILED(rc)) {
        // Tried again while the button is held.
        return restoreGate(rc, State::OpenPackage);
    }
    status_.phase = HenGamePhase_WaitingForGame;
    wait_request_tick_ = armGetSystemTick();
    state_ = State::WaitRequest;
    trace_.write(GameTracePoint_ReceiveLoop);
    return 0;
}

Result GameArm::inspectGameRequest(const u8 request[ounce::LoaderRequestSize],
                                   bool& game_mount, u64& title, u8& storage,
                                   u8& attributes) const {
    game_mount = false;
    title = 0;
    storage = 0;
    attributes = 0;
    ounce::CodeMountRequest decoded;
    const Result rc = ounce::decodeCodeMountRequest(request, mount_config_.root_id, decoded);
    if (R_FAILED(rc)) {
        return UnexpectedState;
    }
    // Record every OpenCodeFileSystem request before applying the game
    // filter. A virtual/digital title can present a wrapper id or different
    // content attributes; receiveGameMount logs the rejected request so the
    // exact launch shape is visible without changing which mounts are armed.
    const ounce::CodeMountArguments& arguments = decoded.arguments;
    if (!decoded.open_code) {
        return 0;
    }
    title = arguments.program_id;
    storage = arguments.storage_id;
    attributes = arguments.content_attributes;
    game_mount = ounce::game::isGameCodeMount(title, attributes);
    return 0;
}

Result GameArm::initializeInput() {
    R_TRY(hidInitialize());
    input_ready_ = true;

    // Configure the pad set; on any failure the single cleanup below runs.
    // HEN's migration role used revision 5 in the live Npad probe. The
    // libounce client sends the native HID commands and returns their Result.
    const auto configure = [&]() -> Result {
        R_TRY(hidActivateNpadWithRevision(NativeNpadRevision));
        R_TRY(hidSetSupportedNpadStyleSet(InputStyles));
        return hidSetSupportedNpadIdType(InputIds, sizeof(InputIds) / sizeof(InputIds[0]));
    };
    const Result rc = configure();
    if (R_FAILED(rc)) {
        hidExit();
        input_ready_ = false;
    }
    return rc;
}

/// HEN and the plugins are one program to HID (same program ID, no applet), so
/// they share one set of supported pad styles and IDs, and the last program to
/// set them wins. A plugin that sets fewer (sys-tune's music thread set the
/// standard style only, without the system state HEN reads the button from)
/// leaves HEN seeing no controller, and R at a game's launch is missed. So
/// while no pad answers, HEN sets its own again, at most every 500 ms. Its set
/// is a superset of what the known plugins and Ultrahand use, so none of them
/// loses a pad by it.
void GameArm::reapplyInputSettings() {
    if (!input_ready_) return;
    const u64 now = armGetSystemTick();
    if (now < input_reapply_tick_) return;
    input_reapply_tick_ = now + armNsToTicks(InputReapplyIntervalNs);
    const Result styles = hidSetSupportedNpadStyleSet(InputStyles);
    const Result ids = hidSetSupportedNpadIdType(InputIds, sizeof(InputIds) / sizeof(InputIds[0]));
    if (!input_reapplied_logged_) {
        input_reapplied_logged_ = true;
        hen::logWrite("hen input: no pad answered; pad settings set again (0x%x, 0x%x)",
                      static_cast<unsigned>(styles), static_cast<unsigned>(ids));
    }
}

/// Whether the last sample of a connected controller has the button. Unlike
/// sampleOverrideButton() it does not wait, so a controller that posts its
/// samples late still counts as holding it, and Loader is not kept waiting.
bool GameArm::overrideButtonHeld() const {
    for (HidNpadIdType id : InputIds) {
        HidNpadSystemExtState state = {};
        if (hidGetNpadStatesSystemExt(id, &state, 1) == 1 &&
            (state.attributes & HidNpadAttribute_IsConnected) &&
            (state.buttons & override_button_)) {
            return true;
        }
    }
    return false;
}

GameArm::InputChoice GameArm::sampleOverrideButton() {
    const auto& ids = InputIds;
    u64 previous[sizeof(ids) / sizeof(ids[0])] = {};
    bool baseline_valid[sizeof(ids) / sizeof(ids[0])] = {};
    for (size_t index = 0; index < sizeof(ids) / sizeof(ids[0]); index++) {
        HidNpadSystemExtState state = {};
        if (hidGetNpadStatesSystemExt(ids[index], &state, 1) == 1 &&
            (state.attributes & HidNpadAttribute_IsConnected) &&
                   state.sampling_number != 0) {
            previous[index] = state.sampling_number;
            baseline_valid[index] = true;
        }
    }
    svcSleepThread(InputSampleIntervalNs);
    bool fresh = false;
    bool incomplete = false;
    for (size_t index = 0; index < sizeof(ids) / sizeof(ids[0]); index++) {
        HidNpadSystemExtState state = {};
        if (!baseline_valid[index]) {
            const bool observed = hidGetNpadStatesSystemExt(ids[index], &state, 1) == 1;
            if (!observed || (state.attributes & HidNpadAttribute_IsConnected)) {
                incomplete = true;
            }
            continue;
        }
        if (hidGetNpadStatesSystemExt(ids[index], &state, 1) != 1 ||
            state.sampling_number <= previous[index] ||
            !(state.attributes & HidNpadAttribute_IsConnected)) {
            incomplete = true;
            continue;
        }
        fresh = true;
        if (state.buttons & override_button_) {
            trace_.write(GameTracePoint_InputSample, 0, static_cast<u32>(index + 1));
            return InputChoice::Pressed;
        }
    }
    const InputChoice choice = fresh && !incomplete ? InputChoice::Released
                                                    : InputChoice::Unknown;
    trace_.write(GameTracePoint_InputSample, 0,
                 choice == InputChoice::Released ? 0 : 0xffffffffu);
    return choice;
}

Result GameArm::receiveGameMount() {
    Result rc = 0;
    const bool idle_inverted_park =
        override_inverted_ && !auto_armed_ && status_.mounts == 0 && !step_started_;
    if (idle_inverted_park) {
        // Yield immediately whenever HEN needs the Loader gate for plugins/reloads.
        if (!inverted_arm_allowed_) {
            wait_request_tick_ = 0;
            return restoreGate(0, State::OpenPackage);
        }
        wait_request_tick_ = armGetSystemTick();
    } else if (wait_request_tick_ &&
               armGetSystemTick() - wait_request_tick_ > armNsToTicks(LaunchTimeoutNs)) {
        // A launch that crashed or stalled mid-step before its CodeFS mount train
        // completed must not leave Loader parked and disable every later R launch.
        step_started_ = false;
        wait_request_tick_ = 0;
        trace_.write(GameTracePoint_LaunchTimeout);
        return restoreGate(0, State::OpenPackage);
    }
    if (!step_started_) {
        bool ready = false;
        rc = gate_->pending(ready);
        if (R_FAILED(rc)) return restoreGate(rc);
        if (!ready) {
            const bool override_active = override_inverted_
                                             ? (inverted_arm_allowed_ && !overrideButtonHeld())
                                             : overrideButtonHeld();
            const bool give_up = status_.mounts == 0
                                     ? (!auto_armed_ && !override_active)
                                     : armGetSystemTick() >= second_mount_deadline_;
            return give_up ? restoreGate(0, State::OpenPackage) : 0;
        }
        trace_.write(GameTracePoint_RequestReady, 0, status_.mounts);

        rc = mount_->snapshot(before_step_, before_step_count_);
        trace_.write(GameTracePoint_FirstSnapshotDone, rc, before_step_count_);
        if (R_FAILED(rc)) return restoreGate(rc);

        trace_.write(GameTracePoint_BeforeStep, 0, before_step_count_);
        rc = gate_->beginStep();
        if (R_FAILED(rc)) {
            gate_failure_step_ = gate_->failureStep();
            trace_.write(GameTracePoint_AfterStep, rc, gate_failure_step_);
            return restoreGate(rc);
        }
        step_started_ = true;
    }

    bool complete = false;
    rc = gate_->pollStep(request_, complete);
    if (R_FAILED(rc)) {
        gate_failure_step_ = gate_->failureStep();
        trace_.write(GameTracePoint_AfterStep, rc, gate_failure_step_);
        step_started_ = false;
        // The exchange has not begun. Once the gate is restored, Loader can
        // continue this request against its original CodeFS object.
        return restoreGate(rc, State::WaitProcess);
    }
    if (!complete) return 0;
    step_started_ = false;
    trace_.write(GameTracePoint_AfterStep, 0, gate_->diagnosticStep());

    ounce::DomainEntry after[ounce::MaxDomainEntries], added;
    u32 after_count = 0;
    rc = mount_->snapshot(after, after_count);
    trace_.write(GameTracePoint_SecondSnapshotDone, rc, after_count);
    if (R_FAILED(rc)) return restoreGate(rc);

    if (status_.mounts == 1 && !containsEntry(after, after_count, first_.address)) {
        first_closed_ = true;
        if (policy_package_) {
            policy_package_->close();
            policy_package_.reset();
        }
    }
    bool matching = false;
    u64 title = 0;
    u8 storage = 0;
    u8 attributes = 0;
    rc = inspectGameRequest(request_, matching, title, storage, attributes);
    trace_.write(GameTracePoint_RequestInspected, rc, matching ? 1 : 0);
    if (R_FAILED(rc)) {
        return restoreGate(rc);
    }
    const bool override_active = override_inverted_
                                     ? !overrideButtonHeld()
                                     : overrideButtonHeld();
    if (matching && status_.mounts == 0 && !auto_armed_ && !override_active) {
        // Let go before the game started (or held button in inverted mode): start stock.
        return restoreGate(0, State::OpenPackage);
    }
    if (!matching) {
        if (status_.mounts == 0 && title &&
            (ounce::game::isNativeApplication(title) ||
             ounce::game::isSwitch1Application(title))) {
            active_title_ = title;
            active_storage_ = storage;
            return restoreGate(0, State::WaitProcess);
        }
        return 0;
    }
    if (status_.mounts == 0) {
        active_title_ = title;
        active_storage_ = storage;
        active_attributes_ = attributes;
        current_mount_.title = title;
        wait_request_tick_ = armGetSystemTick();
    } else if (title != active_title_ || storage != active_storage_) {
        return 0;
    }
    rc = mount_->added(before_step_, before_step_count_, after, after_count, added);
    if (R_FAILED(rc)) {
        return restoreGate(rc);
    }
    if (status_.mounts == 0) {
        first_ = added;
        status_.mounts = 1;
        second_mount_deadline_ = armGetSystemTick() + armNsToTicks(SecondMountWaitNs);
        // Exchange Mount #1 with per-title boosted main.npdm PFS0 when cached on SD,
        // so Loader applies raised unsigned META system_resource_size (+0x14) while
        // keeping the title's own ACI0 and RSA-signed ACID intact.
        const ounce::game::PolicyPackagePath policy_path(active_title_);
        policy_package_.emplace(*memory_, filesystem_root_);
        Result prc = policy_package_->open(policy_path.text, current_mount_, attributes);
        if (R_SUCCEEDED(prc)) {
            prc = mount_->exchange(first_);
            if (R_FAILED(prc)) {
                policy_package_->close();
                policy_package_.reset();
            }
            boost_policy_pending_ = false;
        } else {
            policy_package_->close();
            policy_package_.reset();
            boost_policy_pending_ = true;
        }
        // Switch 1 R-launch (without one-shot next_package): let LayeredFS
        // serve nx-hbloader as rtld inside the title's own native ExeFS
        // (prepareCodeFsHomebrewMount) instead of swapping a cross-title
        // s1/default.nsp donor, then unpark Loader immediately.
        if (!next_package_set_ &&
            ounce::game::isSwitch1Application(active_title_) &&
            layeredfs_binding_table_) {
            capture_pending_ = false;
            if (R_SUCCEEDED(publishHomebrewProgram(active_title_))) {
                return restoreGate(0, State::WaitProcess);
            }
        }
        return 0;
    }
    // first_closed_ proves the first CodeFS object is gone. Loader may reuse
    // the same address for the second object, so added.object == first_.object
    // is not a duplicate-mount signal.
    if (status_.mounts != 1 || !first_closed_) {
        return restoreGate(UnexpectedState);
    }

    code_ = added;
    status_.mounts = 2;
    // Once R arms a request, the selection stays latched through both
    // CodeFS mounts.
    const bool switch1 = ounce::game::isSwitch1Application(active_title_);
    if (switch1) {
        // A Switch 1 title never supplies a native policy.
        capture_pending_ = false;
    } else if (!policy_ready_) {
        // The native game package needs the policy this launch is to supply.
        // No CodeFS exchange is attempted; the title continues stock.
        trace_.write(GameTracePoint_FirstLaunchCapture, 0, 2);
        return restoreGate(0, State::WaitProcess);
    }

    package_.emplace(*memory_, filesystem_root_);
    if (next_package_set_) {
        char override_path[HEN_NEXT_PACKAGE_PATH_SIZE] = {};
        std::memcpy(override_path, next_package_path_, sizeof(override_path));
        // Always clear after one consumption so hbmenu can never be locked out.
        clearNextPackage();
        rc = package_->open(override_path, current_mount_, attributes);
        trace_.write(GameTracePoint_PackageOpened, rc, 3);
    } else if (switch1) {
        // Loader loads every module of a Switch 1 title from its code FS, so
        // the title needs a donor built from a Switch 1 ExeFS: its own, or
        // else the shared default donor. A title with neither starts stock.
        const ounce::game::Switch1PackagePath switch1_package(active_title_);
        rc = package_->open(switch1_package.text, current_mount_, attributes);
        if (R_FAILED(rc) && !package_->opened()) {
            rc = package_->open(ounce::game::Switch1DefaultPackagePath, current_mount_,
                                attributes);
        }
        trace_.write(GameTracePoint_PackageOpened, rc, 2);
        if (R_FAILED(rc) && !package_->opened() && !donor_build_tried_) {
            // Neither donor opened: once the title runs stock, build the
            // default from its ExeFS for the next Switch 1 launch.
            donor_build_pending_ = true;
        }
    } else {
        rc = package_->open(GamePackagePath, current_mount_, attributes);
        trace_.write(GameTracePoint_PackageOpened, rc, 0);
    }

    if (R_FAILED(rc)) {
        // No CodeFS exchange was attempted. Once Loader's original wait is
        // restored, the pending title can continue on its stock CodeFS.
        return restoreGate(rc, State::WaitProcess);
    }
    rc = publishCodeFsDonor(current_mount_.donor_object);
    if (R_FAILED(rc)) {
        // No exchange has occurred. Leave the native CodeFS path intact.
        return restoreGate(rc, State::WaitProcess);
    }
    rc = mount_->exchange(code_);
    return restoreGate(rc, R_SUCCEEDED(rc) ? State::WaitProcess : State::Fault);
}

Result GameArm::waitForProcess() {
    u64 pid = 0;
    Result rc = active_title_ ? pmdmntGetProcessId(&pid, active_title_)
                              : pmdmntGetApplicationProcessId(&pid);
    if (rc == ProcessNotFound) {
        if (capture_pending_ && status_.mounts == 0 && !auto_armed_ && !overrideButtonHeld()) {
            state_ = State::OpenPackage;
            return 0;
        }
        if (status_.mounts == 2 && ounce::game::isSwitch1Application(active_title_)) {
            return pollSwitch1Refusal();
        }
        // A swapped launch whose process never starts ("Couldn't start
        // software") never reports an exit either, so polling would hold
        // this cycle forever and every later R press would be ignored.
        // After a generous budget, reset to a fresh cycle; the gate was
        // already restored when the exchange completed.
        if (!wait_process_tick_) {
            wait_process_tick_ = armGetSystemTick();
        } else if (armGetSystemTick() - wait_process_tick_ >
                   armNsToTicks(LaunchTimeoutNs)) {
            trace_.write(GameTracePoint_LaunchTimeout);
            wait_process_tick_ = 0;
            endLaunch();
            status_.phase = HenGamePhase_WaitingForGame;
        }
        return 0;
    }
    wait_process_tick_ = 0;
    if (R_FAILED(rc) || !pid) {
        return R_FAILED(rc) ? rc : UnexpectedState;
    }
    if (!active_title_) {
        u64 title = 0;
        rc = pmdmntGetProgramId(&title, pid);
        if (rc == ProcessNotFound) {
            return 0;
        }
        if (R_FAILED(rc)) {
            return rc;
        }
        if (!allow_bridge_process_ && !ounce::game::isNativeApplication(title) &&
            !ounce::game::isSwitch1Application(title)) {
            return UnexpectedState;
        }
        active_title_ = title;
    }
    status_.process_id = pid;
    // Loader has made the process: its code mounts are done.
    if (published_homebrew_program_) R_TRY(publishHomebrewProgram(0));
    if (boost_policy_pending_) {
        boost_policy_pending_ = false;
        cacheBoostedPolicy();
    }
    if (donor_build_pending_ && ounce::game::isSwitch1Application(active_title_)) {
        donor_build_pending_ = false;
        status_.phase = HenGamePhase_WaitingForExit;
        state_ = State::BuildDonor;
        return 0;
    }
    // Only a native title's CodeFS holds a policy the native game package can
    // use. A Switch 1 launch cleared capture_pending_ at its second code mount;
    // one that reaches here with it set (a park or step failure) captures nothing.
    if (capture_pending_ && ounce::game::isNativeApplication(active_title_)) {
        state_ = State::CapturePolicy;
        return 0;
    }
    status_.phase = HenGamePhase_WaitingForExit;
    state_ = State::WaitExit;
    return 0;
}

Result GameArm::capturePolicy() {
    u64 program_id = 0;
    Result rc = pmdmntGetProgramId(&program_id, status_.process_id);
    if (rc == ProcessNotFound) {
        status_.phase = HenGamePhase_WaitingForExit;
        state_ = State::WaitExit;
        return 0;
    }
    if (R_FAILED(rc)) return rc;
    if (program_id != active_title_) return UnexpectedState;

    // Only a Switch 2 (04) program carries the ACID that
    // /kaihen/bin/game/exefs.nsp needs. fsp-srv does not reject
    // GameAttributes on a Switch 1 mount, so saving a 01 program's policy
    // would leave a Switch 1 ACID in the package and break every later
    // native launch. A Switch 1 title needs no policy at all: LayeredFS's
    // rtld serves hbmenu for it.
    if ((active_title_ >> 56) != 0x04) {
        trace_.write(GameTracePoint_PolicyCaptureFailed, UnexpectedState, 0);
        status_.phase = HenGamePhase_WaitingForExit;
        state_ = State::WaitExit;
        return 0;
    }

    const u64 now = armGetSystemTick();
    if (capture_next_tick_ && now < capture_next_tick_) return 0;
    capture_next_tick_ = now + armNsToTicks(CaptureIntervalNs);
    capture_attempts_++;
    trace_.write(GameTracePoint_PolicyCaptureAttempt, 0, capture_attempts_);

    SignedPolicy policy = {};
    // The live game's CodeFS may reside on a game card, built-in user
    // storage, or SD. The first launch remains stock, so its Loader request
    // does not pass through our mount observer to supply the storage ID.
    const u8 storages[] = {
        NcmStorageId_BuiltInUser,
        NcmStorageId_SdCard,
        NcmStorageId_GameCard,
    };
    for (u8 storage : storages) {
        rc = readSignedPolicy(loader_root_, active_title_, storage,
                              ounce::game::NativeCodeAttributes, &policy);
        if (R_SUCCEEDED(rc) && !isNativePolicy(policy)) {
            // Never save a policy the donor package cannot use.
            rc = UnexpectedState;
        }
        if (R_SUCCEEDED(rc)) {
            rc = writeExeFsPackage(filesystem_root_, GameMainPath, GamePackageFile, policy, true);
            if (R_SUCCEEDED(rc)) {
                rc = saveSignedPolicy(filesystem_root_, GamePolicyPath, policy);
            }
            if (R_SUCCEEDED(rc)) {
                policy_ready_ = true;
                active_storage_ = storage;
                trace_.write(GameTracePoint_PolicyCaptured, 0, storage);
                break;
            }
        }
    }
    if (policy_ready_ || capture_attempts_ >= CaptureAttempts) {
        if (!policy_ready_) {
            trace_.write(GameTracePoint_PolicyCaptureFailed, rc, capture_attempts_);
        }
        status_.result = policy_ready_ ? 0 : rc;
        status_.phase = HenGamePhase_WaitingForExit;
        state_ = State::WaitExit;
    }
    return 0;
}

void GameArm::cacheBoostedPolicy() {
    if (!active_title_ || loader_root_ == INVALID_HANDLE || filesystem_root_ == INVALID_HANDLE)
        return;
    SignedPolicy policy = {};
    if (R_FAILED(readSignedPolicy(loader_root_, active_title_, active_storage_,
                                  active_attributes_, &policy))) {
        return;
    }
    if (policy.size < 0x80 || std::memcmp(policy.bytes, "META", 4) != 0)
        return;
    const u8 flags0 = policy.bytes[0x0c];
    const bool is64 = (flags0 & 1u) != 0;
    const u8 as_type = (flags0 >> 1) & 7u;
    if (!is64 || (as_type != 3u && as_type != 4u))
        return;
    u32 sysres = 0;
    std::memcpy(&sysres, policy.bytes + 0x14, sizeof(sysres));
    u32 min_sysres = ounce::game::isSwitch1Application(active_title_)
        ? 0x4000000u   // 64 MiB for Switch 1 donors (enables VAM)
        : 0x6000000u;  // 96 MiB for Switch 2 donors
    if (next_package_min_sysres_ > min_sysres)
        min_sysres = next_package_min_sysres_;
    if (sysres >= min_sysres)
        return;
    const ounce::game::PolicyPackageFile file_path(active_title_);
    (void)writePolicyOnlyPackage(filesystem_root_, file_path.text, policy, min_sysres);
}

Result GameArm::buildDonor() {
    // The title must still run: its exit, or another program in its
    // process, abandons the build before any other step.
    u64 program_id = 0;
    Result rc = pmdmntGetProgramId(&program_id, status_.process_id);
    if (rc == ProcessNotFound || R_FAILED(rc) || program_id != active_title_) {
        if (donor_build_) donor_build_->abandon();
        trace_.write(GameTracePoint_DonorBuildFailed, rc,
                     donor_build_ ? donor_build_->trace() : 0);
        endDonorBuild();
        if (rc == ProcessNotFound) return 0;
        return R_FAILED(rc) ? rc : UnexpectedState;
    }

    if (!donor_build_) {
        donor_build_.emplace();
        rc = donor_build_->begin(loader_root_, filesystem_root_, active_title_,
                                 active_storage_, GameMainPath);
        trace_.write(GameTracePoint_DonorBuildStarted, rc,
                     R_SUCCEEDED(rc) ? donor_build_->count() : donor_build_->trace());
        // A begin() that fails (32-bit, no hbloader, default.nsp present, SD
        // create/write) has deleted its part file; it leaves the attempt for a
        // later title.
        if (R_FAILED(rc)) {
            endDonorBuild();
            return 0;
        }
        donor_build_tried_ = true;
        return 0;
    }

    bool complete = false;
    rc = donor_build_->step(complete);
    if (complete) {
        trace_.write(GameTracePoint_DonorBuilt, rc, donor_build_->count());
        endDonorBuild();
    } else if (R_FAILED(rc)) {
        trace_.write(GameTracePoint_DonorBuildFailed, rc, donor_build_->trace());
        endDonorBuild();
    }
    return 0;
}

void GameArm::endDonorBuild() {
    // Destroying the build closes its files and deletes its part file.
    donor_build_.reset();
    status_.phase = HenGamePhase_WaitingForExit;
    state_ = State::WaitExit;
}

Result GameArm::pollProcessExit() {
    u64 program_id = 0;
    Result rc = pmdmntGetProgramId(&program_id, status_.process_id);
    if (R_SUCCEEDED(rc)) {
        return program_id == active_title_ ? 0 : UnexpectedState;
    }
    if (rc != ProcessNotFound) {
        return rc;
    }

    // capture_pending_ implies no CodeFS exchange: it is set only without a
    // policy, a native title then skips the exchange (receiveGameMount), and a
    // Switch 1 title clears it before its exchange.
    if (!capture_pending_) {
        ounce::DomainEntry entries[ounce::MaxDomainEntries];
        u32 count = 0;
        GameMount final_mount(*memory_, mount_config_);
        R_TRY(final_mount.snapshot(entries, count));
        if (containsEntry(entries, count, code_.address)) return 0;
    }
    endLaunch();
    completed_exits_++;
    if (auto_arm_pending_) {
        R_TRY(openPackage());
        if (state_ == State::WaitForInput) {
            R_TRY(waitForInput());
        }
        if (state_ == State::ParkGate) {
            return parkGate();
        }
    }
    return 0;
}

Result GameArm::pollSwitch1Refusal() {
    // Loader refuses a Switch 1 title whose package does not fit it (one
    // without a module Loader requires: rtld, subsdk0 or sdk) after it closes
    // the code mount, and creates no process. Without this, the launch would
    // stay armed until the title next ran.
    // Loader is no longer parked: it loads the title while this runs and
    // changes its domain under the walk. A snapshot that fails proves
    // nothing, so it neither ends the launch nor faults game arming.
    const u64 now = armGetSystemTick();
    if (refusal_next_tick_ && now < refusal_next_tick_) return 0;
    refusal_next_tick_ = now + armNsToTicks(Switch1RefusalPollNs);
    ounce::DomainEntry entries[ounce::MaxDomainEntries];
    u32 count = 0;
    GameMount final_mount(*memory_, mount_config_);
    if (R_FAILED(final_mount.snapshot(entries, count)) ||
        containsEntry(entries, count, code_.address)) {
        code_closed_tick_ = 0;
        return 0;
    }
    if (!code_closed_tick_) code_closed_tick_ = now;
    if (armTicksToNs(now - code_closed_tick_) < Switch1ProcessTimeoutNs) return 0;
    endLaunch();
    completed_exits_++;
    if (auto_arm_pending_) {
        R_TRY(openPackage());
        if (state_ == State::WaitForInput) {
            R_TRY(waitForInput());
        }
        if (state_ == State::ParkGate) {
            return parkGate();
        }
    }
    return 0;
}

void GameArm::endLaunch() {
    if (published_homebrew_program_) (void)publishHomebrewProgram(0);
    if (policy_package_) policy_package_->close();
    policy_package_.reset();
    boost_policy_pending_ = false;
    if (package_) {
        package_->close();
        (void)publishCodeFsDonor(0);
    }
    package_.reset();
    mount_.reset();
    gate_.reset();
    allow_bridge_process_ = false;
    status_.serial++;
    state_ = State::OpenPackage;
}

Result GameArm::restoreGate(Result result, State on_success) {
    if (on_success == State::WaitProcess && !active_title_) {
        // A failed park or first mount may not have yielded a title yet.
        // Let the next application continue through stock Loader, then
        // observe its exit before arming another launch.
        allow_bridge_process_ = true;
    }
    Result restore_result = gate_->restore(1);
    Result channel_result = memory_->restore();
    const Result cleanup_error = R_FAILED(restore_result) ? restore_result : channel_result;
    if (R_FAILED(cleanup_error)) {
        recovery_primary_result_ = result;
        recovery_target_ = on_success;
        last_restore_result_ = cleanup_error;
        status_.result = R_FAILED(result) ? result : cleanup_error;
        status_.phase = HenGamePhase_RecoveringGate;
        state_ = State::RecoveringGate;
        trace_.write(GameTracePoint_GateRecovery, cleanup_error,
                     gate_->diagnosticStep());
        return 0;
    }
    if (on_success != State::Fault) {
        trace_.write(GameTracePoint_GateRestored, 0, gate_->diagnosticStep());
        status_.result = result;
        resumeAfterRestore(on_success);
        return 0;
    }
    return result;
}

void GameArm::resumeAfterRestore(State target) {
    if (target == State::OpenPackage) {
        resetAfterFault();
        return;
    }
    if (target == State::WaitProcess) {
        status_.phase = HenGamePhase_WaitingForProcess;
    }
    state_ = target;
}

Result GameArm::recoverFault() {
    if (!gate_) {
        resetAfterFault();
        return 0;
    }
    return restoreGate(0, State::OpenPackage);
}

void GameArm::resetAfterFault() {
    endLaunch();
    memory_.reset();
    donor_build_.reset();
    wait_request_tick_ = 0;
    wait_process_tick_ = 0;
    recovery_primary_result_ = 0;
    recovery_target_ = State::Fault;
    last_restore_result_ = 0;
    status_.result = 0;
    status_.phase = HenGamePhase_OpeningPackage;
    state_ = State::OpenPackage;
    trace_.write(GameTracePoint_FaultRecovered);
}
