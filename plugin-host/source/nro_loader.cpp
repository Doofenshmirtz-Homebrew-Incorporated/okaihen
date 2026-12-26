// SPDX-License-Identifier: GPL-2.0-only
#include "nro_loader.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>

#include "crash_guard.hpp"
#include "host_api.hpp"
#include "nro_format.hpp"

namespace plugin_host {

namespace {

constexpr Result BadInput    = MAKERESULT(Module_Libnx, LibnxError_BadInput);
constexpr Result NotFound    = MAKERESULT(Module_Libnx, LibnxError_NotFound);
constexpr Result OutOfMemory = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
constexpr Result AlreadyInit = MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);

bool isFileOnSd(FsFileSystem* sd, const char* path) {
    FsDirEntryType type = FsDirEntryType_Dir;
    return sd && R_SUCCEEDED(fsFsGetEntryType(sd, path, &type)) &&
           type == FsDirEntryType_File;
}

bool endsWithNro(const char* name) {
    const size_t len = std::strlen(name);
    if (len < 5) return false;
    const char* ext = name + len - 4;
    return ext[0] == '.' &&
           (ext[1] == 'n' || ext[1] == 'N') &&
           (ext[2] == 'r' || ext[2] == 'R') &&
           (ext[3] == 'o' || ext[3] == 'O');
}

} // namespace

NroLoader::~NroLoader() {
    unloadAll();
    if (ro_initialized_) {
        ldrRoExit();
        ro_initialized_ = false;
    }
}

Result NroLoader::initialize() {
    if (ro_initialized_) return 0;
    const Result rc = ldrRoInitialize();
    if (R_SUCCEEDED(rc))
        ro_initialized_ = true;
    return rc;
}

void NroLoader::unloadAll() {
    for (size_t i = 0; i < MaxLoadedNros; i++) {
        if (modules_[i].active) {
            char name[KAIHEN_NRO_NAME_SIZE];
            std::memcpy(name, modules_[i].name, sizeof(name));
            (void)unloadModule(name);
        }
    }
}

int NroLoader::findModule(const char* name) const {
    if (!name || !name[0]) return -1;
    for (size_t i = 0; i < MaxLoadedNros; i++) {
        if (modules_[i].active && std::strcmp(modules_[i].name, name) == 0)
            return static_cast<int>(i);
    }
    return -1;
}

bool NroLoader::resolveNroPath(const char* name, char out_path[FS_MAX_PATH]) const {
    FsFileSystem* sd = hostApiSdCard();
    if (!sd || !name || !name[0]) return false;

    // 1. Per-plugin folder: /kaihen/plugins/<name>/<name>.nro
    std::snprintf(out_path, FS_MAX_PATH, "/kaihen/plugins/%s/%s.nro", name, name);
    if (isFileOnSd(sd, out_path)) return true;

    // 2. Flat file: /kaihen/plugins/<name>.nro
    std::snprintf(out_path, FS_MAX_PATH, "/kaihen/plugins/%s.nro", name);
    return isFileOnSd(sd, out_path);
}

/// Also removes the marker of a crash that a different build of the plugin had.
bool NroLoader::isQuarantined(const char* name, const char* file_sha256) const {
    FsFileSystem* sd = hostApiSdCard();
    if (!sd) return false;
    char path[FS_MAX_PATH] = {};
    std::snprintf(path, sizeof(path), "/kaihen/plugins/%s.nro.crash", name);
    if (!isFileOnSd(sd, path)) return false;
    FsFile file = {};
    if (R_FAILED(fsFsOpenFile(sd, path, FsOpenMode_Read, &file))) return true;
    char text[128] = {};
    u64 size = 0;
    const Result rc = fsFileRead(&file, 0, text, sizeof(text), FsReadOption_None, &size);
    fsFileClose(&file);
    if (R_FAILED(rc) || crashMarkerApplies(text, static_cast<size_t>(size), file_sha256))
        return true;
    if (R_SUCCEEDED(fsFsDeleteFile(sd, path))) fsFsCommit(sd);
    hostApiLog(name, "file changed since its crash: quarantine lifted");
    return false;
}

bool NroLoader::isManual(const char* name) const {
    FsFileSystem* sd = hostApiSdCard();
    if (!sd) return false;
    char path[FS_MAX_PATH] = {};
    std::snprintf(path, sizeof(path), "/kaihen/plugins/%s/flags/manual.flag", name);
    return isFileOnSd(sd, path);
}

bool NroLoader::hasConflictingNso(const char* name) const {
    FsFileSystem* sd = hostApiSdCard();
    if (!sd || !name || !name[0]) return false;
    char path[FS_MAX_PATH] = {};
    std::snprintf(path, sizeof(path), "/kaihen/plugins/%s/flags/manual.flag", name);
    if (isFileOnSd(sd, path)) return false;
    std::snprintf(path, sizeof(path), "/kaihen/plugins/%s/%s.nso", name, name);
    if (isFileOnSd(sd, path)) return true;
    std::snprintf(path, sizeof(path), "/kaihen/plugins/%s.nso", name);
    return isFileOnSd(sd, path);
}

void NroLoader::scanAndLoadAll() {
    FsFileSystem* sd = hostApiSdCard();
    if (!sd) return;

    FsDir dir = {};
    if (R_FAILED(fsFsOpenDirectory(sd, "/kaihen/plugins",
                                   FsDirOpenMode_ReadDirs | FsDirOpenMode_ReadFiles, &dir)))
        return;

    char candidates[MaxLoadedNros][KAIHEN_NRO_NAME_SIZE] = {};
    size_t count = 0;
    FsDirectoryEntry entry = {};
    s64 total = 0;
    while (count < MaxLoadedNros &&
           R_SUCCEEDED(fsDirRead(&dir, &total, 1, &entry)) && total == 1) {
        if (entry.name[0] == '.' || entry.name[0] == '\0')
            continue;
        char mod_name[KAIHEN_NRO_NAME_SIZE] = {};
        if (entry.type == FsDirEntryType_File && endsWithNro(entry.name)) {
            const size_t base_len = std::strlen(entry.name) - 4;
            if (base_len == 0 || base_len >= KAIHEN_NRO_NAME_SIZE)
                continue;
            std::memcpy(mod_name, entry.name, base_len);
            mod_name[base_len] = '\0';
        } else if (entry.type == FsDirEntryType_Dir) {
            if (std::strlen(entry.name) >= KAIHEN_NRO_NAME_SIZE)
                continue;
            char sub[FS_MAX_PATH] = {};
            std::snprintf(sub, sizeof(sub), "/kaihen/plugins/%s/%s.nro", entry.name, entry.name);
            if (!isFileOnSd(sd, sub))
                continue;
            std::snprintf(mod_name, sizeof(mod_name), "%s", entry.name);
        } else {
            continue;
        }

        // Deduplicate if both flat and folder copy exist.
        bool dup = false;
        for (size_t i = 0; i < count; i++) {
            if (std::strcmp(candidates[i], mod_name) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            std::memcpy(candidates[count++], mod_name, KAIHEN_NRO_NAME_SIZE);
        }
    }
    fsDirClose(&dir);

    for (size_t i = 0; i < count; i++) {
        if (isManual(candidates[i])) {
            hostApiLog(candidates[i], "skipped (manual.flag)");
            continue;
        }
        const Result rc = loadModule(candidates[i], true);
        char msg[96] = {};
        std::snprintf(msg, sizeof(msg), "boot load rc=0x%x", static_cast<unsigned>(rc));
        if (R_FAILED(rc)) hostApiLogProblem(candidates[i], msg);
        else hostApiLog(candidates[i], msg);
    }
}

Result NroLoader::loadModule(const char* name, bool boot) {
    if (!name || !name[0] || std::strlen(name) >= KAIHEN_NRO_NAME_SIZE)
        return BadInput;
    if (!ro_initialized_) {
        const Result rc = initialize();
        if (R_FAILED(rc)) return rc;
    }
    if (const int loaded = findModule(name); loaded >= 0) {
        if (!modules_[loaded].stopped) return AlreadyInit;
        const Result rc = unloadModule(name);
        if (R_FAILED(rc)) return rc;
    }
    if (hasConflictingNso(name)) {
        hostApiLogProblem(name, "not loaded: conflicting .nso present");
        return BadInput;
    }

    int free_slot = -1;
    for (size_t i = 0; i < MaxLoadedNros; i++) {
        if (!modules_[i].active) {
            free_slot = static_cast<int>(i);
            break;
        }
    }
    if (free_slot < 0) return OutOfMemory;

    char path[FS_MAX_PATH] = {};
    if (!resolveNroPath(name, path))
        return NotFound;

    FsFileSystem* sd = hostApiSdCard();
    FsFile f = {};
    Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &f);
    if (R_FAILED(rc)) return rc;

    s64 file_size = 0;
    rc = fsFileGetSize(&f, &file_size);
    if (R_FAILED(rc) || file_size < static_cast<s64>(NroHeaderSize) ||
        static_cast<u64>(file_size) > NroMaxImageSize) {
        fsFileClose(&f);
        return R_FAILED(rc) ? rc : BadInput;
    }

    const size_t buf_size = alignPage(static_cast<size_t>(file_size));
    (void)hostApiEnsureHeapFree(buf_size + 0x20000);
    void* image_buf = memalign(NroPageSize, buf_size);
    if (!image_buf) {
        fsFileClose(&f);
        return OutOfMemory;
    }
    std::memset(image_buf, 0, buf_size);

    u64 bytes_read = 0;
    rc = fsFileRead(&f, 0, image_buf, static_cast<size_t>(file_size),
                    FsReadOption_None, &bytes_read);
    fsFileClose(&f); // Close SD file BEFORE ldrRoLoadNro (no locked SD files).
    if (R_FAILED(rc) || bytes_read != static_cast<u64>(file_size)) {
        std::free(image_buf);
        return R_FAILED(rc) ? rc : MAKERESULT(Module_Libnx, LibnxError_IoError);
    }

    u8 digest[SHA256_HASH_SIZE];
    sha256CalculateHash(digest, image_buf, static_cast<size_t>(file_size));
    char sha256[ounce::PluginGuardHashHexLen + 1] = {};
    ounce::formatSha256Hex(digest, sha256);
    if (isQuarantined(name, sha256) && boot) {
        std::free(image_buf);
        hostApiLogProblem(name, "not loaded: it crashed (.nro.crash)");
        return BadInput;
    }

    NroHeaderInfo hdr = {};
    if (!parseNroHeader(static_cast<const uint8_t*>(image_buf),
                        static_cast<size_t>(file_size), &hdr)) {
        std::free(image_buf);
        return BadInput;
    }

    const size_t bss_alloc_size = alignPage(hdr.bss_size ? hdr.bss_size : NroPageSize);
    (void)hostApiEnsureHeapFree(bss_alloc_size);
    void* bss_buf = memalign(NroPageSize, bss_alloc_size);
    if (!bss_buf) {
        std::free(image_buf);
        return OutOfMemory;
    }
    std::memset(bss_buf, 0, bss_alloc_size);

    u64 mapped_base = 0;
    rc = ldrRoLoadNro(&mapped_base,
                      reinterpret_cast<u64>(image_buf), hdr.image_size,
                      reinterpret_cast<u64>(bss_buf), bss_alloc_size);
    if (R_FAILED(rc)) {
        std::free(bss_buf);
        std::free(image_buf);
        return rc;
    }

    crashModuleMap().registerModule(name, mapped_base, hdr.image_size + bss_alloc_size,
                                    sha256);

    KaihenPluginDesc desc = {};
    auto entry = reinterpret_cast<KaihenNroEntryFn>(static_cast<uintptr_t>(mapped_base));
    rc = entry(hostApiTable(), &desc);
    if (R_SUCCEEDED(rc) && desc.init) {
        rc = desc.init(hostApiTable(), &desc.context);
    }
    if (R_FAILED(rc)) {
        mux_.unregisterService(name);
        hostApiJoinPluginThreads(name);
        crashModuleMap().unregisterModule(name);
        if (R_SUCCEEDED(ldrRoUnloadNro(mapped_base))) {
            std::free(bss_buf);
            std::free(image_buf);
        }
        return rc;
    }

    // If the plugin supplied a descriptor handler without calling service_register,
    // register it into IpcMux automatically.
    if (desc.handle_command && !mux_.hasService(name)) {
        rc = mux_.registerService(name, nullptr, desc.handle_command,
                                  desc.on_session_closed, desc.context);
        if (R_FAILED(rc)) {
            if (desc.shutdown) desc.shutdown(desc.context);
            hostApiJoinPluginThreads(name);
            crashModuleMap().unregisterModule(name);
            if (R_SUCCEEDED(ldrRoUnloadNro(mapped_base))) {
                std::free(bss_buf);
                std::free(image_buf);
            }
            return rc;
        }
    }

    LoadedNroModule& mod = modules_[free_slot];
    std::memset(&mod, 0, sizeof(mod));
    mod.active = true;
    std::snprintf(mod.name, sizeof(mod.name), "%s", name);
    mod.mapped_base = mapped_base;
    mod.mapped_size = hdr.image_size + bss_alloc_size;
    mod.image_buf = image_buf;
    mod.bss_buf = bss_buf;
    mod.desc = desc;
    return 0;
}

Result NroLoader::unloadModule(const char* name) {
    const int idx = findModule(name);
    if (idx < 0) return NotFound;

    LoadedNroModule& mod = modules_[idx];
    if (!mod.stopped) {
        mux_.unregisterService(mod.name);
        if (mod.desc.shutdown) {
            mod.desc.shutdown(mod.desc.context);
        }
        hostApiJoinPluginThreads(mod.name);
        crashModuleMap().unregisterModule(mod.name);
        mod.stopped = true;
    }

    const Result rc = ldrRoUnloadNro(mod.mapped_base);
    if (R_FAILED(rc)) {
        // Keep buffers alive while RO owns them (matches plugin_payload.c invariant).
        hostApiLogProblem(mod.name, "stopped, but RO did not unmap it");
        return rc;
    }
    std::free(mod.bss_buf);
    std::free(mod.image_buf);
    std::memset(&mod, 0, sizeof(mod));
    return 0;
}

Result NroLoader::reloadModule(const char* name) {
    if (findModule(name) >= 0) {
        const Result urc = unloadModule(name);
        if (R_FAILED(urc)) return urc;
    }
    return loadModule(name);
}

u32 NroLoader::moduleCount() const {
    u32 count = 0;
    for (const auto& m : modules_)
        if (m.active) count++;
    return count;
}

bool NroLoader::moduleNameAt(u32 index, char out[KAIHEN_NRO_NAME_SIZE]) const {
    if (!out) return false;
    u32 seen = 0;
    for (const auto& m : modules_) {
        if (!m.active) continue;
        if (seen == index) {
            std::memcpy(out, m.name, KAIHEN_NRO_NAME_SIZE);
            return true;
        }
        seen++;
    }
    return false;
}

bool NroLoader::isLoaded(const char* name) const {
    const int index = findModule(name);
    return index >= 0 && !modules_[index].stopped;
}

} // namespace plugin_host
