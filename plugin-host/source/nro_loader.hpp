// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>
#include <kaihen/plugin_nro.h>
#include "ipc_mux.hpp"

namespace plugin_host {

constexpr size_t MaxLoadedNros = 16;

struct LoadedNroModule {
    bool active;
    /// It was shut down, but RO could not unmap it. Its shutdown must not run
    /// again; unloading or loading it retries only the unmapping.
    bool stopped;
    char name[KAIHEN_NRO_NAME_SIZE];
    u64 mapped_base;
    size_t mapped_size;
    void* image_buf;
    void* bss_buf;
    KaihenPluginDesc desc;
};

/// Loads, unloads, and hot-reloads .nro plugins via kaiHEN's patched ldr:ro.
/// Reads every .nro completely into heap memory and closes the SD file before
/// calling ldrRoLoadNro so SD files can be overwritten freely without reboot.
class NroLoader {
  public:
    explicit NroLoader(IpcMux& mux) : mux_(mux) {}
    ~NroLoader();
    NroLoader(const NroLoader&) = delete;
    NroLoader& operator=(const NroLoader&) = delete;

    Result initialize();
    void unloadAll();

    /// Scans /kaihen/plugins for *.nro and <name>/<name>.nro and loads each
    /// non-quarantined, non-manual module.
    void scanAndLoadAll();

    /// At boot, a plugin that crashed is refused until its file changes.
    Result loadModule(const char* name, bool boot = false);
    Result unloadModule(const char* name);
    Result reloadModule(const char* name);

    u32 moduleCount() const;
    bool moduleNameAt(u32 index, char out[KAIHEN_NRO_NAME_SIZE]) const;
    bool isLoaded(const char* name) const;

  private:
    int findModule(const char* name) const;
    bool resolveNroPath(const char* name, char out_path[FS_MAX_PATH]) const;
    bool isManual(const char* name) const;
    bool isQuarantined(const char* name, const char* file_sha256) const;
    bool hasConflictingNso(const char* name) const;

    IpcMux& mux_;
    bool ro_initialized_ = false;
    LoadedNroModule modules_[MaxLoadedNros] = {};
};

} // namespace plugin_host
