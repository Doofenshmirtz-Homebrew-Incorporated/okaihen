// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <cstring>
#include "../../common/plugin_boot_guard.hpp"

namespace plugin_host {

constexpr size_t CrashMapCapacity = 16;
constexpr size_t CrashNameCapacity = 32;

struct CrashModuleEntry {
    bool active;
    char name[CrashNameCapacity];
    uint64_t base;
    uint64_t size;
    char sha256[ounce::PluginGuardHashHexLen + 1]; ///< Of its file, or empty.
};

/// The name in a .nro.crash marker's `<name> <sha256>` line. The plugin's own
/// is in the marker's path, and may have characters that the line cannot.
constexpr char CrashMarkerTag[] = "sha256";

/// Whether a marker still applies to a plugin file with this hash. One without
/// a readable hash applies until it is removed.
inline bool crashMarkerApplies(const char* text, size_t size, const char* file_sha256) {
    ounce::PluginBootGuardEntry entry = {};
    return !ounce::parseLastGuardEntry(text, size, &entry) ||
           ounce::shouldQuarantinePlugin(entry, file_sha256);
}

/// Tracks mapped [base, base + size) ranges of loaded .nro modules so
/// exceptions can attribute a faulting PC to its exact module and offset.
class CrashModuleMap {
  public:
    void clear() { std::memset(entries_, 0, sizeof(entries_)); }

    bool registerModule(const char* name, uint64_t base, uint64_t size,
                        const char* sha256 = "") {
        if (!name || !name[0] || !base || !size)
            return false;
        unregisterModule(name);
        for (auto& e : entries_) {
            if (!e.active) {
                e.active = true;
                size_t i = 0;
                for (; i + 1 < CrashNameCapacity && name[i]; i++)
                    e.name[i] = name[i];
                e.name[i] = '\0';
                e.base = base;
                e.size = size;
                for (i = 0; i + 1 < sizeof(e.sha256) && sha256[i]; i++)
                    e.sha256[i] = sha256[i];
                e.sha256[i] = '\0';
                return true;
            }
        }
        return false;
    }

    void unregisterModule(const char* name) {
        if (!name || !name[0]) return;
        for (auto& e : entries_) {
            if (e.active && std::strcmp(e.name, name) == 0) {
                std::memset(&e, 0, sizeof(e));
                return;
            }
        }
    }

    const CrashModuleEntry* find(uint64_t address) const {
        for (const auto& e : entries_) {
            if (e.active && address >= e.base && address - e.base < e.size)
                return &e;
        }
        return nullptr;
    }

    /// The module that a fault belongs to: the one it happened in, or else
    /// the one that called there, as with a call through a null pointer or a
    /// host function that was given a bad argument.
    const CrashModuleEntry* findFault(uint64_t pc, uint64_t lr, uint64_t* out_offset) const {
        uint64_t address = pc;
        const CrashModuleEntry* entry = find(pc);
        if (!entry) {
            address = lr;
            entry = find(lr);
        }
        if (entry && out_offset) *out_offset = address - entry->base;
        return entry;
    }

  private:
    CrashModuleEntry entries_[CrashMapCapacity] = {};
};

CrashModuleMap& crashModuleMap();
void crashGuardSetFsRoot(uint32_t fs_root_handle);

} // namespace plugin_host
