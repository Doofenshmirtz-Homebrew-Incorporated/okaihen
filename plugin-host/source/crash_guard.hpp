// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <cstring>

namespace plugin_host {

constexpr size_t CrashMapCapacity = 16;
constexpr size_t CrashNameCapacity = 32;

struct CrashModuleEntry {
    bool active;
    char name[CrashNameCapacity];
    uint64_t base;
    uint64_t size;
};

/// Tracks mapped [base, base + size) ranges of loaded .nro modules so
/// exceptions can attribute a faulting PC to its exact module and offset.
class CrashModuleMap {
  public:
    void clear() { std::memset(entries_, 0, sizeof(entries_)); }

    bool registerModule(const char* name, uint64_t base, uint64_t size) {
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

    bool resolve(uint64_t pc, char out_name[CrashNameCapacity], uint64_t* out_offset) const {
        for (const auto& e : entries_) {
            if (e.active && pc >= e.base && pc - e.base < e.size) {
                if (out_name) std::memcpy(out_name, e.name, CrashNameCapacity);
                if (out_offset) *out_offset = pc - e.base;
                return true;
            }
        }
        return false;
    }

  private:
    CrashModuleEntry entries_[CrashMapCapacity] = {};
};

CrashModuleMap& crashModuleMap();
void crashGuardSetFsRoot(uint32_t fs_root_handle);

} // namespace plugin_host
