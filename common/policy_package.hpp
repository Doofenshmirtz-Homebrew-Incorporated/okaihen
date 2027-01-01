// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstring>
extern "C" {
#include <switch/types.h>
#include <switch/result.h>
}

namespace ounce {

constexpr u32 MinNativeSysResSize = 0x6000000u;  // 96 MiB (retail-proven Sw2 cap)
constexpr u32 MaxNativeSysResSize = 0x1fe00000u; // HOS SystemResourceSizeMax (510 MiB)
constexpr u32 MinMainStackSize    = 0x100000u;   // 1 MiB

/// Decodes HenNextPackage::min_sysres_2mib (0 = default, 1..255 = N * 2 MiB,
/// clamped to MaxNativeSysResSize).
inline u32 decodeMinSysRes2MiB(u8 units_2mib, u32 default_bytes) {
    if (units_2mib == 0u) return default_bytes;
    const u64 bytes = static_cast<u64>(units_2mib) * 0x200000ull;
    return bytes > MaxNativeSysResSize ? MaxNativeSysResSize : static_cast<u32>(bytes);
}

/// Raises unsigned META header resource fields (system_resource_size +0x14,
/// main_thread_stack_size +0x1C) while leaving ACI0 and RSA-signed ACID intact.
inline void boostUnsignedMetaHeader(u8* meta, u32 size,
                                    u32 min_sysres = MinNativeSysResSize) {
    if (!meta || size < 0x80 || std::memcmp(meta, "META", 4) != 0)
        return;
    const u8 flags0 = meta[0x0c];
    const bool is64 = (flags0 & 1u) != 0;
    const u8 as_type = (flags0 >> 1) & 7u;
    // Loader only permits non-zero system_resource_size on 64-bit 39/42-bit AS.
    if (is64 && (as_type == 3u || as_type == 4u)) {
        u32 sysres = 0;
        std::memcpy(&sysres, meta + 0x14, sizeof(sysres));
        if (sysres < min_sysres)
            sysres = min_sysres;
        if (sysres > MaxNativeSysResSize) {
            sysres = MaxNativeSysResSize;
        } else {
            sysres = (sysres + 0x1fffffu) & ~0x1fffffu;
        }
        std::memcpy(meta + 0x14, &sysres, sizeof(sysres));
    }
    u32 stack = 0;
    std::memcpy(&stack, meta + 0x1c, sizeof(stack));
    if (stack < MinMainStackSize) {
        stack = MinMainStackSize;
        std::memcpy(meta + 0x1c, &stack, sizeof(stack));
    }
}

} // namespace ounce

struct SignedPolicy {
    static constexpr size_t Capacity = 0x2000;
    u8 bytes[Capacity] = {};
    u32 size = 0;
};

// Read the signed policy from an installed title through an initialized,
// borrowed fsp-ldr session. The caller keeps the root session open.
Result readSignedPolicy(Handle loader_root, u64 program_id, u8 storage_id,
                        u8 attributes, SignedPolicy* out);

// Read a signed policy saved on SD through an initialized FS root.
Result readSavedPolicy(Handle fs_root, const char* path, SignedPolicy* out);

// Save the policy separately so later HEN boots can rebuild the package from
// the current executable without another stock game launch.
Result saveSignedPolicy(Handle fs_root, const char* path, const SignedPolicy& policy);

// Build a flat ExeFS package with /main from SD and /main.npdm from policy.
/// Writes an ExeFS PFS0 containing `main` (copied from @p executable_path) and
/// `main.npdm` (@p policy). Only sets game-sized system_resource_size when
/// @p boost_meta is true (never for HEN or plugins, which share the small
/// system/applet pool). With @p marker_name, the package also gets a small file
/// of that name, by which LayeredFS tells it from the program's own code.
Result writeExeFsPackage(Handle fs_root, const char* executable_path,
                         const char* package_path, const SignedPolicy& policy,
                         bool boost_meta = false, const char* marker_name = nullptr);

// Build a policy-only PFS0 containing /main.npdm with unsigned META
// system_resource_size (+0x14) raised to at least min_sysres (leaving ACI0 and
// RSA-signed ACID untouched), for Loader Mount #1 exchange.
Result writePolicyOnlyPackage(Handle fs_root, const char* package_path,
                              const SignedPolicy& policy, u32 min_sysres);
