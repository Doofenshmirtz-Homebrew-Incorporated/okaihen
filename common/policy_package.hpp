// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>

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
