# kaiHEN Upgrade Roadmap

Concrete upgrades on the `kaiHEN` side (`/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen`) to improve universal game booting, resource limits, dumping, and crash diagnostics.

## 1. Native Loader Boot + Full-HIPC `romfs-subsdk.nso`
- **Status:** `setNextPackage` / `armNextLaunch` already implemented in `hen/source/game_arm.cpp` (`@Sdcard:/kaihen/bin/game/next.nsp`); pending hardware verification.
- **Upgrade:** Port `nup-loader`'s universal SVC/HIPC core (`svc_entry.s` + `svc_hipc.c` + `nupvfs.nso` client) into `programs/romfs-subsdk`.
- **Benefit:** OS `Loader` natively maps target `rtld`/`main`/`subsdk*`/`sdk` with zero userland ELF relocation, zero `nup-loader` heap/TLS friction, and full RomFS + SD saves + DLC + `sm_proxy_` support.

## 2. Dynamic `NPDM` Memory-Cap Control (`system_resource_size`) & Multi-Profile `SignedPolicy`
- **Direct control over `system_resource_size` (NO Loader exploit required):**
  - Only the `ACID` block inside `main.npdm` is RSA-2048-PSS signed; `code_verification_data` is checked against `acid->modulus` (which remains intact from the donor).
  - The 0x80-byte `META` (`Npdm`) header is **unsigned**, including:
    - `system_resource_size` (`+0x14`, 2 MiB-aligned, up to `SystemResourceSizeMax` — `0x1FE00000` / `510 MiB` on HOS)
    - `main_thread_stack_size` (`+0x1C`)
    - `main_thread_priority` (`+0x0E`) and `default_cpu_id` (`+0x0F`, bounded by `ACID` KAC)
    - `flags0` (`+0x0C`: `AddressSpace`, `OptimizeMemoryAllocation`, `DisableDeviceAddressSpaceMerge`)
  - **Action:** Patch `npdm->system_resource_size` in `common/policy_package.cpp` (`writeExeFsPackage`) / `next.nsp` builder to `max(donor, target)` (e.g. `128 MiB` / `0x8000000`) so low-cap donors (e.g. `64 MiB` Fire Emblem) satisfy high-cap targets (e.g. `96 MiB` XCX).
- **Multi-profile `SignedPolicy` cache (for signed `ACID` fields):**
  - Fields inside signed `ACID` (`program_id_min..max`, `pool_partition`, `FAC`, `SAC`, `KAC`) cannot be modified without owning `Loader`.
  - Cache multiple captured donor `SignedPolicy` files (Sw1 vs Sw2, broad `SAC` donors) and select the best match per target.

## 3. Zero-Hack `KaiDump` Multi-Program & Key Dumping
- **Problem:** `KaiDump` loses Switch 2 update keys outside the target game and hits `exefs-index-map-current-invalid` when launched inside multi-program donors.
- **Option A (cleanest, zero FS memory pokes):** Add a one-shot `armNextLaunch` mode targeting `KaiDump.nro` for the next HOME game launch — launching the target game drops straight into `KaiDump` inside that exact game's process, giving native `cmd 205(0)` / `cmd 205(1)` and unlocked keys automatically.
- **Option B (any-donor):** Expose a `kaiHEN` IPC helper backed by `kaiHEN`'s live `FS` process R/W to snapshot/restore `FS`'s `ProgramIndexMap` safely when dumping from a multi-program donor.

## 4. Automatic Crash Decoder (`creport`-lite)
- **Problem:** Retail games overwrite `nn::os::SetUserExceptionHandler`, leaving `nup-loader` blind on `2168-0002` Data Aborts until `erpt` is inspected manually.
- **Upgrade:** Add a `kaiHEN` command or small plugin using `erpt` / `pm:dmnt` to decode `/kaihen/last_erpt.bin` automatically into `PC`, `LR`, `FAR`, `ESR`, registers, and `module+offset` written to `/kaihen/logs/last_crash.txt`.

## 5. Research Track: `Loader` Process Takeover / Privilege Escalation
- **Reality check:** Controlling `exefs.nsp` (`main.npdm` + NSOs) via the `fsp-ldr` gate gives a direct attacker-controlled input surface into `Loader`, **not** automatic code execution in `Loader`.
- **Attack surface inside `Loader`:**
  - `main.npdm` (`META` / `ACID` / `ACI0`) subregion and bounds parser
  - NSO header validation, `DecideAddressSpaceLayout`, and `svcMapProcessMemory` math
  - In-process LZ4 and Zstd+BIC (`Flag_UseZbicCompression`) decompressors (Switch 2 firmware 23.x `Loader` binary)
- **What owning `Loader` would unlock:**
  - Bypass `ValidateAcidSignature` and `TestCapability` -> arbitrary `ProgramId`, arbitrary `SAC` (no `sm_proxy_` needed), `AllowDebug`, arbitrary `KAC` (within kernel-enforced invariants).
  - Native IPS/ExeFS patching and `subsdk` injection for any title without donor `SignedPolicy` capture.
- **Limits:** `Loader` is still EL0 userland (does not grant EL1 kernel execution or TrustZone/SPL bypass).
