# kaiHEN Capability Expansion & Entrypoint Reference

Recorded 2026-12-22. Evidence-backed map of ways to broaden kaiHEN capabilities on Switch 2, derived from the kaiHEN source tree (`civ7-fs-kaihen/kaihen`) and extracted firmware NPDMs (`Documentation/ns2research/evidence/modules/*/package.json` and `boot2.ProdBoot/startup-tables.json`).

## Current Privilege Boundary

Today kaiHEN owns:
- **FS process** (reserved-gap race): arbitrary FS RAM R/W, FS root (`fsp-srv`), `fsp-ldr` gate (intercepts `Loader`'s code mounts), and FS's SM session (exposed to HEN, plugins, and homebrew via `hen/source/sm_proxy.cpp`).
- **RO (`0400000000000037`)**: replaced via `pm:shell` + `fsp-ldr` gate; owns `ldr:ro`, `ro:dmnt`, `ro:1` and SVCs `0x73`–`0x78` (`SetProcessMemoryPermission`, `MapProcessMemory`, `QueryProcessMemory`, `MapProcessCodeMemory`). Cannot map `Normal` (heap) memory because `svcMapProcessMemory` requires `CanMapProcess`.
- **HEN and plugins**: run under `migration` (`040000000000003a`) signed `ACID` (`mig:usr` registration, minimal SVCs: `0x51`/`0x52` only).

---

## Tier 1: Zero-Exploit Entrypoints (Ready Now)

### 1A. FS SM Proxy Probe Results (Hardware-Verified 2026-12-22)
Probed via `programs/sm-probe/sm-probe.nro` through `HenHomebrewCommand_GetServiceManager` (`hen/source/sm_proxy.cpp`). **Result: 45/49 OK, 0 DENIED (`sm:NotAllowed`), 4 `MAX_SESSIONS` (`sm:OutOfSessions`), 0 hangs.**

This proves FS's SM session has wildcard (`*`) service access. **No donor handle-broker process is needed for SM services.**

- **OK (45):**
  - Clocks / Power / Thermal / Bus: `clkrst`, `fan`, `bpc`, `tc`, `ts`, `powctl`, `psm`, `bpmpmr:m`, `i2c`, `gpio`, `pwm`, `pinmux`, `pcie`
  - PM / Loader / Content / Crypto: `pm:shell`, `pm:dmnt`, `pm:bm`, `ldr:shel`, `ldr:cmpt`, `pgl`, `es`, `ncm`, `lr`, `avm`, `nim`, `spl:`, `spl:nv`, `spl:mig`
  - GPU / Capture / Display: `nvdrv:s`, `nvdrvdbg`, `gpuk:drv`, `tsec:m`, `vi2:m1`, `vi2:m2`, `adraw:m`, `adraw:a`, `caps2:s`, `caps2:r`
  - Crash / System: `erpt:r`, `erpt:c`, `fatal:p`, `fatal:u`, `ovln:snd`, `ns:su`, `ns:dev`, `spsm`
- **`MAX_SESSIONS` (`sm:OutOfSessions`, 4 — not denied, session slots full):** `pm:info`, `spl:es`, `host1x`, `gsv:m`.

**Immediate unlocks from this probe alone (zero HEN changes):**
- Native Switch 2 `sys-clk` / fan / thermal / power control (`clkrst`, `fan`, `tc`, `ts`, `powctl`, `psm`, `bpmpmr:m`).
- Automatic crash report decoder (`erpt:r`) and `creport` (`erpt:c`) to HEN (`erpt:r`) return channel.
- Direct `ldr:shel` and `ldr:cmpt` access, plus direct GPU/driver surfaces (`gpuk:drv`, `nvdrvdbg`, `tsec:m`, `pcie`, `ns:dev`).

Because FS SM is wildcard, **donor processes (`pm:shell` + `fsp-ldr` gate) are only needed for KAC-gated capabilities** (SVCs, `DebugFlags`, MMIO, IRQs) that cannot be proxied over SM—chiefly `creport` (`DebugFlags=2` + Debug read SVCs), `am` (`svcSetProcessActivity`), and MMIO/register donors (`Bus`, `nvservices`, `nvkernel`, `pcie`).

### 1B. Unsigned `NPDM` `META` Patching (Already Implemented)
In `common/policy_package.cpp` (`boostUnsignedMetaHeader`, called from `writeExeFsPackage` when `boost_meta=true` and `writePolicyOnlyPackage`):
- Only `ACID` is RSA-2048-PSS signed; the 0x80-byte `META` header is unsigned.
- Already raises `system_resource_size` (`+0x14`, min 96 MiB / up to `0x1FE00000` / 510 MiB on 64-bit 39/42-bit AS) and `main_thread_stack_size` (`+0x1C`, min 1 MiB) without owning `Loader`.
- Remaining unsigned `META` knobs if ever needed: `main_thread_priority` (`+0x0E`), `default_cpu_id` (`+0x0F`, within `ACID` KAC bounds), `flags0` (`+0x0C`).

### 1C. Multi-Policy Sysmodule Donor Spawning
`PluginLauncher::startRo()` (`hen/source/plugin_launcher.cpp:661-685`) and `RoReloader::replaceRunning()` (`hen/source/ro_reloader.cpp:156-175`) prove that `pm:shell` + `fsp-ldr` gate can launch a custom `main` under **any** `BuiltInSystem` program's signed `ACID`—even while the stock sysmodule is already running (as long as the custom binary does not collide on already-registered SM service names).

This unlocks **KAC-gated capabilities** (SVCs, `DebugFlags`, MMIO, IRQs) that SM proxying cannot provide, plus any SAC-gated service that FS's SM session lacks.

| Donor Module | Program ID | In `boot2`? | Key KAC Capabilities (SVCs / Flags / MMIO) | Key SAC Services | Rendezvous / IPC Notes |
|---|---|---|---|---|---|
| `creport` | `0400000000000036` | **No** (on-demand) | `DebugFlags=2` (**`ForceDebugProd`**, bit 1 — NOT `ForceDebug` bit 2); `0x60` `DebugActiveProcess`, `0x63` `GetDebugEvent`, `0x67` `GetDebugThreadContext`, `0x69` `QueryDebugProcessMemory`, `0x6a` `ReadDebugProcessMemory`, `0x6d` `GetDebugThreadParam` (no `0x6b` write) | `caps2:s`, `csrng`, `erpt:c`, `fatal:u`, `pgl` | **Verified 2026-12-22:** `ldr:shel` A-buffer args + `erpt:c`→`erpt:r` relay round-trip works (`fetch=0x0`). `svcDebugActiveProcess` on a running process returns `0xfa01` (`InvalidState`) because `ForceDebugProd` only allows `State_Crashed`. |
| `am` | `0400000000000023` | Yes | `0x4f` `SetProcessActivity` (freeze/unfreeze any process), `0x48`/`0x49` `MapPhysicalMemoryUnsafe` | `fsp-srv`, `vi2:m2`, `adraw:m`, `apm:sys`, `gsv:m`, `spsm`, `spl:`, `nvdrv:s`, `ovln:snd`, `ns:su` | **Verified 2026-12-22:** `am-helper.nso` runs resident (`pid=221`, `prog=0400000000000023`) alongside stock `am` (`pid=158`) with `appletAE` in space 2. No `SdCard` bit in `fs_access`. |
| `ptm.prod` | `0400000000000010` | Yes | `0x55` `QueryIoMapping`, `0x56`–`0x5c` DevAS, 2 MMIO (`0x00d280000` RO, `0x0039c0000` RW) | `bpc`, `bpmpmr:m`, `clkrst`, `dt`, `erpt:c`, `gpio`, `hshl:*`, `i2c`, `ins:r`, `pinmux`, `pm:bm`, `psc:m`, `psm`, `pwm`, `rtc`, `set:cal`, `set:sys`, `time:su`, `usb:pm`, `srepo:u` | **Verified 2026-12-22 (`pid=243`):** `ptm-probe.nso` via `srepo:u` (`1193` B), 2/2 `SVC 0x55` OK (`soctherm_ro` IO RO, `pwm_tachometer` IO RW), **22/22 SAC connects OK**, `pm:bm` cmd `0` `boot_mode=0`. |
| `pgl` | `0400000000000042` | Yes | Standard | `fsp-srv`, `ldr:shel`, `pm:shell`, `lr` | **Has `fsp-srv` + `0x40`/`0x41`/`0x43`**. |
| `es` | `0400000000000033` | Yes | Standard | `fsp-srv`, `spl:es`, `es`, `set:cal` | **Has `fsp-srv` + `0x40`/`0x41`/`0x43`**. |
| `ns` | `040000000000001f` | Yes | Standard | `fsp-srv`, `es`, `ncm`, `lr`, `avm`, `nim`, `arp:w`, `ns:su`, `pl:s`, `acc:e` | **Has `fsp-srv` + `0x40`/`0x41`/`0x43`**. |
| `cmptldr` | `0400000000000052` | Yes (normal only) | `0x74`/`0x75` `MapProcessMemory` | `ldr:cmpt` | Has `0x40`/`0x41`/`0x43`, no `fsp-srv`. Receives target process handle + 88-byte image record on Switch 1 / compat launches. |
| `Bus` | `040000000000000a` | Yes | `0x4e` `ReadWriteRegister`, `0x55`–`0x5a`/`0x5c`–`0x5f`, 3 MapRange + 24 MapIoPage MMIO, 10 InterruptPairs (19 IRQs) | `clkrst`, `bpmpmr:i`, `dt`, `fatal:u`, `psc:m`, `set:sys`; registers `led` (unused by stock Bus) | **Verified 2026-12-22 (`pid=222`):** `bus-probe.nso` registers `led` (space 1, `59/59` lines), 27/27 `SVC 0x55` OK, 14/14 pinmux MMIO reads OK; `SVC 0x4e` (`mask=0`) returned `0x4201` (`NotImplemented`) on all 9 PMC/MC candidates. |
| `tsec.autogen` | `040000000000008d` | Yes | `0x55`–`0x5c`, 2 MapIoOrNormalRange (`0x15500000`, `0x80d00000`), 1 IRQ | `spl:nv`, `host1x`, `psc:m`, `srepo:u` | **Verified 2026-12-22 (`pid=221`):** `tsec-probe.nso` over `srepo:u` (`646` B), 2/2 `SVC 0x55` OK (`0x15500000` IO, `0x80d00000` Normal), `spl:nv`/`psc:m`/`fatal:u`/`lm` open OK. **Do NOT CPU-read `0x80d00000`** (TSEC GSC carveout triggers fatal hardware SError / `2162-0004`). |
| `nvservices` | `0400000000000019` | Yes | `0x55`–`0x5c`, `0x80`/`0x84`/`0x85`, `0x90` `MapInsecureMemory`, 29 MMIO, 3 IRQs | `gpuk:drv`, `clkrst`, `host1x` | Has `0x40`/`0x41`/`0x43`, no `fsp-srv`. |
| `nvkernel` | `040000000000004f` | Yes | `0x55`–`0x5c`, `0x80`–`0x85`, `0x90` `MapInsecureMemory`, 6 MMIO | `fatal:u`, `lm`, `set:sys`, `srepo:u` | Has `0x40`/`0x41`/`0x43`, no `fsp-srv`. |
| `boot2.ProdBoot` | `0400000000000008` | **No** (exits post-boot) | Standard | `fsp-srv`, `gpio`, `htc`, `lr`, `ncm`, `pm:bm`, `pm:shell`, `set:sys` | **Has `fsp-srv` + `0x40`/`0x41`/`0x43`**, not running after boot. |

**Handle-broker pattern (zero resident overhead):** for SAC-only capabilities (services FS cannot open), spawn a tiny donor process, open the target service handle(s), pass them to HEN via an `fsp-srv` rendezvous hook or unused SM space, and exit. Only SVC-gated helpers (`creport` for debug reads, `am` for `SetProcessActivity`, `Bus` for `ReadWriteRegister`) need to remain resident or be spawned on demand.

---

## Tier 2: HEN Runtime Extensions (No New Exploit)

- **`plugin-host.nso` + `.nro` plugin system**: replaces per-plugin `migration` processes with one resident host loading `.nro` plugins dynamically, eliminating the ~3 `mig` plugin ceiling and SD mount lock.
- **Safe Switch 1 / compat-mode hook via LayeredFS attach**: `ldr:cmpt` re-donation is **not safe** — `donate=0x00000000` succeeds even with stock `0x6fb0`/`0x6de0` wire framing, but breaks every Switch 1 `CreateProcess` with `2001-0114` (`0x0000e401`, `KernelError_InvalidHandle`) until reboot (hardware-confirmed 2026-12-22), so that path was removed. Instead, LayeredFS now injects the existing `attach` module (`/kaihen/bin/attach/subsdk`) into **64-bit `01`/`04` games** when `[modules] attach` is on; the module runs before `main`, gives RO the game's process handle (`KaihenRoCommand_AttachProcess`), and existing `ro:dmnt` application-memory commands map/read/write the game via `svcMapProcessMemory`. Stock `cmptldr` patches stay active. 32-bit Switch 1 games are not covered. See `HEN-STEP4-SURFACES.md` §1.
- **System-applet CodeFS / loose-`main` injection**: `Setting` (`040000000000100e`), `System` (`0400000000001000`), `Overlay` (`040000000000100c`) via `fsp-ldr`. (`Setting` `khen:usr` service space / `fsp-srv` bridge remains open.)
- **Multi-profile `SignedPolicy` cache & one-shot `KaiDump` arming**: see `KAIHEN-UPGRADES.md`.

---

## Tier 3: Privilege Escalation Targets (New Exploit Required)

1. **`Loader` process takeover**: HEN controls `exefs.nsp` (`main.npdm` + NSOs) supplied to `Loader` via `fsp-ldr`. Surfaces: `NPDM` bounds parser, NSO layout/mapping math, in-process LZ4 and Zstd+BIC (`ZBIC`) decompressors. Unlocks `ValidateAcidSignature` and `TestCapability` bypass (arbitrary `ProgramId`, `SAC`, `KAC`, `AllowDebug`, donorless ExeFS/IPS/subsdk). Remains EL0 userland.
2. **EL1 kernel / DMA via MMIO donors**: code execution under `nvservices` (29 MMIO), `nvkernel` (6 MMIO), `Bus` (3 MapRange + 24 MapIoPage MMIO), `pcie` (`040000000000001d`, 21 MMIO, 50 IRQs), or `host1x` (`0400000000000065`, 10 MMIO) reaches `CreateDeviceAddressSpace`, `MapDeviceAddressSpaceByForce`, `0x90` (`MapInsecureMemory`), and Switch 2 SVCs `0x80`–`0x85`—none reachable from `migration`.

---

## Recommended Implementation Order (Easiest to Hardest)

1. **Immediate (lowest effort, highest signal):**
   - Run an SM probe through existing `sm_proxy` (`clkrst`, `fan`, `bpc`, `spl:*`, `ldr:shel`, `es`, `erpt:r`, `vi2:m2`) to map what FS already grants for free.
   - Add unsigned `NPDM` `META` patching (`system_resource_size`, `main_thread_stack_size`) in `common/policy_package.cpp`.
2. **Next (small, clean IPC, reuses `startRo` pattern):**
   - `am` (`0400000000000023`) or `es`/`pgl`/`boot2` helper (all have `fsp-srv` + `0x40`/`0x41`/`0x43`; `am` immediately gives `svcSetProcessActivity` freeze/unfreeze).
   - Finish `plugin-host.nso` + `.nro` plugin host.
3. **Medium (high payoff, needs IPC relay):**
   - `creport` (`0400000000000036`) debug/heap reader (solves `ro:dmnt`'s no-heap wall; requires one-shot `.nsp` + `erpt:c`/`erpt:r` relay or replaced `erpt`/`fatal` rendezvous because `creport` lacks `fsp-srv` and `svcCreateSession`).
4. **Long-term research:**
   - `Loader` takeover (`NPDM`/NSO/ZBIC parser audit) and MMIO/kernel surface via `nvservices`/`Bus`/`pcie`.
