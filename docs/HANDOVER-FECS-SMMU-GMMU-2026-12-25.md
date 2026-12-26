# Handover: FECS-D20 Fast SMMU Dumper (v43–v48), GMMU v2 / SASS / TensorRT Analysis & GMMU-GSV Fixes

**Date:** 2026-12-25  
**Workspace:** `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/`  
**Staged binaries:** `/home/miella/Documents/ns2/civ7-fs-kaihen/kai-local/`  
**Hardware dumps:** `/home/miella/Documents/ns2/Load-inator/audit/stuff/`  
**Console state:** Clean post-run `9d85` + `GMMU-GSV` (`FECS RESULT: OK`, no reboot required).

---

## 1. Executive Summary

1. **Diagnosed and fixed FECS-D20 (`nvgpu-probe.nso` + `gpu-cmpt-probe.nro`) corruption & throughput bottleneck:**
   - Fixed 4 root causes that caused `gpupool-full-fea0.bin` to appear "garbled" and stalled/truncated ERPT reports.
   - Achieved a **~285× speedup** on live Switch 2 hardware: from ~247 reads/s (~90 min for 20 blocks) to **66,000–72,500 reads/s** (~14–17 s for a full 0..14 GiB sweep + 38–44 × 64 KiB dense dump).
2. **Mapped the GPU's Tegra239 SMMU IOVA surface & walked live GA10F GMMU v2 page tables:**
   - Proved FECS `method 0x67` (`sysncoh`) addresses traverse the **Tegra239 SMMU** (~306 MiB readable across 76 windows in `0..0x0380000000`; unmapped IOVAs return `0xffffffff` with `PFB_MMU_FAULT_STATUS = 0`).
   - **CRITICAL HARDWARE HAZARD FOUND:** Reading inside **WPR1 (`0x0080000000..0x00807fffff`)** stalls FECS `xdld` (`HOST_INT_STATUS = 0x00010000`) and requires a console reboot. Always skip `[0x0080000000..0x0082000000)`.
   - Dumped and offline-decoded:
     - **6 live `0xC76F` channels + 9 RAMIN instance blocks + `0xC7B5` CE pushbuffers** (`gpupool-full-db4d.bin`).
     - **Complete 5-level GA10F GMMU v2 page tables** (`0x00dea11000` & `0x00dea01000`, 0 missing PT pages) + **2 MiB of live Ampere SM 8.6 SASS shaders** (`0x00de800000..0x00de9fffff`: 107,608 non-zero 128-bit slots, 395 `EXIT`, 168 `HMMA` Tensor Core ops) (`gpupool-full-33e9.bin`).
     - **Live NVIDIA TensorRT (`pwgen::KArray` / `generatedNativePointwise`) + 4 `AMPERE_COMPUTE_B` (`0xC7C0`) pushbuffers** (`0xdf600000`..`0xdf780000`), dark-mode RGBA8888 framebuffer (`0x00f0000000`), and 28 MiB RO constant-pattern table (`0x0060000000`) (`gpupool-full-5628.bin`).
3. **Fixed 4 bugs in `GMMU-GSV` (`probe_gmmu.c`)** that caused `root cmd1 TIPC = 0x0000e401` (`ResultInvalidHandle`), stack OOB on `.out_handles`, handle double-close, and missing `tmemCloseHandle`. Added native `gpuk:gsv` GMMU map proof (`KGsv101` + `KGsv12` + `KGsv211` + `KGsv202`) alongside Phase 4 `nvdrv:t` `AllocAsEx`.
4. **Upgraded `nvgpu-probe.nso` to v48** for dynamic discovery & dumping of all `>= 0x01_0000_0000` (>4 GiB) SMMU windows (auto-adapting across reboots).

---

## 2. Files Modified & Created

### A. Donor: `nvgpu-probe` (`programs/donors/nvgpu-probe/source/`)

1. **`main.cpp`**
   - Replaced `chunk_idx % 98` ERPT `ErrorCode` generation with a strictly monotonic `static u32 g_erpt_seq = 0;` (`publishViaErptChunked` / `nvgpuAuditPublishRaw`) so `erpt:c` never deduplicates/collides segments (`0x63 % 98 == 1`, `0x64 % 98 == 2` previously dropped/overwrote segments).
   - Added explicit error logging for `smGetService("erpt:c")`, cmd 15, cmd 10, and cmd 40 failures.

2. **`fecs_common.hpp`**
   - Added fast spin-poll helpers avoiding 1 ms `svcSleepThread` sleeps between every MMIO read:
     - `pollRegFast(...)`
     - `pollRegChangedFast(...)`
     - `writeDmemVia2fFast(...)` (reuses an upfront-armed `D[0xe4c]` scratch index, eliminating redundant `method 0x2e` + `HOST_INT_STATUS` round-trips per word).
   - Verified on live hardware at **65,991–72,469 reads/s** (~285× faster than the legacy ~247 reads/s path).

3. **`fecs_ext_read_audit.cpp` (Mode 20 — now at v48)**
   - **Fixed segment size / alignment bug:** Changed `kSegWords` from `0xfffeu` (256 KiB − 8 B, which previously exceeded the 64 KiB ERPT binary attachment limit and misaligned blocks) to exact **64 KiB (`kSegWords = 0x4000u`, `static u32 seg[0x4001]`, `65,540 B` = `0x10004 B`)** with 4-byte self-identifying magic `0x5a000000u | (b & 0x00ffffffu)` where `PA = b << 16`.
   - **Fixed 40-bit addressing:** `METHOD_DATA = 0xC0000000u | static_cast<u32>((pa >> 32) & 0xffu)` (previously an overwritten v43 dropped the upper 8 bits, wrapping `>= 4 GiB` reads down to `< 4 GiB`).
   - **Fixed out-of-bounds `hit[]` bug** from an overwritten v43 (`hit[262144]` indexed up to `263072`). Now strictly bounded at `kTotalBlks = 229376u` (`0..0x0380000000`, 14 GiB).
   - **Added WPR1 skip:** Skips `[0x0080000000..0x0082000000)` (`kWprSkipLo = 0x008000u`, `kWprSkipHi = 0x008200u`) to prevent FECS `xdld` stalls.
   - **Fast-path self-test + clean reset:** Arms `D[0xe4c]` once upfront, verifies 2 consecutive reads of `NVRM` (`0x0083090000 == 0x4e56524d`), falls back to slow path if mismatched, and cleanly resets `D[0xe4c] = 0` via `method 0x2e arg=0` before exit so the post-disable gate check passes.
   - **v48 Phase A & Phase B (current staged build):**
     - **Phase A (~3.2 s):** Full `0..0x0380000000` 64 KiB-stride sweep. **Unconditionally logs ALL `>= 0x01_0000_0000` (`[smmu-hi]`) windows** (no longer hidden behind a 64-line truncation cap) plus the first 16 `< 4 GiB` windows and totals.
     - **Phase B (~10 s, cap 44 × 64 KiB segments):** Dynamically dumps from whatever `>= 0x01_0000_0000` SMMU windows Phase A discovers in the current boot:
       - Pass 1 (breadth, up to 28 segs): up to 2 blocks from every discovered `>4 GiB` window (preferring `nz_head`, falling back to window head).
       - Pass 2 (depth, up to 44 segs): fills remaining quota descending from the highest `>4 GiB` windows.

### B. Launcher: `gpu-cmpt-probe` (`programs/gpu-cmpt-probe/source/`)

1. **`probe_donor.c` & `main.c`**
   - Fixed `collect-all` overwriting the parsed `FECS RESULT:` verdict with `""` when subsequent raw-binary reports had no text verdict.
   - Fixed non-NUL-terminated `memchr` length bound when scanning ERPT payloads.
   - Wrote only the newest cumulative text report to `fecs-probe.txt` instead of duplicating intermediate snapshots.

2. **`probe_gmmu.c` (`probe_gmmu_gsv` — v2 fixed)**
   - Verified every wire header, special word, handle order, and raw byte offset against `/opt/devkitpro/libounce/include/switch/sf/tipc.h` and `/home/miella/Documents/ns2/Documentation/ns2research/HANDOVER-NVKERNEL-{ROOT-REGISTRATIONS,FACTORY,AS-INIT,GSV-MAPPINGS}.md`:
   - **Bug #1 (`0x0000e401` `ResultInvalidHandle`):** Previously wrapped `gpuk:gsv` in `Service root`, copied `root.session` into `TipcService root_t`, then called `serviceClose(&root)` which closed the kernel session handle immediately! Fixed by opening `Handle root_h` directly via `probe_open_via_proxy(sm_proxy, "gpuk:gsv", &root_h)` and passing `root_h` to `tipcCreate`.
   - **Bug #2 (missing root cmd 1 payload):** `gpuk:gsv` root cmd 1 requires `u64 0x8000000100000011`, `special 2`, copied `CUR_PROCESS_HANDLE` at `+0xc`, and nonzero `u32 caller_id` at `+0x10` (0 words returns `0x1e23`). Fixed with `tipcDispatchIn(&root_t, 1, cid, ...)` using distinctive caller IDs `{ 0x4b414901, 0x4b414902, 0x4b414903, 1, 2 }` so live system services holding ID 1/2 don't cause `0x200f3` (duplicate).
   - **Bug #3 (stack OOB on `.out_handles`):** `TipcDispatchParams.out_handles` is `Handle*` (pointer to array), NOT `Handle*[]`. Original `.out_handles = { &mainh, &evh }` discarded `&evh` and wrote `out_handles[1]` out-of-bounds past `mainh`! Fixed with `Handle out_h[2]` + `.out_handles = out_h`.
   - **Bug #4 (premature close / double-close of `kgsv` & missing `tmemCloseHandle(&don)`):** Removed duplicate `TipcService gsv` alias that closed `kgsv.session` before `Main33` and double-closed it at cleanup. Added `tmemCloseHandle(&don)` right after `factory26` so Horizon OS can restore `Perm_Rw` once `nvkernel` unmaps its copy.
   - **Enhancements:**
     - Increased donation size from `0x5000` (minimum gate) to `0x40000` (256 KiB) for real heap headroom (`owner 0x1000 + task 0x2000 + AS structs/pages`).
     - Probes all 6 `(mode, profile)` configs (`mode 1..2 × profile 2..4`), tearing down cleanly via `KGsv22` if `Main33` returns `0x2f3` (capability bit 8 denied).
     - Logs `Main201` (usr VA range) and `Main202` (gsv VA range).
     - Calls `KGsv24(ctx_token, as_handle)` -> class 4 alias (`0x04000000 | (slot << 8) | as_idx`).
     - Exercises **direct native GSV GMMU mapping**: `KGsv101` (register 4 KiB heap page) → `KGsv12(0)` (event) → `KGsv211` (map into `0xc800000000`) → `svcWaitSynchronization` → `KGsv202` (unmap).
     - Runs Phase 4 `nvdrv:t` `AllocAsEx(0x40284109)` with the real `as_handle` while `main_session` and `kgsv` are still open.
     - Clean reverse-order teardown (`KGsv25` → close `main_session` → `KGsv22` → close `kgsv` → wait `Perm_Rw` & `attr == 0` on both `don` and `gsv_buf`).

### C. Offline Tooling (`re/`)

- **`re/decode_gpupool.py`** (created)
  - Offline decoder/inspector for `gpupool-full-*.bin`.
  - Supports both legacy v40 (`0x3fffc` segments) and v43–v48 (`0x10004` exact 64 KiB segments, handling both relative block indices `< 256` and absolute 24-bit PFNs `>= 256` where `PA = magic_low24 << 16`).

---

## 3. Staged Binaries & Build Instructions

Always export `DEVKITPRO` before building:
```bash
export DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}"
make -C /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/gpu-cmpt-probe
make -C /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/donors/nvgpu-probe
```
Note: `nvgpu-probe` builds with `-Wall -Wextra -Werror` and outputs to `build/nvgpu-probe.nso`.

Currently staged in `/home/miella/Documents/ns2/civ7-fs-kaihen/kai-local/`:

| File | Size | SHA-256 | Notes |
|---|---:|---|---|
| `gpu-cmpt-probe.nro` | 536,632 B | `29f82048d7b869ceac1781c66da1dd9f78aedde0787b359136361fbd05265664` | Launcher with `collect-all` fixes + `GMMU-GSV` v3 (`svc 0x80` `0x20` attr set/clear before `KGsv101`) |
| `donors/nvgpu-probe.nso` | 185,808 B | `c14c922a2bd129a09f2938b2a51159a6fb5b49d0bdfaf4e4bf8cf69fa81efa71` | Fast FECS-D20 v48 (0..14 GiB sweep + dynamic `>4 GiB` dump) |

---

## 4. Captured Hardware Dumps & Key Findings

Located in `/home/miella/Documents/ns2/Load-inator/audit/stuff/`:

| Dump | Size | Version / Contents | Key Findings |
|---|---:|---|---|
| `gpupool-full-fea0.bin` | 3.3 MiB | Legacy v40 (broken) | Modulo-98 ERPT collision + `0xfffe` stride bug; root-caused and superseded. |
| `gpupool-full-7286.bin` | 1.3 MiB | v44 (fast path validated) | First clean 71k reads/s run; confirmed exact 64 KiB framing + monotonic ERPT seq. |
| `gpupool-full-db4d.bin` | 2.8 MiB | v45 (Window #2) | 44 × 64 KiB: 6 live `0xC76F` GPFIFO channels, 9 RAMIN instance blocks (`+0x200` PDBs `0x00dea11000` & `0x00dea01000`), `0xC7B5` CE pushbuffers (`0xd7a00000`, `0xd7a80000`). |
| `gpupool-full-33e9.bin` | 2.6 MiB | v46 (`0xde800000..0xdeef0000`) | 40 × 64 KiB: **Complete 5-level GA10F GMMU v2 page tables** (0 missing PT pages; `addr = ((hi & 0xff) << 36) | ((lo & 0xffffff00) << 4)`, `kind = bits[63:56]`) + **2 MiB live Ampere SM 8.6 SASS** (`0x00de800000..0x00de9fffff`: 107,608 non-zero 128-bit slots, 395 `EXIT` `0x94d`, 168 `HMMA` `0x23c`, 5,625 `LDG_E`, 2,182 `STG_E`, 3,345 `BRA`, 2,005 `NOP`). |
| `gpupool-full-5628.bin` | 2.4 MiB | v47b (0..14 GiB map + 4 targets) | 38 × 64 KiB in 17.0 s (70,136 reads/s). Full SMMU map: **4,893 readable blocks (305.8 MiB) across 76 windows** (`0x0060000000..0x036aa30000`). Confirmed live **TensorRT** (`84` `pwgen::KArray` / `generatedNativePointwise` strings at `0xdf4589e0+`), 4 **`AMPERE_COMPUTE_B` (`0xC7C0`)** pushbuffers (`0xdf600000..0xdf780000` dispatching `0x0180`/`0x0188`/`0x01b0`/`0x01b4`/`0x1b00`/`0x0318`), solid `0xff1c1c1c` RGBA8888 dark-mode framebuffer (`0x00f0000000`), and 28 MiB RO per-64 KiB constant table (`0x0060000000`). |
| `gpupool-full-9d85.bin` | 2.8 MiB | v48 (all 7 `>4 GiB` SMMU windows) | 44 × 64 KiB in 14.0 s (67,838 reads/s; Phase A 3.15 s @ 72,618 reads/s). Complete `>4 GiB` inventory (261 blks = 16.3 MiB across 7 windows): **`0x011b660000..0x011c410000`** (5 windows, 8.8 MiB: live game 3D buffers — float transforms at `0x011b670000`, `0x58_3exxxxxx` user VAs + default texture descriptors `BlackCube`/`White2D`/`Zero3D` at `0x011c270000..0x011c3e0000`), **`0x0353440000..0x0353480000`** (256 KiB: live `nvkernel` GA10F GMMU v2 reserved PTE pool — `512 × u64 = 0x8`, right next to `FECS CURRENT_CTX = 0x30352801` / PA `0x0352801000`), and **`0x036a2c0000..0x036aa40000`** (7.5 MiB: live double-buffered RGBA8888 console framebuffer of `gpu-cmpt-probe`, `0xff000000` + `0xffc6c3c6`). |

### Live `GMMU-GSV` Hardware Proof (`v3` — 100% VERIFIED ON SWITCH 2!)
Full end-to-end native Switch 2 GA10F GMMU mapping, hardware completion event, unmap, and 0 ms clean teardown verified on live hardware (`gpu-cmpt-probe.nro` sha `29f82048…`):
- `open('gpuk:gsv') = 0`, `root cmd1 (id=0x4b414901) = 0` (`kgsv_h=0x10581c3`)
- `factory26(mode=1, prof=2, don=0x40000) = 0` (`mainh=0x10681d4`, `evh=0x10701d0`, `token=0x1000004`)
- **`Main33(0) = 0` → `as_handle = 0x2000000`** (live GA10F GPU Address Space)
- `Main201 = 0` (`usr=[0x0008000000..0xbfffffffff]`), `Main202 = 0` (`gsv=[0xc800000000..0xc8ffffffff]`)
- **`KGsv24(0x1000004, 0x2000000) = 0` → `alias = 0x04000400`** (live class-4 AS alias)
- **`svc #0x80(set 0x20, buf=0x38a30a0000) = 0`** (prerequisite for `nvkernel`'s `SVC 0x81` pin; without it `KGsv101` returns `0xd401`)
- **`KGsv101(buf=0x38a30a0000) = 0` → `mem_tok = 0x1000001`**
- **`KGsv12(ev=0) = 0` → `h = 0x10781d0`**
- **`KGsv211(gpu=0xc800000000, alias=0x4000400, mem=0x1000001) = 0` (`eff_kind=0x0`)** — live GA10F GMMU v2 PTE written!
- **`svcWaitSynchronization(gsv_ev) = 0`** — real hardware GPU TLB/epoch completion event signaled!
- **`KGsv202(unmap) = 0`**, `KGsv25 = 0`, `KGsv22 = 0`, `svc #0x80(clr 0x20) = 0`
- Both `don-final` and `gsv-buf` restored cleanly (`perm=0x3 attr=0x0 waited=0ms`)!
- Note: legacy `nvdrv:t AllocAsEx(handle=0x2000000)` still returned `st=0x3000f`; the Switch 2 native `gpuk:gsv` path (`Main33` + `KGsv24` + `svc80` + `KGsv101` + `KGsv211`/`KGsv203`/`KGsv205`) is the working native GMMU interface.

### Critical Hardware Constraints Discovered
- **WPR1 stall (`d8b3`):** `PFB WPR1_ADDR_LO = 0x00800000`, `HI = 0x00807e00` (`0x0080000000..0x00807fffff`). Reading inside this range via FECS `method 0x67` stalls FECS (`HOST_INT_STATUS = 0x00010000`) until reboot. Always skip `[0x0080000000..0x0082000000)`.
- **SMMU IOVA drift across reboots:** High SMMU windows (`>= 0x01_0000_0000`) shift addresses across reboots (e.g. `0x0325100000` in `db4d` shifted to `0x036aa30000` in `5628`). Always select targets dynamically from Phase A's `hit[]` bitmap rather than hardcoding `>4 GiB` addresses.
- **Proven safe sweep ceiling:** `0..0x0380000000` (14 GiB), excluding `[0x0080000000..0x0082000000)`.

---

## 5. Immediate Next Steps for Continuation

1. **Test both newly staged binaries on console (~20 s total):**
   - Restage `kai-local/gpu-cmpt-probe.nro` and `kai-local/donors/nvgpu-probe.nso`.
   - **Run `GMMU-GSV`:** Verify `root cmd1` -> `factory26` -> `Main33` -> `Main201`/`Main202` -> `KGsv24` -> `KGsv101`/`KGsv12`/`KGsv211`/`KGsv202` -> Phase 4 `nvdrv:t` `AllocAsEx`/`MapBufferEx`.
     - If `KGsv211` or `nvdrv:t MapBufferEx` succeeds, we have a **live GMMU mapping path** (unlocking Copy Engine / bulk GPU DMA instead of 70k words/s FECS reads).
     - Watch for any non-zero Result codes (e.g., `0x2f3` cap denial, `0x100f3` param validation, `0x280f3` missing alias/partition, `0x80f3` pool/bitmap full) — all documented in `/home/miella/Documents/ns2/Documentation/ns2research/HANDOVER-NVKERNEL-*.md`.
   - **Run `ERPT-DRAIN` → `FECS-D20` (v48):** Capture the complete `[smmu-hi]` window table (`>= 0x01_0000_0000`) and up to 44 × 64 KiB segments from the >4 GiB SMMU windows, then inspect the new `gpupool-full-<tag>.bin` with `re/decode_gpupool.py`.
2. **If `GMMU-GSV` native mapping succeeds (`KGsv211` / `AllocAsEx`):**
   - Check whether our newly mapped GPU VA (`0xc800000000`) or its backing page tables appear in the GMMU/SMMU space, and explore bulk CE/compute buffer transfer (`0xC7B5` / `0xC7C0`).
3. **Remember workspace rules (`AGENTS.md`):**
   - **NEVER write to Switch NAND** outside authorized `ERPT-DRAIN` / explicit user orders.
   - **Always verify IPC/hardware contracts** against `/home/miella/Documents/ns2/Documentation/ns2research/` or disassembly — never guess.
   - **Hindsight memory** has 5 ingested documents covering all findings above (including `GMMU-GSV Wire Fixes (probe_gmmu.c) and FECS-D20 v48 High-SMMU Donor`).
