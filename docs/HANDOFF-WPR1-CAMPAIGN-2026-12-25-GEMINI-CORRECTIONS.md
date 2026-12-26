# CORRECTIONS TO HANDOFF-WPR1-CAMPAIGN-2026-12-25.md
*From Gemini's cross-review, independently verified offline against the tree + firmware dumps. These supersede the corresponding sections of the original handoff.*

---

## 1. WPR1 is 7.875 MiB, NOT 32 MiB — and the protected 2-GiB region is NOT empty of KAC grants

- **WPR1 = [0x80000000..0x807f0000), 7.875 MiB.** Live BAR0 PFB_WPR1_ADDR_LO (+0x1fa81c) = 0x00800000, PFB_WPR1_ADDR_HI (+0x1fa820) = 0x00807e00 (decoded <<8; nvservices 0xe5f34..0xe5fc8; documented in kaihen/docs/SWITCH2-DMA-ISOLATION-AUDIT.md:15-26). The donor previously read PFB_WPR at +0x1fa854 (wrong offset) = 0.
- **Many system modules hold `00807fff` KAC entries** (val 0x807f, 64K units = PA 0x807f0000 = WPR1's last 64K page): boot2, capmtp, capsrv, fatal, grc, htc.stub, imf, pcie, settings. (Verified by scanning ALL SystemDump NPDMs.)
- **host1x (0400000000000065) NPDM: 1-MiB range grant (subtype 0x3f, val 0x40600, 8K units = PA 0x80c00000). tsec.autogen (040000000000008d): PA 0x80d00000.** Both INSIDE [0x80000000..0x82000000) (above WPR1's end, in the GSC-protected region). **The host1x-probe.nso and tsec-probe.nso donors exist in kai-local/donors/ and inherit these KACs** → they can CPU-map PA 0x80c00000/0x80d00000 slices right now via svcQueryMemoryMapping. The original handoff's "no module holds a capability" claim was wrong (only nvservices+nvkernel NPDMs were scanned).

## 2. BAR0 engine base corrections

The KAC rodata table (nvservices VA 0x71001ca3fc, re-aligned) = {BAR0-offset ranges}:
- +0x400000..+0x5fffff = NV_PGRAPH (2 MiB)
- **+0x840000..+0x843fff (16 KiB) = NV_PSEC (SEC2)** — nvservices .text MMIO accessors verified. **My mode-25 scan used 0x40d000 which is inside PGRAPH — WRONG. SEC2 at BAR0+0x840000 was never scanned.** (Mode 27 tested 0x840000 as a CPU PA via SVC 0x55 instead of BAR0+0x840000 = PA 0x017840000, which IS inside the mapped gpu_bar0_144m.)
- **+0x110000..+0x110fff = NV_PGSP (GSP)** + GSP RISC-V at +0x111000 (+0x520, +0x524) — 19 .text sites in nvservices 0xe3fd0..0xe4800. **Never scanned in mode 25.**
- **PMU Peregrine RISC-V: +0x10b000..+0x10bfff** (5 .text sites, nvservices 0xe34e0..0xe3d08: +0x528, +0xf80, +0xf8c, +0xfc0). Mode 26 stopped at 0x10b000.
- **GPCCS: +0x41a000** (nvservices accesses +0x000, +0x100, +0x10c, +0x180, +0x1c0, +0x1c4).

## 3. PMU +0x040/+0x044 = FALCON_MAILBOX0/MAILBOX1 (SCRATCH0/1), NOT DMA config

Per falcon.xml:111-112 and nvservices (0xa34c4..0xa34d4 writes 0 to 0x10a044 during PMU handshake). The 0x83090000/0x80600000 values = boot/ACR handoff leftovers in mailboxes, not active DMA pointers. **The WPR1-DMA-steer theory's premise was wrong.** PMU's real context/aperture bind register = 0x10a480 (FALCON_NXTCTX/INSTBLK, nvservices 0xa3578); PMU command/message queues at 0x10a800/0x10a820 (nvservices 0xa64e4..0xa6548). Also: 0x10a000 in donor mode 27 is a BAR0 offset (PA 0x01710a000), not a SoC PA — nvservices KAC grants 0x0f10a000 (HWPM), not 0x0010a000.

## 4. Why the ACI0-patch canary stayed green — precise mechanism

kaihen's exchangeCodeMount (plugin_launcher.cpp:474-511): the loader mounts code TWICE. **Mount #1 ("for its policy") passes through UNCHANGED from the real BuiltInSystem NCA; only mount #2 ("for its process") is swapped to donor.nsp.** So the patched NPDM in donor.nsp was never used for policy — the kernel read the unpatched BuiltInSystem /main.npdm. (Even a mount-#1 swap wouldn't help: the ACID is RSA-2048 signed and enforces the KAC allowlist.) Route closed either way; mechanism now precisely understood.

## 5. D20C "4-run fetch loss" was NOT a fetch loss

Diffing all 46 pass-1 files vs pass-2: all 42 non-empty .bin files have 100% identical segment counts and PFN ranges. The 4 zero-byte files = runs where FECS-D20C scanned kMaxCursorVisit=160 consecutive ALL-ZERO blocks (dense_dumped=0 → no segments published) but probe_donor.c:186 opens gpupool-full-<tag>.bin with "wb" unconditionally. **Fix: remove(out_path) (or lazy-open) when total_all==0.** And **0xdc5b had no data because GA10F GMMU v2 allocations are VIRTUALLY contiguous, not physically across 64-KiB PFNs** — the pwgen cubin #2's ELF header/tail may be reconstructible by walking the 5-level GMMU v2 page tables ALREADY CAPTURED in the sweep data (0xde40..0xdedb) to map GPU-VA order → physical PFNs.

## 6. SASS-POC ALREADY IMPLEMENTS THE FULL CUBIN LAUNCH CHAIN

`probe_sass_poc.c` (621 lines, menu-hidden but complete): GSV1 VM (gsvRegisterVm/gsvGpuRegisterMemory/gsvGpuMap) + svc#0x80 + /dev/nvhost-as-gpu AllocAsEx(flags=5) + /dev/nvhost-tsg-gpu + /dev/nvhost-gpu + **AMPERE_COMPUTE_B (0xC7C0) QMD v3.0 + GPFIFO kickoff (0xc018481b) + semaphore readback**. To launch any s2-nvcc cubin: load its `.text.<kernel>` bytes at SASS_OFF_CODE (0x2000), populate kernel args in constant buffer c[0x0][0x160+] (QMD v3.0 slot 0), SET_SPA_VERSION (0x0310) with 0x806/0x808 per GetCharacteristics (sm=0x808, spa=0x806). **Handoff open thread #2 is ALREADY SOLVED** — just needs a cubin-bytes loader replacing the hand-assembled SASS.

## 7. Immediate actionables (ranked)

> **WARNING: do not do item 1.** A CPU read of `0x80d00000` already caused a fatal SError and full SoC lockup (`2162-0004`, hard power-off needed; see `HEN-STEP4-SURFACES.md`, TSEC section). `0x80c00000` is untested but is in the same protected region. The donors only query metadata for these ranges and must not read them.

1. **host1x/tsec donor CPU-map of PA 0x80c00000/0x80d00000** (1-MiB KAC-granted slices in the protected region) — run the EXISTING host1x-probe/tsec-probe donors, or add the ranges to their query lists. This is the highest-value untested path and needs zero new capabilities.
2. **BAR0 falcon scan at the CORRECT bases**: +0x840000/+0x841000 (SEC2), +0x110000/+0x111000 (GSP+RISC-V), +0x41a000 (GPCCS), +0x10b000 (PMU RISC-V) — strictly read-only, using only the offsets nvservices itself accesses.
3. **GMMU page-table walk of the sweep data** to stitch pwgen cubin #2 (GPU-VA sort) — offline, zero console runs.
4. **probe_donor.c:186 lazy-open fix** for zero-byte artifacts.
5. **SASS-POC cubin loader**: replace hand-assembled SASS with s2-nvcc cubin bytes → real GPU code execution from PC-compiled kernels.

---

## 8. Status of items 4-6 (checked against tree + nvservices 23.0.1, 2026-12-25)

### GPU memory map: engine map done, one sweep gap left
Done: SMMU surface (except the gap below), 20 MiB carveout, FECS, PMU falcon (masked scan), engine status scan.
Open:
- **D20C blind test.** Phase A calls a block blind when its first word is `0xffffffff`, so a mapped block that really starts with that value is skipped. In `0xdb00..0xdfff`, 350 GPU-mapped blocks have no segment; they are all-zero or skipped this way, and the .bin files cannot tell which.

Closed:
- **Engine status scan** (mode 25 v2, run tag `d9c6`, `FECS RESULT: OK`):

| Engine | Base | Reading |
|---|---|---|
| FECS | `0x409000` | falcon, `CPUCTL=0x60`, `SCTL=0x7021`, 40 KiB IMEM / 10 KiB DMEM |
| GPCCS | `0x41a000` | falcon, `CPUCTL=0x60`, `SCTL=0x7021`, 20 / 8 KiB |
| PMU | `0x10a000`, `0x10b000` | RISC-V active (`0x80`), `BR_RETCODE=3`, 64 / 64 KiB; falcon `CPUCTL`/`SCTL` gated (`0xbadf5720`) |
| GSP | `0x110000`, `0x111000` | RISC-V active (`0x80`), `BR_RETCODE=3`, 24 / 24 KiB; its falcon core is halted (`0x10`) |
| SEC2 | `0x840000`, `0x841000` | every register `0xbadf1100` |

  - `BR_RETCODE & 3`: 3 = success, 2 = failure. That is how nvservices reads it (`0xcfe70`, `0xcfe80`, polled from `0x73b40`).
  - **SEC2 is probably not present**, not "secure-gated". PTOP lists no SEC2, and `0x40d000`, which is not an engine base, returns the same `0xbadf1100`. PTOP does not list PMU or FECS either, so this is strong evidence, not proof.
  - The PTOP table is complete at 20 rows (`NUM_ROWS`, bits 31:20 of `+0x224fc` = `0x01430072`); `0xbadf5040` past row 19 is out of range. It lists GR `0x400000` (runlist `0xc00000`), four copy engines at `0x104000` (LCE0/1 on `0xc00000`, LCE2 on `0xc00400`, LCE3 on `0xc00800`) and a type-20 device at `0x110000` (GSP, by its base).
- **Cubin #2 is rebuilt** (`re/stitch_cubin2.py` -> `cubin-0xdc5a-stitched.cubin`, nvdisasm rc=0). This replaces the page-table idea in sections 5 and 7.3, which cannot work:
  - The ELF at `0xdc5ae800` is in the CPU-side heap and has no GPU mapping. It is contiguous in IOVA and runs `0x630` bytes into `0xdc5b`.
  - `0xdc5b` has no GPU mapping either (`re/gmmu_walk.py SWEEP_DIR --pa 0xdc5b0000`). In this pool FECS sees heap data only where it shares a 64 KiB block with a GPU buffer: 208 of 215 captured blocks hold a GPU-mapped page, 6 of the rest are the page tables, and `0xdece` is unexplained. Another sweep will not recover `0xdc5b` unless the heap layout changes.
  - The `.text` tail came from the kernel's GPU upload at `0xdfffc200`, identical to the ELF over the `0xa80` bytes both have.
  - Section and program headers are derived from cubin #1. The 15 bytes of `.nv.global.init` are copied from cubin #1 and are **inferred**, not captured.
  - The kernel is `ResizeVectorizedH2x4BilinearKernel`. It is not a pwgen kernel; the pwgen strings nearby are separate symbol names, and no pwgen ELF is in the sweep.

### Toolchain: DONE, PC-compiled CUDA kernel runs on the console GPU
- **SASS-DONOR (mode 30) is removed; it could not work.** On Switch 2, `nvInitialize()` calls `gsvInitialize()`, which gets the GSV1 root from `appletGetGraphicsSupervisor()`. The donor is `AppletType_None` and has no applet session, so the request goes to handle 0: `0xe401`. `__nx_nv_service_type` is not used on this path. `source/sass_donor.cpp` is still in the tree but no longer built.
- **SASS-POC is the path to use.** It runs in the launcher, a real applet, and borrows the console window's GPU session. **Proven on console 2026-12-25** (launcher sha `4edbc413`, `cubin.bin` sha `9aaea535`, built from `kaihen_test.cu` by s2-nvcc): `CUBIN loaded` (384 B, 4 params), kickoff rc 0, semaphore released, no channel error event, **32/32 threads matched**, clean unmap and unregister. `nvioctlChannel_GetErrorInfo` returned `0x275c`, so the error record itself was not read; the evidence for "no fault" is the event and the correct output.
- Limits of the proof: one 32-thread workgroup, a 64 KiB buffer, no shared or local memory, and a loader that accepts only the `kaihen_test` signature with at most 4 KiB of code.
- The cubin loader (`programs/common/cubin_launch.h`) accepts the test kernel on a PC: 384 bytes, 10 registers, 4 parameters at `0x160`.
- CUDA kernels load `c[0x0][0x118]`, which we leave 0. That matches the console: it is 0 in the live constant banks read from the sweep through the captured page tables.
- Test kernel: `tools/cuda13.5/kaihen_test.cu`.
- Both target sm_88, but `e_flags` do **not** match: s2-nvcc emits `0x06005804` (ELF ABI version 8), the dumped cubins `0x00580558` (ABI version 7). Our loader ignores the field; a stock CUDA loader might not.

### CUBIN-RUN: general loader, PROVEN on console 2026-12-25 (4 of 4 jobs)
- Launcher sha `d66ab269`. All CRC-32 values matched the PC, no channel fault: 64 groups (415 us); shared memory + barrier + 3D grid + mixed arguments (309 us); 19,840 B of code, output saved to SD (412 us); 2 x 16 MiB buffers, 4,194,304 threads (823 us). Times include launch overhead and roughly 100 us polling steps.
- Four launches on one channel, with a separate buffer mapped and unmapped for each, also work.
- Not tested on console: `__constant__` tables, `load` files, shared memory over 1 KiB, a faulting or timed-out kernel. Not supported: local memory, global variables, calls.
- `programs/gpu-cmpt-probe/source/probe_cubin_run.c`, `programs/common/cubin_{launch,job}.h`; usage in `tools/cuda13.5/jobs/README.md`. SASS-POC is kept as the known-good control.
- PC checks: launch descriptors for the 4 test jobs are bit-identical to `nak_fill_qmd()` from the console Vulkan driver (emulated); 200,000 corrupted cubins gave no memory error under ASan/UBSan.
- `c[0x0][0x18]` is the shared-memory window address (live banks hold `0x01000000`; ours `0xfe000000`, matching our SET_SHADER_SHARED_MEMORY_WINDOW).

### Cubin #2 tail: a targeted read of `0xdc5b` will probably fail
- `GMMU-V2-WALK-AND-CUBIN2-TAIL-VERDICT-2026-12-25.md` says the cursor "never selected" the block. The sweep code shows why: phase A reads the first word of every 64 KiB block and drops it only when the result is `0xffffffff`. The real first word is `0x14077223` (from the GPU upload), so the block read back blind: FECS most likely has no mapping for it. Repeating the read should give the same result.
- That report also calls the ELF at `0xdef4a5e0` a false positive. It is a real CUDA object: machine 190, 11 sections, `.text.membar_war_bug2022401`, "Cuda compilation tools, release 13.3". `EI_OSABI=0x41` is the newer cubin ABI, which our own s2-nvcc output also uses.

### HS: "aperture never enabled" was too broad
- Disabled on stock: WPR2 (`LO=0x1ffffe00`, `HI=0`). Gated from the CPU: some protected registers (`0xbadf1100`/`0xbadf5720`). No writer was found for nvservices config bits 6/7 (SEC2/GSP DMEM aperture).
- That does **not** mean HS code never runs. nvservices has an ACR-on-GSP boot path: `0x83190..0x832a8` (GPU id `0x17e`) selects `acr-gsp[-c].{text,data,manifest}...prod`, `0xca470` binds it to the falcon struct at `g+0x5d8`, and `0xca7e0..0xcaa94` loads and starts it. The GSP interrupt handler uses the same struct (`0xe433c`).
- `0xe3fd0..0xe4800` is **not** that path: `0xe3fd0` is the GSP engine reset (`+0x1103c0`), `0xe41c0` the GSP interrupt/message handler.
- Mode 25 v2 shows the GSP boot ROM accepted its image and the GSP RISC-V core is active. The ACR loader (`0xca7e0`) treats exactly that boot ROM result as success, so the ACR-on-GSP boot very likely completes. nvservices only *reads* the WPR bounds (`0xe5f2c..0xe5fc8`, `0xe600c`); the writer is the HS ACR binary itself. (See the corrected GSP bullet below.)
- **CORRECTED: HS ACR does run on stock at GPU boot, on the GSP RISC-V, and it is what programs WPR1 and authenticates PMU/FECS/GPCCS.** My earlier "scheduler, not ACR" bullet mixed up two different times and is wrong as a conclusion about boot:
  - ACR is a boot-time Heavy-Secure task. It runs early on GSP (`0xca7e0` loads `acr-gsp[-c].*.encrypt.bin.prod`; the `0xe3fd0..0xe4800` region drives the GSP engine around it), configures the WPR1 filter, boots PMU/FECS/GPCCS, then halts and hands the GSP to its scheduler/RM.
  - The mode-25 scan was taken long after boot, so GSP `CPUCTL=0x80` (active) there is the scheduler/RM, **not** evidence ACR never ran. The halt-wait in `0x848a0` (slot `0x9b98` = `0xcfaf0`, RISC-V `CPUCTL` bit 4) is the loader waiting for ACR to finish, consistent with an early run-and-hand-off.
  - **WPR1 config is live-confirmed on this console** (`tag=3d44`, `SWITCH2-DMA-ISOLATION-AUDIT.md` 1.1, read over BAR0): `WPR_ALLOW_READ (+0x1fa814)=0x00000cc0`, `WPR_ALLOW_WRITE (+0x1fa818)=0x08000cc0`, WPR1 `[0x80000000..0x807effff]` (7.875 MiB), WPR2/LOCK disabled. Something programmed these; nvservices CPU code only *reads* them, so the writer is the HS ACR binary on the GSP.
  - `WPR_ALLOW_READ=0xcc0` = `0b1100_1100_0000`: the WPR1 field (bits 7:4) and WPR2 field (bits 11:8) are both `0xc = 0b1100` = falcon secure **levels 2 and 3 only** (Light-Secure and Heavy-Secure). Level 0 (CPU/our donor FECS path) and level 1 are not allowed — which is exactly why CPU SVC 0x55 is denied and FECS L0 reads freeze. (Level decode is the documented Ampere meaning of the field; our `dev_fb.h` has the register but not the per-bit field names, so the 2/3 reading is not re-derived from this console.)
  - Still unproven on this console: ACR's own privilege level (manifest encrypted, entropy ~7.9 throughout) and the exact client-id-to-bit mapping.
