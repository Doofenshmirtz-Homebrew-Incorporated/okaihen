# WPR1 ACCESS CAMPAIGN — FULL HANDOFF REPORT (2026-12-25)
*Compiled for transfer to another AI (Gemini). Everything tried, what failed, what worked, in order.*
*Console: Switch 2 (T239/GA10F), firmware 23.0.1, kaiHEN homebrew runtime with donor-process injection into system modules (nvservices prog 0x0400000000000019, nvkernel 0x040000000000004f).*

> Superseded in part by `HANDOFF-WPR1-CAMPAIGN-2026-12-25-GEMINI-CORRECTIONS.md`; read that first.

---

## GOAL

WPR1 = GPU write-protected region PA `[0x0080000000..0x0082000000)`, 32 MiB. Hypothesis: contains HS/ACR/SEC2 secret key material. FECS (GPU Falcon method 0x67 SMMU-walk reads) HARD-FREEZES the console on any read of WPR1 — both dense word-by-word and coarse 1-word/64KiB (unlike WPR2/carveout, where coarse reads are safe and dense is safe outside the head). Goal: read WPR1 via any path bypassing the FECS stall.

## CONTEXT THAT MATTERS

- **Two donor processes**: nvgpu-probe.nso runs inside nvservices (prog 0x…19), nvkernel-probe.nso inside nvkernel (prog 0x…4f). Both get the REAL system module's NPDM/KAC capabilities: kaihen reads `/main.npdm` from the target module's code FS via fsp-ldr OpenCodeFileSystem, packages donor NSO + that NPDM as donor.nsp, parks the real fsp-ldr, launches via pm:shell, and swaps code-object pointers in the loader's own domain table (direct FS-process-memory writes) so the loader's second code mount gets the donor NSO. The NPDM (with its ACID) is processed by the genuine loader.
- **svcQueryMemoryMapping (SVC 0x55)** maps KAC-authorized MMIO ranges into the donor. Carveout PA `0x082000000` (20 MiB, directly ABOVE WPR1) maps fine in nvkernel's KAC (`gpu_rsvd_20m_norm`). BAR0 = PA `0x017000000`, 144 MiB, maps in nvservices' KAC.
- **The GPU carveout** `[0x0082000000..0x0083400000)` was FULLY dumped and cross-validated: FECS coarse map (D22: 5,120 pages @4 KiB single-word, 0 blind) + FECS dense sweep (D23: 54/54 64 KiB blocks) + nvkernel donor CPU-mapped 20 MiB stream (`dumps/gpu_carveout_082000000_083400000.bin`), byte-consistent. Safety law: dense consecutive reads freeze ONLY in the WPR2 head `[0x0082000000..0x0082060000)`; sparse single-word reads are safe everywhere in carveout (validated over the whole range including the head).
- **WPR2 head** inside carveout = boot staging area: pmu_pkc_prod_sig_c.bin (+0x100) + gpmu_ucode_next_prod_image_c.bin (+0x1000, 155,648 B) + gpccs_pkc_sig_c.bin (+0x2f100) + fecs_pkc_sig_c.bin (+0x35600) — ALL byte-identical to files already extracted from nvservices' ucode inventory. Manifest header declares the section offsets. NO new material.
- **GPU MMIO engine blocks**: FECS at BAR0+0x409000 (CPU-readable, all FECS work goes through it). SEC2 at BAR0+0x40d000 = `0xbadf1100` (secure-gated). PMU at BAR0+0x10a000 = PARTIALLY readable: HWCFG1 (+0x108) = `0x800e0100` (valid), CPUCTL gated (`0xbadf5720`), config pair +0x40=`0x83090000` (carveout NVRM page PA) +0x44=`0x80600000` (PAGE-ALIGNED PA INSIDE WPR1 — the PMU's config references WPR1!). Other blocks: 0x503000 = all `0xbadf1002`; 0x408000 = real engine block; 0x70a000 = read-incrementing counter.
- **Full SMMU surface** (FECS-D20C sweeps): 1,651 segments, two passes identical. Live TensorRT/CUDA engine, HOME menu framebuffers, kaihen plugin metadata — all GPU-visible.

---

## ATTEMPT 1: CPU map via SVC 0x55 (nvkernel + nvservices donors)

Tested PA `0x80000000`, 32 MiB ("wpr1"). **RESULT: rc=0xf201 (denied) in BOTH processes.** Control: carveout maps fine in the same run → address-specific denial, not size/format.

> ⚠️ Lesson: the first probe accidentally used `0x008000000` (128 MiB — one hex digit short!). Meaningless 0xf201s. **WPR1 = `0x0080000000` = `0x80000000` = 2 GiB exactly; carveout = `0x82000000` = 2.03 GiB.** Double-check hex digit counts.

---

## ATTEMPT 2: Decode the real NPDM KACs (both modules)

Got genuine `main.npdm` files from firmware dumps (`Documentation/SystemDump/*__*/exefs/main.npdm`). **KAC encoding (old-style): u32 entries {subtype:8 low byte, value:24}.** Subtype 0x7f = 4-KiB single-page grant (PA = value<<12). Verified: nvservices' entries decode to EXACTLY its 25 known MMIO pages (0x1f2/1f4/1f6/1f8/1fa/2b8/2b9/2ba/2bb/2c1-2c5/f10a/f10b/f110/f113/f14a/f14d/1381e); nvkernel's 4 MMIO pages likewise. Range grants = subtype 0x2f/0x3f pairs; nvkernel's carveout decodes (0x041000<<17 = 0x082000000; mixed-unit encoding unresolved but harmless).

**EXHAUSTIVE SCAN for WPR1** (page 0x80000 in 4K units; 0x40000 8K; 0x8000 64K; 0x4000 128K; 0x800 1M): **ZERO coverage in either NPDM.** The system's KAC-indexable MMIO range table (nvservices rodata VA 0x71001ca400, 31 {base,end} 32-bit-PA pairs) also lacks WPR1. Conclusion: **no system module holds a WPR1 capability.**

---

## ATTEMPT 3: Patch the ACI0 KAC in the donor's NPDM (kaihen patch, user-authorized)

**Theory**: NPDM = META(unsigned) + ACID(RSA-2048 signed by Nintendo) + ACI0(unsigned). If the S2 loader applies ACI0 KAC for system programs as-is, patching ONE single-page entry in ACI0 = grant.

**Implementation**: hook in `kaihen/common/policy_package.cpp` `readSignedPolicy` → `patchAcI0KacWpr1()` rewrites ONE 0x7f-subtype entry with value 0x2b80 (donor scratch page PA 0x002b80000, never needed by the test) → `(0x80000<<8)|0x7f` = WPR1 page `0x80000000` grant. Flag `k_wpr1_kac_test`.

### Instrumentation saga (lessons for anyone replicating):

1. **Logging from inside the HEN process: stdio `fopen("sdmc:...")` DOES NOT WORK** — the HEN process has NO fsdev sdmc mount (its own log, log.cpp, uses SdAppendFile = raw FS-session calls on a dedicated writer thread). Use `hen::logWrite()` → lands in `/kaihen/hen-log.txt`. Three rounds burned on fopen path variants (logs/ subdir which doesn't exist — fopen "a" doesn't mkdir; root path) before this was understood. Verify binary content at ELF level (fopen path literal in .rodata + call site) before suspecting the console.
2. **policy_ CACHE**: `PluginLauncher::writePackage()` caches the NPDM in a persistent member; HEN's own reload (startHen) packages the OLD HEN's cached unpatched policy for its successor → patch never seen until cache invalidated (`policy_.size = 0` in startHen) AND a second reload lets the NEW binary run its own donor launches. Reload twice (or reboot).
3. The hook fires for EVERY startSystemDonor call: `wpr1-kac: prog=…37` lines = the RO module reload (patched_at=-1 expected — RO NPDM has no scratch pages); the DONOR line is `prog=…19`.

### RESULT (the decisive experiment):

```
wpr1-kac: prog=400000000000019 patched_at=1600 rc=0
```

The hook FOUND the 0x2b80 entry at NPDM offset **0x640** in the real console NPDM (byte-identical to the SystemDump reference — 23.0.1 matches), patched it, packaged rc=0. THEN the canary — the same run's donor log `[QueryMemoryMapping]`:

**page_2b80000 STILL MAPS rc=0** — the kernel did NOT apply our rewritten ACI0 entry; the process got its KAC from the signed ACID. **Kernel ignores ACI0 KAC edits for system programs.** Route CLOSED: the ACID is Nintendo-RSA-signed, unpatchable.

---

## FINAL WPR1 VERDICT — sealed at three independent layers

1. **FECS reads**: hardware stall (both dense and coarse) — the memory controller/WPR filter blocks the GPU read path.
2. **CPU KAC**: neither real system NPDM contains a WPR1 entry; SVC 0x55 denies in both donor processes at the correct address.
3. **ACI0 patch**: kernel takes KAC from the signed ACID for system programs; unsigned-ACI0 edits ignored.

**WPR1 is architecturally invisible to both CPU and GPU-side software we control.** Only engine-level access (something with legitimate WPR1 DMA) could read it.

---

## REMAINING THEORETICAL ROUTE (approved concept, NOT built)

**PMU DMA steer**: PMU block (BAR0+0x10a000) config +0x40/+0x44 = {0x83090000, 0x80600000} = page-aligned PAs {carveout NVRM page, WPR1 interior}. If the PMU's DMA can read WPR1 (plausible — power management may read secure state), steering that DMA to a carveout scratch page readable via FECS/CPU would expose WPR1 content.

**NOT ATTEMPTED**: writing live power-management registers risks the 2162-0002-class nvservices abort (SDK brk#38 abort chain — previously triggered by PMU register scans hitting read-to-clear IRQ-status regs). Any PMU work needs: read-only masked scans only (skip +0x170-0x2ff, +0x600-0x7ff, +0x870-0x9ff, +0xb00-0xb6f, +0xe60-0xfff), crash-report forensics ready (erpt chlorine-creport.txt attachments decode nvservices crashes fully — backtrace resolved to function level against our nvservices_mem.bin dump), and a reboot budget.

---

## WHAT WORKED THIS CAMPAIGN (reusable assets)

- **Full HEN donor-launch-chain understanding** (see CONTEXT).
- **KAC decode methodology** + both modules' complete capability sets.
- **Donor-launch observability**: permanent `wpr1-kac: prog=… patched_at=… rc=…` line per donor launch in hen-log.txt (kept active in production HEN ca56c8fd+; patch code preserved behind `k_wpr1_kac_test=0`).
- **nvservices crash forensics**: erpt:r → chlorine-creport.txt attachments fully decode nvservices SDK aborts (brk#38 at m0+0x210, backtrace to function level vs nvservices_mem.bin). The 2162-0002 crash = nvservices SDK abort; two trigger classes found (carveout-slice write tests via KDriverSession 404/408 on pmucode; PMU read-to-clear register scans). Avoid re-running those.
- **Bar0 engine scan** (SEC2 gated, PMU live, FECS reference) and **PMU masked register map** (77 real regs banked).
- **KDriverSession carveout path**: 407/408 = live carveout R/W primitive (write-pattern readback proven); claimable slices = pmucode+runlist only (both genuinely zero); owned slices 0x000300f3; unknown names 0x000280f3; no hidden slices (20-name brute force).

---

## CURRENT STAGED BUILDS (kai-local/ = staging → SD /kaihen/bin/…)

- **HEN**: kai-local/hen/main sha `ca56c8fd` — wpr1-kac logging ON, ACI0 patch OFF.
- **Donors**: nvgpu-probe `aa6898cf`, nvkernel-probe `d2964d58` (both have wpr1/KAC range queries at the CORRECT address 0x0080000000 — harmless 0xf201s in logs).
- **Launcher**: gpu-cmpt-probe.nro `17136001` — menu v0.5 visible subset {ERPT-DRAIN, FECS-D20C, FECS-D22, FECS-D23, BAR0-FALCON, PMU-DEEP, PMU-AXI, NVKERNEL, GPUK, NVGPU, GMMU-GSV, GMMU-DONOR, AM-RESIDENT, CREPORT}; GPUK full carveout slice dump; D23 dense block sweep + collect-all fix for mode 23.
- **Toolchain**: kaihen/tools/cuda13.5/ — PC CUDA C++ → sm_88 cubin (NVRTC path) + nvdisasm; validated round-trip vs on-device cubins. **S2 GA10F = SM 8.8** (EF_CUDA_SM88). Two live cubins disassembled from GPU memory (ResizeBilinearKernel complete; ResizeVectorizedH2x4BilinearKernel rebuilt from partial capture).

---

## OPEN THREADS FOR THE NEXT SESSION

1. **PMU DMA steer design** (the only WPR1 route left) — read-only observation of +0x40/+0x44 config updates during GPU power transitions first (PMU-DEEP masked scans at different power states), writes only with crash-recovery plan.
2. **Two live cubins + toolchain** → design the cubin load path (GMMU-GSV maps our pages; remaining piece = how nvkernel triggers kernel launch for cubins loaded outside CUDA runtime).
3. **D20C 4-run deterministic fetch loss** (~176 blocks incl. pwgen cubin tail pfn 0xdc5b) — needs fecs-probe.txt/gpu-cmpt-probe.txt tails around the empty-run tags.
4. ~~pwgen cubin #2's ELF header~~ Closed: see section 8 of the corrections file.
