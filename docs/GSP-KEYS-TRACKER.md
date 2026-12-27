# GSP + Keys tracker (WPR1 / HS ACR)

Working tracker for the three open GSP/keys sub-threads. Resume here; mark each
status as it moves. Mirrored in Hindsight (initiative "GSP + keys: WPR1 / HS ACR").

Console: Switch 2 (T239 / GA10F), FW 23.0.1, kaiHEN donor runtime.

## The one governing fact

WPR1 (`0x80000000..0x807effff`, 7.875 MiB) holds the HS/ACR secret state. Its
read filter was read live over BAR0 from the nvgpu-probe donor (`tag=3d44`,
`fecs_common.hpp` reads `+0x1fa814/+0x1fa818`; see `SWITCH2-DMA-ISOLATION-AUDIT.md` 1.1):

- `WPR_ALLOW_READ  (+0x1fa814) = 0x00000cc0`
- `WPR_ALLOW_WRITE (+0x1fa818) = 0x08000cc0`
- `WPR1_ADDR_LO/HI (+0x1fa81c/20) = 0x00800000 / 0x00807e00`
- WPR2 disabled (`+0x1fa824=0x1ffffe00`, `+0x1fa828=0`), LOCK disabled (`+0x1fa82c/30=0`)

HS ACR runs on the GSP RISC-V at GPU boot (`0xca7e0` loads `acr-gsp[-c].*.encrypt.bin.prod`),
programs this filter, authenticates/boots PMU + FECS + GPCCS, then halts and hands
the GSP to its scheduler/RM. nvservices CPU code only *reads* the filter.

Reading WPR1 requires a GPU falcon executing at the secure level the mask allows.
No CPU or level-0 engine path we control (CPU `SVC 0x55`, FECS method-0x67) is in it.

---

## Thread 4 — CCE (compute/CE) read of WPR1 via GMMU  [CLOSED — killed by code analysis, 2026-12-25]

Idea (user): use the proven compute (`0xC7C0`) / CE (`0xC7B5`) + GMMU-GSV native
mapping, running under nvservices, to read WPR1 — or reach SEC2/GSP — at the FB aperture.

**Killed before a console run, by reading the mapping primitives:**
- Both GPU-mapping paths back the GPU VA with the caller's **sysmem** pages only.
  `KGsv101` (`probe_gmmu.c:521-533`) registers a CPU VA range (`gsv_buf`), and
  `KGsv211` maps that `mem_tok` — no field for a vidmem/FB PA. The nvhost-as-gpu
  path is the same: nvmap `Alloc` uses `heapmask=0` / `addr=caller heap`
  (`probe_gmmu.c:827-834`), `MapBufferEx` maps that sysmem handle. There is no
  `heapmask`/vidmem/carveout/fixed-PA path anywhere in the GPU code.
- So we **cannot construct** a GPU mapping pointing at WPR1's FB PA `0x80000000`;
  RM will not hand out a vidmem handle at that reserved PA either. The CCE route is
  blocked at *mapping construction*, before the firewall is even reached.
- And even if a mapping existed: a compute/CE access runs on an nvservices channel at
  **level 0 (NS)**. The MMU WPR filter (`0xcc0` = levels 2 & 3) checks the *requester's*
  level on every WPR-range access regardless of how the VA was mapped → faulted/zeroed,
  exactly as FECS hard-stalled.
- **SEC2/GSP are unreachable by this datapath at all**: their DMEM/IMEM are
  falcon-internal, not in the GMMU/FB address space, so no CE copy or compute load can
  even form an address that lands there.

Verdict: the CCE cannot read WPR1 or SEC2/GSP. Mapping is impossible to construct and
the privilege is wrong. Moving to Thread 5.

## Thread 5 — nvservices → GSP RM RPC lateral movement  [STARTED 2026-12-25]

The real HS lever: not reading HS, but getting the already-authenticated GSP (signed RM
firmware) to act for us. We run code **as nvservices** (donor `0400000000000019`), the
CPU-side RM client that drives GSP over an RPC/control interface. Target: enumerate the
GSP RPC command-submission path and RM control-handler surface in
`re/nvservices_mem.bin` (sha `977d1a42…`, base `0x7100000000`); look for a control that
relocates/exposes WPR, a debug/vbios path, or a reachable memory-safety bug in a GSP RPC
handler. GSP won't dump keys via a normal control, so this is an RE/fuzzing project —
the only route that can end at keys on stock firmware. Known entry points to anchor from:
`0xca7e0` (ACR load), `0x848a0` (GSP halt-wait), `0x675e0` (scheduler power-on),
`0xe3fd0..0xe4800` (GSP engine drive/reset, `+0x1103c0`).

### First RE pass (2026-12-25) — key structural finding
Analysis bundle lives at `Documentation/ns2research/evidence/modules/nvservices/`
(functions.tsv, xrefs.csv, OUTGOING-TIPC.md, IPC-COMMANDS.md). All four anchor
functions confirmed present (`0x675e0`, `0x848a0`, `0xca7e0`, `0xe3fd0`).

**nvservices holds no GSP RPC machinery of its own — it is a thin TIPC forwarder.**
Per `OUTGOING-TIPC.md`, nvservices drives the GPU only through the **kernel** GPU
driver over TIPC: `gpuk:drv / KDriverRoot` (cmd 1) and **`KDriverSession`**. So
"nvservices → GSP" really means the KDriverSession command set, and the actual GSP
RPC / RM lives in the **kernel** driver (behind `gpuk:drv`) and GSP firmware — not in
nvservices userspace. The ACR-GSP image strings sit in nvservices (`0x12cc50`
`acr-gsp-c.text.encrypt.bin.prod` …) because nvservices stages the bootstrap, but the
message machinery is kernel-side.

**The GSP-reachable surface from our donor = the KDriverSession command set** (our
donor opens `gpuk:drv`/`gpuk:gsv` and already sends many of these):
`11 12 21 22 24 25 31 101 102 103 104 202 203 204 208 209 256 271 401 404 405 406 407
408 415 501 502 504 505 506 507 1001 1101 1103 1104 1105 1106`.
Already exercised: 26/33 (factory/AS via gsv), 101/202/211 (map), 24/25/22 (teardown),
404-408/415 (carveout slice claim/map/read — the KDriverSession-407 dumps). Untriaged
candidates worth RE for a WPR/ACR/GSP-memory lever: 203, 204, 208, 209, 256, 271, 501,
505, 506, 507, 1001, 1101-1106.

**Next sub-steps:** (1) triage those KDriverSession commands for any that touch WPR/ACR
or GSP memory config; (2) shift the RE target to the **kernel GPU driver** (the handler
behind `gpuk:drv`) since that is where the GSP RPC and any exploitable handler lives;
(3) GSP firmware itself is the deepest target.

### Triage pass 1 (2026-12-25) — KDriverSession command groups
Source: the **nvkernel** evidence bundle (`Documentation/ns2research/evidence/modules/nvkernel/`)
— `TIPC-COMMANDS.md` (receiver wire contracts), `COMMAND-SEMANTIC-COVERAGE.md` and
`INCOMING-IMPLEMENTATIONS.md` (per-command handler addresses). KDriverSession dispatch =
nvkernel `0x10d820`. The bundle gives the full command map + handler addresses but **no
decompiled bodies and no established semantic names**, so triage below is by wire-contract
shape + command-number grouping. Deeper requires decompiling the handlers (live REA on
Ghidra 12.2, pending an MCP reconnect — the registration is fixed but the running server
still holds 12.1.4; no nvkernel binary is in the repo to objdump).

Groups (handler @ nvkernel offset):
- **Memory register/map** 101-104, 171-173 — small payloads. Level-0, firewall-bound.
- **Address-space / page-table** 201-209 (big structs: 201=52B, 207=48B `@0x116cc0`,
  209=56B `@0x117870`; 205 has an A-buffer in). Configures GMMU/AS at level 0 → same WPR wall.
- **Carveout slice** 401, 404-408, 415 — the memory-access group. 404 claim `@0x118d10`,
  405 release, 406 getPA, 407 read (B-buffer out) `@0x119830`, 408 write (A-buffer in),
  415 returns 16B `@0x119ea0`. Already used (KDriverSession-407 dumps); **WPR slices are
  nvservices-owned → 404 denied**. 415 (16B reply) is the one unexplored member.
- **500 group** 501-507 — 504 returns 12B, 505=52B in (big setter) `@0x11ac70`, 507
  returns 20B. Purpose unknown (clock/power/diag config?).
- **1000/1100 group** 1001, 1101-1106 — 4-8B getters/setters. Low value.
- **8000 / 8800 "diagnostic" group** — **the standout lever candidates.** 8001-8003 (4B
  in/out, `@0x11d170+`). **8800 (28B in + B-buffer OUT, `@0x11d460`), 8801 (4B in →
  28B OUT, `@0x11db60`), 8802 (28B in + B-buffer out, `@0x11df70`), 8803 (16B in +
  B-buffer out, `@0x11e440`)** — high engineering/debug numbering and they **read data
  back into caller buffers**. If any reads a caller-addressed GPU memory/register, it is
  a potential lever. Our donor opens `gpuk:drv` but has **never touched the 8000/8800 group**.

**Verdict of pass 1:** the memory/AS/slice groups all hit the known level-0 WPR wall or
the nvservices-owned-slice denial. The only genuinely unexplored, high-value surface is
the **8800-8803 read-back commands** — decompiled in pass 2.

### Triage pass 2 (2026-12-25) — decompiled the candidate handlers (REA / Ghidra 12.2 on `nvkernel_mem.bin`)
REA repointed to Ghidra 12.2 and live. Decompiled the four candidates; **all are
introspection or ownership-gated, none is an arbitrary-memory read:**
- **8800 `@0x11d460`** → core `FUN_000c8060`: a **GMMU page-table walk** over the caller's
  page-aligned `[start,end]` VA range (47-bit splits, per-page loop) that writes 64-byte
  PTE/descriptor records to the output buffer. Returns *mapping metadata*, not memory
  contents; the page tables are level-0 sysmem.
- **8801 `@0x11db60`** → AS geometry getter: returns page size `0x1000` and VA max
  `0xffffffffff` for the selected AS/handle. No read.
- **415 `@0x119ea0`** → `FUN_0011eda0`: single-page (`end-start==0xfff`) **VA→physical
  translation**, returns a PTE/phys descriptor for one page. Metadata, level-0.
- **407 `@0x119830`** (the actual carveout slice read): validates the slice id against the
  **8 slots the session owns** (`piVar11[0x3f..0x46]`, id 1..8) and bounds the read to that
  slice's registered base (`+400`) / size (`+0x198`) — `offset<=size` and `offset+len<=size`,
  both checked. No caller-controlled PA; **WPR is not claimable** (nvservices owns it, 404
  denied), so 407 cannot reach WPR.

**Thread 5 verdict:** the nvservices → kernel-GPU-driver (`gpuk:drv`/KDriverSession) surface
exposes **no command that reads arbitrary physical / vidmem bypassing the WPR mask or slice
ownership.** Every memory-touching command is either GMMU-mediated at level 0
(so WPR-firewalled) or bounded to a session-owned carveout slice. The decompiled handlers'
bounds checks look correct (no obvious off-by-one / overflow). Lateral-movement-by-command
has **no low-hanging read lever.**

**What remains (both large, uncertain):** (1) a memory-safety **bug hunt** across the
KDriverSession handlers and their PTE writers (`FUN_000caee0/000cc800/000c8780`) — needs
on-console fuzzing, crash-heavy; (2) **GSP firmware** RE, the deepest layer. Neither is a
quick win; the stock-firmware HS key hunt remains walled.

## Thread 6 — kernel GMMU bug hunt  [slice R/W surface EXHAUSTED-NEGATIVE (407/408/415 all bounds-check); only heavier leads remain, 2026-12-25]

Rationale: a memory-safety bug in the kernel GPU driver → kernel R/W → reprogram
`PFB WPR_ALLOW_READ (+0x1fa814)` to admit level 0 → read WPR freely. The richest prize.

First-pass static audit (REA/Ghidra 12.2 on `nvkernel_mem.bin`) of the 6 core GMMU
handlers/writers: 8800 `@0x11d460`, 407 `@0x119830`, 415 `@0x119ea0`, the range-extent
helper `FUN_000c8540 @0xc8540`, and the PTE writers `FUN_000caee0 @0xcaee0` /
`FUN_000cc800 @0xcc800`. Findings: the code is **defensively written** — caller VA ranges
are alignment-masked (2 MiB / `0xffffffffffe00000`, 47/38-bit splits), every arithmetic
step that could overflow is guarded by an explicit `CARRY8`/bounds check that calls the
panic stub `FUN_00002d10` (UndefinedInstructionException) rather than proceeding, and all
page-table indices are masked (`&7`, `&0x1ff`, `&0x3f`) before use. **No obvious
off-by-one / OOB / integer-overflow** in the sampled functions.

Not a dead end, but not a quick win: a real exploit hunt would need exhaustive modelling
of caller-input flow through the alloc/free/reply paths (`FUN_000cb1c0/000cb380/000ccda0/
00016c60`, session setup, reply writers) plus **on-console fuzzing** (malformed handles/
ranges, watch for a non-panic fault) — a multi-day effort, crash-heavy, success not
guaranteed. Left open as the main remaining lead if the campaign resumes.

### Fuzzer built (2026-12-25) — GPUK-FUZZ, read-only v1
`programs/gpu-cmpt-probe/source/probe_gpuk_fuzz.c` → launcher menu entry **GPUK-FUZZ**
(staged `kai-local/gpu-cmpt-probe.nro` sha `6efa7062…` = **v2 write-side**; the
read-only build was `0c9eaad2…`; builds clean). Two fix
iterations: `52140754` had a wrong KDriverRoot cmd1 shape (fixed in `6ecfd929`:
cmd1 needs the 8-byte `{id, flag, pad}` input + a copy-in `CUR_PROCESS_HANDLE`,
trying ids 1..3); `6ecfd929` leaked the session + root handles, and since the
launcher process persists across menu selections it exhausted the 2 KDriverRoot
slots (stock nvservices holds 1) so re-runs failed to open with `0x200f3`/`0x80f3`
— fixed in `0c9eaad2` by `tipcClose(&drv)` + `tipcClose(&root)` each run.

Run results: **corpus EXHAUSTED — no crasher in the 18-case read-only corpus**
(fuzz-state.txt=18, final run printed `corpus EXHAUSTED`). All 16 active cases
SURVIVED; the `0c9eaad2` handle-leak fix confirmed (sessions `0x3e81d1`→`0x3f81d1`→
`0x4081d1`, clean opens every run). cmd 407 returns `0x0` on in-bounds offsets and
`0x000100f3` (invalid) on every out-of-range / overflow offset+len pair (cases 7,9,10)
— the slice-read bound holds exactly. cmd 415 valid single-page translate `0x0`;
end<start / multi-page / unaligned / huge-end (cases 12..15) all `0x000100f3`. cases
16..17 = cmd 408. **WRITE SIDE (v2, case 16) also clean:** `408 off=size len=0x1000`
returned `rc=0x00000000` — survived, no fault. KEY FINDING: this mirrors the READ side
(cases 3/4 `407 off=size` also returned `0x0`, not the invalid error) — the handler does
**not** enforce our claimed `0x10000` slice size as a hard edge; it validates against the
kernel's (rounded-up, larger) *real backing allocation*, so `offset=size` is still
in-bounds and the write lands in benign slice-backing RAM. The `0x000100f3` rejections
(cases 7/9/10) are integer-**overflow** guards, not size enforcement. So case 16 is a
benign in-allocation write, **not** a confirmed OOB-past-allocation — no corruption
primitive yet. **GPUK-SLICEMAP then measured the true edge:** the `pmucode` backing is a
**FIXED `0x40000` (256 KiB) region** — every requested size `0x1000..0x40000` backs the
same `0x40000` (reads fail at `0x40000`); claims `>0x40000` are rejected `0x000300f3`. So
the size arg is capped to a fixed named region, and our `0x10000` write was `0x30000` bytes
INSIDE it. **v3 (sha `89ac2027`) retargets the write to the TRUE edge:** case 16 = cmd408
`off=0x40000 len=0x1000` (controlled +1 page past the real end, adjacent GPU RAM,
reboot-safe); far case 17 = `off=0x80000` stays gated (`kFuzzEnableWriteWild`). This is the
one decisive write never yet run. **RESULT: `SURVIVED rc=0x000100f3`** — the edge write was
rejected with the exact invalid-range error the read handler gives. **cmd 408 bounds-checks
against the real allocation identically to cmd 407 — fully guarded, no OOB, no fault.** The
far case 17 (`0x80000`) is moot (the check already fired at `0x40000`). **The gpuk:drv slice
R/W surface (claim 404 / release 405 / read 407 / write 408 / VA→PA 415) is now
exhausted-NEGATIVE: every handler validates offset/length against the real backing
allocation and rejects cleanly.** No cheap kernel-OOB here. Thread 6's remaining leads are
the heavier ones: a *different* KDriverSession command's handler (Thread 5 candidates 203,
204, 208, 209, 256, 271, 501 — each needs its input shape RE'd first), or the firmware-mod
lifts (Thread 3 nvservices bit-6 aperture patch). Runs in the
launcher via `sm_proxy`; opens `gpuk:drv` → KDriverRoot cmd1 → KDriverSession, sets up a
`'driver'` AS (cmd31) + a claimed `pmucode` slice (cmd404, size `0x10000`), then sends a
boundary-value corpus. v1 is **read-only**: cmd 407 (slice read) offset/out-length
boundaries + integer-overflow pairs, and cmd 415 (VA→PA) range perturbations. cmd 408
(slice WRITE, the real OOB-write primitive) is **gated off** (`kFuzzEnableWrite=0`) — brick
risk; only enable after a read-side crash is understood.

Resumable crash-attribution (mirrors D20C/D23): state file `sdmc:/kaihen/logs/fuzz-state.txt`
= `"<cursor> <last_attempted>"`. Each case writes `last_attempted=cursor` + flush, logs
`ATTEMPT` + flush, sends, logs `SURVIVED rc=…`, advances cursor + flush. After a reboot, if
`cursor==last_attempted` the harness prints `*** CONFIRMED KERNEL CRASHER *** case N` and
skips it. Runs `kFuzzBatch=6` cases per launch. Map a crash's fault PC (from ERPT-DRAIN /
CREPORT) to a handler via the nvkernel evidence bundle (407`@0x119830`, 415`@0x119ea0`,
and the PTE writers `0xcaee0/0xcc800`).

**v2 write-side (sha `6efa7062`):** `kFuzzEnableWrite=1` arms cmd 408 case 16 only
(`off=size len=0x1000` — one page past the claimed pmucode slice); `kFuzzEnableWriteWild=0`
keeps case 17 (`0xffff…f000`) off. Each live write case runs ALONE in its launch
(deferred to a fresh launch if any case already ran) so a brick pins exactly one case.
**NAND is the only brick risk, not RAM:** an OOB write into GPU/kernel RAM clears on
reboot; case 16 lands in a GPU slice (VRAM/sysmem) = RAM = reboot-safe. Case 17's target
is unknown (could hit a NAND-backed DMA buffer) → keep it gated until case 16's fault PC
shows where the write landed. To run the write pass, seed `sdmc:/kaihen/logs/fuzz-state.txt`
with `16 -1` (jumps straight to case 16) — or delete it to re-run the 16 safe reads first,
then case 16 runs alone.

**GPUK-SLICEMAP (read-only, sha `27764cde`):** new launcher entry that maps the slice's
*real* backing-allocation edge (the write-side showed the handler bounds-checks against the
real allocation, not our requested size). For a sweep of requested sizes (0x1000..0x100000,
incl. off-boundary 0x3000/0x5000/0x11000/0x1f000) it claims the `pmucode` slice (cmd404),
exponential- then binary-searches (page-granular) the largest offset whose 1-byte cmd 407
read still returns `0x0`; the first failing offset = real end. Logs `claim=… real_end=…
round=+…` per size. Reads only → reboot-safe (past-edge reads return `0x000100f3`, not a
fault). Comparing real_end across requested sizes reveals the rounding rule — or that the
size arg is ignored for a fixed named region. **Run GPUK-SLICEMAP first; it tells us where
a *controlled* OOB write (one page past the true edge) would have to aim** before arming any
wider write case.

**Run workflow:** copy the staged `gpu-cmpt-probe.nro`; run **GPUK-FUZZ**; read
`gpu-cmpt-probe.txt`. If it reaches `batch done … survived`, re-run for the next batch
until `corpus EXHAUSTED` (no crasher) or a run reboots the console → reboot, run
**ERPT-DRAIN**/**CREPORT** for the fault PC, then re-run GPUK-FUZZ (it records the crasher
and continues). The corpus is 18 cases (16 read-only active + 2 write gated).

## Thread 7 — GSP firmware RE  [production images still encrypted; debug images readable, 2026-12-27]

**Update 2026-12-27:** the "dead end" below holds only for the production images. The
debug images are decrypted; see "Thread 7 addendum" at the end of this file.

The GSP RISC-V firmware images we hold (`ucode/acr-gsp*.encrypt.bin[.prod]`,
`automatic-scheduler*`, `gsp-stress*`) and the HS blobs extracted from the carveout
(`re/hs_blobs/hs_blob{1..4}*.bin`) all measure **~8.00 bits/byte entropy = encrypted**.
Reading the firmware that holds the keys requires the fused decryption keys — the very
keys we are hunting. Chicken-and-egg; **RE of the production
images is a dead end on stock firmware** (the debug images are not, see the addendum).
The only GSP code readable in the clear is the bootloader-stub strings in nvservices
(e.g. `*** RISCV ENCOUNTERED MEMERR ***`, `identity MPU mapping set up by the bootloader`).

---

## Campaign status (2026-12-25): walled on stock firmware
All avenues to WPR1 / HS keys are closed for a direct or low-effort route:
Thread 1 mask decode (done), Thread 2 PMU (mailboxes, dead end), Thread 3 ACR/GSP boot
(fused in-flight decrypt), Thread 4 CCE→WPR1 GMMU (unconstructable + level-0), Thread 5
nvservices→GSP command surface (no arbitrary-read command), Thread 6 kernel bug hunt (no
bug in first-pass audit; large fuzzing effort remains), Thread 7 GSP firmware (production encrypted;
debug images readable since 2026-12-27, which gave no keys or WPR1 access).
The only non-walled continuation is the open-ended Thread 6 fuzzing effort.

---

## Thread 1 — Decode the mask precisely  [DONE as far as references allow]

Goal: know exactly which engine/level each set bit of `WPR_ALLOW_READ = 0xcc0`
authorizes, so we can tell whether any reachable engine is already an allowed reader.

**Known for certain (layout-independent):** `0xcc0 = 0b1100_1100_0000`. Only bits
6, 7, 10, 11 are set; the low 6 bits are clear. The mask is sparse — most slots
denied. `ALLOW_WRITE = 0x08000cc0` = the same low 12 bits plus bit 27 (a separate
global write-enable or a high-region field).

**Interpretation (two independent facts from THIS console support it):** the register
carries a 4-bit allow field per WPR region — WPR1 in bits [7:4], WPR2 in bits [11:8],
bits [3:0] (WPR0/none) = 0. Then WPR1 field = `0xc` and WPR2 field = `0xc`, where
`0xc = 0b1100` = falcon secure **levels 2 and 3** (Light-Secure, Heavy-Secure); L0/L1
denied. Support:
1. CPU `SVC 0x55` on WPR1 denied (L0) and FECS method-0x67 reads freeze (our FECS
   path is L0) — L0 is excluded, as the mask says.
2. WPR2 is **disabled** on this console (`ADDR_LO=0x1ffffe00`, empty) yet still carries
   the same `0xc` allow field. A per-client-ID map would not sit identically on an
   active and an empty region; a fixed **level** policy (L2/L3) would. So the nibble
   encodes allowed secure levels, not specific engine IDs.

**What stays unconfirmable from references:** NVIDIA does not publish
`NV_PFB_PRI_MMU_WPR_ALLOW_READ`'s field names. Verified absent in: `re/ogkm`
ga100/tu102 `dev_fb.h` (have the WPR *address* regs, not ALLOW_*), `re/nvgpu`,
`re/envytools`; the nova-core LKML patch series (v4 04/10, March 2026) defines only
WPR2 address regs; web search finds no public field layout. The HS ACR binary that
programs it is encrypted. So the exact [7:4]/[11:8] split and the level-vs-ID meaning
are the best-supported reading, not a quoted spec.

**Bottom line for keys:** no CPU or level-0/1 engine path we control is an allowed
WPR1 reader. Only level-2/3 falcon microcode (HS/LS) is — which is what Threads 2 and
3 would have to reach. Full certainty on the bit map would need an internal NVIDIA
hwref (not public) or driving a known-level engine against WPR1 to observe allow/deny.

---

## Thread 2 — PMU DMA-steer route  [CLOSED — dead end, confirmed by PMU-DEEP run tag 58ef, 2026-12-25]

**Verdict: the steer premise is wrong; no lever here.** The PMU-DEEP (mode 26) map
confirmed `+0x40/+0x44` are the Falcon **mailbox** pair (`NV_PFALCON_FALCON_MAILBOX0/1`,
`re/ogkm/.../ga100/dev_falcon_v4.h:44-45`), not a DMA descriptor. They still read
`0x83090000` / `0x80600000` — stale boot/ACR handshake scratch, not an active DMA
pointer (nvservices zeroes `0x10a044` during the handshake, `0xa34c4..0xa34d4`). The
PMU's real control/DMEM registers read secure-gated from CPU L0 (`CPUCTL +0x100 =
0xbadf5720`, and `0xbadf5720`/`0xbadf5040` across the block); the DMEM access ports
(`+0x1c0..`) are both masked (abort-risk) and would read gated anyway. So there is no
read-only lever, and the only writable registers here (mailboxes) don't steer a DMA.
The mode-26 scan itself ran clean (no 2162-0002 abort) — the masked design is safe,
but it has nothing left to find. SVC 0x55 also re-confirmed `pmu_axi_10a000`,
`wpr1_32m`, and all `kac_*` ranges return `0xf201` (ungranted).

Map highlights (tag `58ef`): `+0xf8 = 0x0010a000` (self base), `+0x108 = 0x800e0100`
(HWCFG1), `+0xf4 = 0x00018733` (HWCFG2), `+0x50/+0x54/+0x480 = 0x600d7a03`, `+0x3b8 =
0x5aa5a5a5` — sentinels/status, no DMEM data.

### Original (now-refuted) design, kept as history

PMU block (BAR0+0x10a000) config `+0x40/+0x44 = {0x0083090000, 0x80600000}` =
{carveout NVRM page (readable), a WPR1 interior PA `0x0080600000`}. If the PMU
(an HS/LS engine, so possibly an allowed reader) can DMA WPR1, steering that DMA to
a carveout scratch page we can read would expose content.

**Already recorded in Hindsight / docs (no new run needed to know this):**
- The `+0x40/+0x44` values above are already captured from a live PMU read, so the
  read-only observation is essentially done: `+0x44` points inside WPR1.
- PMU falcon regs are mostly CPU-gated: mode-25 (tag `d9c6`) read PMU falcon
  `CPUCTL=0xbadf5720`, `SCTL=0xbadf5720` (gated); PMU RISC-V `CPUCTL=0x80` (active).
  So the PMU runs, but its control regs read back as `badf…` from the CPU.
- nvservices holds the PMU base only as a KAC range (`0x0010a000-0x0010bfff`) + a
  tiny inline getter at `m0+0xa3690` (returns `0x0010a000`); no literal config
  constants, no static refs — the `+0x40/+0x44` semantics are not in nvservices code.
- Staged probes exist: `PMU-DEEP` (mode 26, full word scan of `0x10a000..0x10b000`
  masked + `0x503000..0x503800`), `PMU-AXI` (AXI-alias test). PMU candidate
  `0x0010a000` is a Tegra-AXI PA; the donor maps it only if its page list includes it.

**Blocked on:** the actual DMA-steer needs PMU register *semantics* (what triggers a
DMA, how the destination is set) that are not in any source we have, and it needs a
*write* to live PMU registers — which risks the 2162-0002 nvservices SDK abort.
Masked scans only (skip `+0x170-0x2ff`, `+0x600-0x7ff`, `+0x870-0x9ff`, `+0xb00-0xb6f`,
`+0xe60-0xfff`); erpt/creport forensics ready; reboot expected if it trips.

**Not yet done:** a recorded `PMU-DEEP` (mode 26) run — staged but no run log found.
That read-only scan is the one safe next step; it may or may not reveal a DMEM/DMA
register, since much of the block reads back gated.

---

## Thread 3 — ACR / GSP boot handoff  [entry points mapped; the key hunt itself is closed on stock fw]

Goal: understand how ACR authenticates PMU/FECS/GPCCS and whether any step is
observable or influenceable. Entry points already located in nvservices:
`0xca7e0` (ACR load), `0x848a0` (halt-wait on GSP CPUCTL bit 4), `0x675e0`
(automatic-scheduler GSP power-on), `0xe3fd0..0xe4800` (GSP engine drive/reset,
`+0x1103c0`). ACR's own privilege level is unconfirmed (manifest encrypted).

**The overriding finding already in Hindsight:** the HS key hunt is **closed on stock
firmware** — nvservices' CPU-readable SEC2/GSP apertures were never enabled (flags
bits 6/7 have no writer), and the bootstrap `xcld`/`xdld` path decrypts in-flight with
*fused* keys. So even a successful WPR1 read may not yield usable key material; the
keys don't sit in plaintext in a place a read-only probe reaches. This is why the
plain "scan memory for keys" route was abandoned.

**Still open (would need firmware modification, recorded as last resorts):**
- nvservices bit-6 aperture patch — patch nvservices in memory pre-init to set flags
  bit 6 (`0x40`) so `FUN_7100071b40` maps the SEC2 aperture, then the donor reads it.
- The ACI0 KAC-grant patch was already tried and is **closed**: the kernel takes KAC
  from the signed ACID for system programs, so unsigned-ACI0 edits are ignored
  (`HANDOFF-WPR1-CAMPAIGN-2026-12-25.md`).

---

## Done / closed on this thread

- WPR1 is unreadable by CPU (KAC denies; ACI0 patch ignored — kernel takes KAC
  from the signed ACID) and by GPU FECS at L0 (hardware freeze). See
  `HANDOFF-WPR1-CAMPAIGN-2026-12-25.md`.
- "HS aperture never enabled" and "scheduler, not ACR" were wrong; corrected in
  `HANDOFF-WPR1-CAMPAIGN-2026-12-25-GEMINI-CORRECTIONS.md` (ACR does run on GSP at
  boot and programs WPR1).

---

## Thread 3 addendum (2026-12-26): the "sec2 aperture" is a GPU address space, not a window into SEC2

Traced offline in `re/nvservices_mem.bin` (base `0x7100000000`):
- **Gate (`0x71ed0`..`0x71f20`):** it loads the flag word `[[g+0x138]+8]`. Bit 6 set
  calls `0x720f0(g, g+0xf08, "sec2", [g+0xd70]+8)`, and bit 7 set calls the same
  with `g+0xf88, "gsp"`. On stock firmware both bits are 0, so neither runs.
- **`0x720f0`, step by step:**
  1. Calls a GPU op at `[g+0x9410]` and gets a page size (w20).
  2. Stores `0x8000000` (128 MiB) as the address-space size.
  3. Calls `0x70500(g, page_size, 0x1000, 0, 0x7fff000, 0, …, name)`, which creates a
     **virtual address space**: a 4 KiB low hole plus `0x8000000-0x1000` reserved.
     NULL returns `-12` (ENOMEM).
  4. Calls `0x59b20(4, …)`, which allocates the **instance block**. On failure it
     drops the address space's reference (`ldaddal -1` at `+0x54`) and frees it.
  5. Clears the block (`0x1272e0`) and calls the op at `[g+0x9380]` to bind the
     address space into it.
  This matches the shape of nvgpu's engine-ucode VM setup
  (`nvgpu_vm_init(big_page, SZ_4K, 0, aperture - SZ_4K, …, "sec2")`, then
  `alloc_inst_block`, then `init_inst_block`). That name comes from my memory of
  open-source nvgpu, not from source checked here.
- **What it means:**
  - Bit 6 gives SEC2 a GMMU context: 128 MiB of GPU virtual addresses SEC2 can
    DMA through, plus the instance block that points at its page tables.
  - It maps nothing for the CPU and allocates no data buffer beyond page tables.
  - It opens no view into SEC2's IMEM/DMEM or WPR1.
  - Any SEC2 access through it would still go through the PFB WPR filter
    (`WPR_ALLOW_READ=0xcc0`).
- **Verdict:** the nvservices bit-6/bit-7 patch is closed as a key or WPR1 route. It
  could not be applied anyway: kaiHEN starts after nvservices has finished init, and
  `exefs_patches` only covers game NSOs (`layeredfs/README.md`).

---

## Thread 7 addendum (2026-12-27): debug GSP firmware decrypted and compared with the live scheduler

Addresses starting `0x10xxxx` below are in the decrypted debug scheduler unless marked
as nvservices or BAR0. Source material: `splprobe/more/gsp-debug-probe-bundle/`.

### Decryption (confirmed offline)
- The debug images (`acr-gsp`, `automatic-scheduler`, `gsp-stress`) are AES-128-CBC under
  NVIDIA's public test keys: slot `0x31` for text/data, `0x2e` for manifests, IV = first
  16 bytes. 8 of the friend's 9 outputs were reproduced byte for byte. The ninth
  (scheduler manifest) was not checked.
- All 256 test-key slots fail on the production images.
- The same keys were tried on BCT, MB1, PSC-BL, MBCT and both package2 files: no match.
  Not covered: XTS, derived keys, unusual nonces.
- Debug ACR: `gpu_mode == 0x10000` (descriptor `+0x58`) skips the signature check and
  decryption. The carveout dumps show `gpu_mode = 0`.

### Live scheduler against the debug image (console runs)
| Test | Tag | Result |
|---|---|---|
| `GSP-MEM` (mode 31) | b269 | `MAILBOX1 = 0xf1f2f3f4`, as in the debug image. IMEM/DMEM ports read 0 (inconclusive) |
| `GSP-SCHED` (mode 32) | 9e7d, bd29, 39eb, 97a0 | `MAILBOX0` counts about 180/s; both queues empty and in the expected ranges |
| `GSP-EMEM` (mode 33) | f748 | 4 KiB queue memory readable through EMEM port 3; nvservices uses port 0 |
| `GSP-SCHED` with `0x110808` | 97a0 | `0x00000000` |
| `GSP-SYNC` (nvservices ioctl) | none | IDs `0xc1` and `0xb0`, both set |

Everything compared so far matches. That is strong evidence that production behaves like
the debug build, not proof that the two builds are identical.

### Queue format
- BAR0: command head/tail `0x110c00`/`0x110c04`, message head/tail `0x110c80`/`0x110c84`,
  pending `0x110a00` bit 0. Bit 3 was set in every run; meaning unknown.
- Pointers are `0x01000000` + EMEM offset. Replies `0x000-0x7ff`, commands `0x800-0xfff`.
- Header: opcode, size, flags, seq (one byte each); entries are 4-byte aligned; opcode 0
  is a rewind marker. Replies are 6 bytes with status in byte 5 (0 = success).
- Replies seen in f748, all successful: `0x03` x2, `0x05` x14, `0x06` x12, `0x07` x82,
  `0x09` x1, `0x0e` x1, `0x10` x1, `0x11` x69.

### Command 0x10
- Takes two counter addresses: the scheduler watches the first and advances the second.
  Probably frame-timing sync through syncpoints (inferred from base + ID * stride).
- nvservices sent it once in the f748 session. It builds the addresses itself from two IDs
  and rejects a base outside its own list of mappings.
- The IDs belong to `/dev/nvhost-nvs-gpu` (dispatcher nvservices `0x661c0`): ioctl `0x0e`
  sets them, `0x14` (`0xc0080614`) reads them. Who sets them is not confirmed (`vi2` likely).
- `0x110808` holds the first counter's value from when `0x10` ran. Both IDs are set, so the
  zero most likely means that counter was still 0.

### Verdict
- Useful as a readable guide to the production scheduler and ACR.
- No production keys, no WPR1 access, no code execution on the GSP.
- Sending our own commands to the live queue was not done.

### Still unknown
- Whether the production and debug builds differ in places we have not compared.
- Whether the GSP scheduler can reach WPR1 (`WPR_ALLOW_READ` level not decoded, Thread 1).
- The meaning of `0x110a00` bit 3.

Code: modes 31-33 in `programs/donors/nvgpu-probe/source/gsp_mem_audit.cpp`; `GSP-SYNC` in
`programs/gpu-cmpt-probe/source/probe_nvdrv.c`.
