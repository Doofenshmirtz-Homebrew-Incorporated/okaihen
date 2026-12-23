# FECS DMEM Validation + GPU-DMA/SMMU Probe Plan

Status: **hardware-tested (`pid=243` D1, D4, `pid=255` D5 preflight, 2026-12-23) — PL0 host access to FECS `DMEMD0` / `IMEMD0` directly proven hardware-denied (`0xbadf5488`, `SCTL=0x00007021`, `IMEM/DMEM_PLM=0x0000af88`)**.
- `pid=243` (`mode=1`, `tag=10e1`): `CPUCTL=0x00000060` (`bit 5 STOPPED | bit 6 ALIAS_EN`, `HALTED=0` — proves FECS awake, not security mode by itself), `HWCFG=0x802050a0` (`40 KiB` IMEM / `10 KiB` DMEM), `HWCFG2=0x0`, `FS=0x01010001` (`1 GPC`), `HOST_INT_STATUS=0x0` unchanged.
- `DMEMC0 (+0x4091c0)` IS Level-0 writable (`0x0`, `0x4`, `0x02000000` read back cleanly and restored), **but `DMEMD0 (+0x4091c4)` returned `0xbadf5488` on every read (`baseline`, `flags=0`, `AINCR`) and `AINCR` did NOT increment `DMEMC0` (`0x02000000` stayed `0x02000000`)**.
- **Direct LS/PLM hardware proof (`D4` & `pid=255` `mode=5` preflight):** `SCTL (+0x409240) = 0x00007021` (`LSMODE=1`, `HSMODE=0`), `IMEM_PRIV_LEVEL_MASK (+0x409280) = DMEM_PRIV_LEVEL_MASK (+0x409284) = 0x0000af88` (read nibble `0x8` = L3-only, write nibble `0x8` = L3-only), `TRACEPC=0x7eeb` (normal main loop), `MAILBOX0` `1->0->1` on `method 0x15` ping. In `pid=255`, masking `HOST_INT_ENABLE (+0x409c24)` to `0` read back `0x00600000` (bits 21..22 hardwired/non-maskable at PL0), so the probe aborted cleanly before pushing `0x2e` and restored `0x007f0003` (`HOST_INT_STATUS=0x0` clean).
- **Verdict:** PL0 host access to FECS `DMEMD`/`IMEMD` is directly hardware-denied (`0xbadf5488`, PLM `0x0000af88` L3-only in LS mode `SCTL=0x00007021`). Direct CPU `DMEMD0` paths (`D1`–`D3`) are closed; no NAND writes.
- **Level-0 static follow-up (`audit/falcon_ga10f/fecs_app_code.bin` `0x30cd`):**
  - `method 0x15` (`0x3300`): 13-byte pure PING/NOP writing `0x00000001` to `CTXSW_MAILBOX(0)` (`+0x409800`).
  - `method 0x47` (`0x33ef`, `D[0xe58]`) / `0x46` (`0x3400`, `D[0xe54+idx*4]`): duplicate of `0x2e`/`0x2f` (`0x47` calls `0x7383(0x72)` if `arg != 0`).
  - Error handler `0x7383`: writes error code to `CTXSW_MAILBOX(6)` (`+0x409818`), writes `1` to `HOST_INT_SET` (`+0x409c1c`), and spin-waits on `HOST_INT_STATUS` (`+0x409c18` bit 0) to be cleared (firing `nvservices`'s fault ISR if triggered uncoordinated).

## 1. Stage 1 — gated FECS DMEM validation (`nvgpu-probe.nso`)

### Build / staging
- Source: `kaihen/programs/donors/nvgpu-probe/source/fecs_audit.{hpp,cpp}`, wired in
  `main.cpp` behind the optional 4th `KHNV1` donor argument (`fecs_mode`, default 0).
- Launcher: `kaihen/programs/gpu-cmpt-probe` passes `KHNV1 <read_bar0> 1 <tag> <fecs_mode>`
  and exposes three explicit menu entries:
  - **FECS-D1** (`fecs_mode=1`): preflight only.
  - **FECS-D2** (`fecs_mode=2`): preflight + direct DMEMD scratch write/restore.
  - **FECS-D3** (`fecs_mode=3`): D2 + valid FECS method `0x2f` write/readback/rollback.
  All pre-existing menu entries pass `fecs_mode=0` and never touch FECS registers.
- Artifacts (local, new diagnostic build):
  - `kai-local/donors/nvgpu-probe.nso`, 99,414 B,
    sha256 `3ab8cc67f4982f9bcf087b8740ea52b08a128572fd77b54939bfc50c603a7f0c`
  - `kai-local/programs/gpu-cmpt-probe.nro`, 479,288 B,
    sha256 `ec24140fbb1e4fa652872ed857b0009e102f4b4c007e2986dbece7413a5569cd`
- FECS runs append to one file on the console: `sdmc:/kaihen/logs/fecs-probe.txt`
  (separator header per run; gpu-cmpt-probe also prints the final `FECS RESULT:` line).
- New in this build: `dsb sy` after every GPU MMIO write (nvservices uses `dsb st`),
  DMEMC readback, baseline DMEMD read before any DMEMC write, no-AINCR vs AINCR
  selection tests, HWCFG2 log, and a final `FECS SUMMARY` + single
  `FECS RESULT: OK` / `FECS RESULT: NOT OK` line.

### Static facts used
- FECS BAR0 block base `0x409000` (nvservices KAC maps GPU BAR0 `PA 0x017000000`, 144 MiB):
  - `0x409100` `CPUCTL` (halted read bit 4 in Ampere `dev_falcon_v4.h`)
  - `0x409108` `HWCFG` (`IMEM_SIZE=[8:0]`; `DMEM_SIZE=[17:9]` in 256 B blocks,
    per `hw_pwr_gk20a.h` `pwr_falcon_hwcfg_dmem_size_v`)
  - `0x4091c0` `DMEMC0`, `0x4091c4` `DMEMD0`
  - `0x409500` `METHOD_DATA`, `0x409504` `METHOD_PUSH` (`addr & 0xfff`)
  - `0x409604` `FS` (`num_available_gpcs=[4:0]`; FECS `0x7608` copies it to `D[0xecc]`)
  - `0x409c18` `HOST_INT_STATUS`, `0x409c24` `HOST_INT_ENABLE`
    (`umimp_firmware_method` bit 17, `umimp_illegal_method` bit 18)
- `DMEMC`: `OFFS=[7:2]`, `BLK=[23:8]`, `AINCW=bit24`, `AINCR=bit25`.
  Linear address encoding is `addr & 0x00fffffc`, matching nvgpu's
  `pmu_copy_from_dmem` (`src | aincr`) and `pmu_copy_to_dmem` (`dst | aincw`).
- FECS method dispatch (`0x306e` drains host queue `0x228`; `0x30cd` dispatches):
  - method `0x2e` -> `0x33c8`: stores `D[0xe4c] = arg`, then if `arg==0` succeeds; if
    `arg!=0` falls into error path `0x7383` with code `0x5f` (reported via mailbox and
    host-int/umimp path).
  - method `0x2f` -> `0x33d9`: `i = D[0xe4c]`, writes `D[0xe48 + i*4] = arg`, returns
    success through `0x3300`.
- Scratch target `D[0x15f8]` (index `(0x15f8-0xe48)/4 = 0x1ec`):
  - FECS boot `dataSize = 0x1570`; `fecs_dmem.bin` is `0x1600` B with last nonzero byte
    at `0x888`; `0x1570..0x15ff` is zero padding.
  - No instruction immediate in `[0x1570,0x1600)` except branch targets.
  - Only indexed tables near this region (`0x1548`, `0x154c`, `0x1550`) are bounded by
    `D[0xecc] = FS.num_available_gpcs`; the layout only leaves room for up to three
    8-byte entries before the canary at `0x156c`. Mode 1 logs the actual FS value.
  - Boot `$sp = 0x2800`; scratch is `0x1208` bytes below it (max explicit frame observed
    `add sp -0xc4`).
- Method safety choice: mode 3 uses only the valid `0x2f` handler and preloads `D[0xe4c]`
  through direct `DMEMD`. It does **not** push `0x2e` with a nonzero index, because that
  triggers FECS error reporting (`0x7383`, `HOST_INT_STATUS.umimp_firmware_method`) and
  nvgpu enables that interrupt; proving the store-before-reject path is a later, separate
  risk decision.

### Mode behavior
- **Mode 1 (preflight):** reads `CPUCTL`, `HWCFG`, `HWCFG2`, `FS`, `DMEMC0`,
  `HOST_INT_STATUS`, `HOST_INT_ENABLE`; reads DMEMD baseline; selects `D[0x0000]` /
  `D[0x0004]` with flags=0 and with AINCR, reading back DMEMC each time and checking
  build stamp `"Feb "`/`"13 2"` (`0x20626546`/`0x32203331`); restores `DMEMC0`. No
  DMEM data writes.
- **Mode 2 (direct port):** requires BAR0 `Perm_Rw`, preflight OK, build-stamp oracle
  (either no-flag or AINCR select), `HWCFG.DMEM_SIZE >= 0x15fc`, and
  `FS.num_available_gpcs` in `1..3`. Reads `D[0x15f8]`/`D[0xe4c]`, writes pattern to
  `D[0x15f8]`, reads back, restores original, verifies.
- **Mode 3 (method `0x2f`):** requires mode-2 success, `CPUTL.halted == 0`. Preloads
  `D[0xe4c]=0x1ec` via DMEMD and verifies; writes `METHOD_DATA=pattern`,
  `METHOD_PUSH=0x2f`; polls `D[0x15f8]` for up to 100 × 1 ms; logs readback, `D[0xe4c]`,
  `HOST_INT_STATUS`. Regardless of result, rolls back `D[0x15f8]` and `D[0xe4c]` via the
  proven direct port and verifies both; restores `DMEMC0`; never writes `HOST_INT_CLEAR`.

### Live-run guardrails (for when explicitly approved)
1. Do not push either artifact or launch a FECS-D entry without explicit user approval.
2. Run only on an idle console (home menu, no game/GPU workload) after fresh reboot;
   `keep_gpu_awake_begin` (`nvdrv:t` + `GetGpuTime`) runs first, but it does not prove
   PGRAPH/FECS is out of ELPG. Mode 1's HWCFG/stamp plausibility is the gate.
3. Run D1 first and read only `FECS RESULT: OK` / `NOT OK`. Only after D1 is OK run D2,
   then D3. Abort on any unexpected register value, host-int change, crash, or readback
   mismatch; reboot rather than retrying.
4. Treat direct `METHOD_DATA`/`METHOD_PUSH` as racing with nvservices' own FECS mutex:
   keep the write window minimal (no sleep between data and push), stay off active GPU
   workloads, and leave `HOST_INT_STATUS` uncleared unless a later design explicitly adds
   a sanctioned recovery.
5. Never push invalid methods (`0x2e` with nonzero arg) in this stage.

### Observed result of the first (pre-diag) run
- `CPUCTL=0x60`, `HWCFG=0x802050a0` (IMEM blocks `0xa0`, DMEM blocks `0x28` = `0x2800` B,
  matching boot `$sp=0x2800`), `FS=0x01010001` (`available_gpcs=1`), `HOST_INT_ENABLE=
  0x007f0003`, `HOST_INT_STATUS=0`.
- DMEMD reads at `D[0x0000]` and `D[0x0004]` both returned `0xbadf5488`, matching the
  PRING error class (`badf5xxx`; nvservices decodes `0xbadf5000`-range values from PRING
  error responses). Build-stamp oracle FAIL; mode 2/3 prerequisites failed and no writes
  were attempted. New build adds the diagnostics/barriers described above.

### Observed result — Level-0 method queue & method 0x2e error path (2026-12-23, D4/D5)

- **D4 (`fecs_mode=4`, pid=249): `FECS RESULT: OK`.**
  - `SCTL (+0x409240)=0x00007021` -> `LSMODE=1`, `HSMODE=0` (Light-Secure mode confirmed by register).
  - `IMEM_PRIV_LEVEL_MASK=DMEM_PRIV_LEVEL_MASK=0x0000af88` (read/write nibble `0x8` = L3-only);
    this directly proves the PL0 `DMEMD0=0xbadf5488` denial. `TRACEPC=0x7eeb` (normal main loop).
  - `MAILBOX0` `1 -> 0`, then `METHOD_DATA=0` + `METHOD_PUSH=0x15` set `MAILBOX0=1` on poll try 1/100;
    restored `MAILBOX0=1`; `HOST_INT_STATUS` stayed `0`.
- **D5 (`fecs_mode=5`, pid=263 tag=b820): `FECS RESULT: OK`.**
  - Writing `HOST_INT_ENABLE=0` reads back `0x00600000`: bits 21..22 are hardwired, while writable mask
    `0x001fffff` (incl. bit0) clears. Pre-test `HOST_INT_SET=1 -> STATUS=1 -> CLEAR(status) -> STATUS=0` OK.
  - `METHOD_DATA=1` + `METHOD_PUSH=0x2e` raised `HOST_INT_STATUS=1` on poll try 2/100 (0x7383 error path);
    `HOST_INT_CLEAR=1` returned status to `0`; `MAILBOX6` read `0x5f` (expected error code).
  - Restored `HOST_INT_ENABLE=0x007f0003`; method `0x15` ping succeeded (`MAILBOX0=1`, try 2/100);
    method `0x2e` arg=0 reset `D[0xe4c]` (ping OK); restored `MAILBOX0=1`/`MAILBOX6=0`; `HOST_INT_STATUS=0`.
  - Proves the `0x2e` nonzero-arg error path, interrupt SET/STATUS/CLEAR cycle, and post-error recovery
    are controllable from PL0.

## 1b. Mode 6 — method `0x2f` arbitrary-DMEM-write oracle — LIVE PASSED

- **Live result (`pid=269`, tag `b914`): `FECS RESULT: OK`.**
  - Oracles `0x8a`/`0x8b` self-test passed: `D[0xd84]` initial runtime value was
    **1** (reads `MAILBOX2=1` try 2/100), set to 1/0 and read back correctly.
  - `HOST_INT_ENABLE` mask + `SET/CLEAR` pretest passed (`0x00600000` hardwired bits).
  - `method 0x2e` arg `0x3fffffcf` set `D[0xe4c]`, raised `HOST_INT_STATUS` bit0
    (try 2/100), `HOST_INT_CLEAR` returned status 0, `MAILBOX6=0x5f`.
  - `method 0x2f` arg `0x12345678` returned `MAILBOX0=1` (try 2/100); `method 0x8b`
    read back `MAILBOX2=0x12345678` (try 2/100) => **arbitrary DMEM write via
    method `0x2f` is proven on retail GA10F**.
  - Restored `D[0xd84]=1` via `0x8a` (verified via `0x8b`), reset `D[0xe4c]=0`
    via `0x2e arg=0` (`MAILBOX0=1`), `method 0x15` ping OK (try 1/100),
    restored `HOST_INT_ENABLE=0x007f0003`, `MAILBOX0=1`, `MAILBOX2=0`,
    `MAILBOX6=0`, `HOST_INT_STATUS=0`.
- Index arithmetic detail: `kOracleWrapIndex = (u32)(0xd84 - 0xe48)/4 = 0x3fffffcf`
  (unsigned subtraction `0xffffff3c / 4`); effective address
  `D[0xe48 + 0x3fffffcf*4]` wraps mod 2^32 to `D[0xd84]`.
- Goal: prove method `0x2f` actually writes a chosen DMEM word even though CPU
  PL0 cannot read DMEM (`PLM=0xaf88`).
- Oracle methods discovered in FECS microcode:
  - `method 0x8a` (`0x26e8`): writes `D[0xd84] = arg` for `arg` 0 or 1 (other
    args enter error `0x85` + mailbox3).
  - `method 0x8b` (`0x26d9`): reads `D[0xd84]` and writes it to
    `CTXSW_MAILBOX(2)` (`+0x409808`) without mailbox0/error side effects.
- Test flow (mode 6):
  1. Read original `D[0xd84]` via `0x8b -> MAILBOX2`; require 0 or 1.
  2. Self-test oracle: `0x8a arg=1` -> `0x8b` must show 1; `0x8a arg=0` ->
     `0x8b` must show 0.
  3. Mask `HOST_INT_ENABLE` and pre-test `HOST_INT_SET/CLEAR` (same as D5).
  4. Push `method 0x2e` arg `0x3fffffcf`; it stores `D[0xe4c]=0x3fffffcf` then
     enters the known error path (mailbox6=0x5f, `HOST_INT_STATUS` bit0).
     Clear status via `HOST_INT_CLEAR`.
  5. Push `method 0x2f` arg `0x12345678`; address is
     `D[0xe48 + 0x3fffffcf*4]` = `D[0xd84]` under 32-bit wrap.
  6. Read `D[0xd84]` via `0x8b -> MAILBOX2`; expect `0x12345678`.
  7. Restore `D[0xd84]` via `0x8a` (orig 0/1), reset `D[0xe4c]=0` via `0x2e`
     arg=0, ping with `0x15`, restore `HOST_INT_ENABLE` and mailboxes.
- Tested artifacts (built `-Wall -Wextra -Werror`, not pushed by assistant):
  - `kai-local/donors/nvgpu-probe.nso` — 112,155 B,
    sha256 `f0f0ee5c4d196502644f7b2d7e1ae3c3e96ee342c0de27c3ff4c1aa5fc4f31ab`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 487,480 B,
    sha256 `9c4aa954c267f228c70f3b9c7bd652b734af19e2e0ae4ed838400a8cd6e6085a`
  - (Source labels were later corrected from `0xffffffcf` to `0x3fffffcf`; the
    tested binary already wrote/used `0x3fffffcf` at runtime.)
- Menu entry: **FECS-D6** ("FECS: method 0x2f DMEM-write oracle").

## 1c. Mode 7 — controlled return-address hijack — LIVE PASSED (reboot required)

- **Live result (`pid=276`, tag `3be0`): `FECS RESULT: OK`.** Every summary line
  passed:
  - `D[0xd84]=0x42424242` written via `0x2f` and verified via `0x8b -> MAILBOX2`.
  - `D[0x27d4]=0x00007ebf` written via `0x2f`.
  - `D[0x27d0]=0x000026d9` written via `0x2f` (index `0x662`) → method `0x2f`
    handler wrote `MAILBOX0=1`, passed canary at `D[0x27cc]`, epilogue returned
    to `0x26d9`.
  - `control_flow_hijack_marker`: `MAILBOX2=0x42424242` on try 1/100 (proves
    PC redirected to `0x26d9`, which copied `D[0xd84]` to `MAILBOX2` and then
    `ret` to `D[0x27d4]=0x7ebf`).
  - `post_hijack_ping`: method `0x15` → `MAILBOX0=1` try 1/100 (main loop alive
    with `sp` shifted +4).
  - `HOST_INT_ENABLE=0x007f0003`, `MAILBOX0=1`, `MAILBOX2=0`, `MAILBOX6=0`,
    `HOST_INT_STATUS=0` restored.
- **Console reboot required** after this run (main stack frame shifted by one
  slot; did not restore original stack layout). Do not run further FECS modes
  before rebooting.

Static stack layout confirmed from FECS entry `0x0` -> `lcall 0x7e77`:

- Entry `sp=0x2800`; `lcall main` pushes return `0x0e` at `D[0x27fc]`, `sp=0x27fc`.
- Main `0x7e77`: `add sp,-0x10` -> `0x27ec`; `mpush $r5` pushes `r0..r5`
  (`6*4=0x18`) -> `sp=0x27d4`; `r5 = sp+0x18 = 0x27ec` (main local buffer).
- Main loop `lcall 0x306e` at `0x7ebb` pushes return `0x7ebf` at `D[0x27d0]`
  and enters `0x306e` with `sp=0x27d0`.
- `0x306e`: `add sp,-0xc` -> `0x27c4`; `mpush $r4` pushes `r0..r4`
  (`5*4=0x14`) -> `sp=0x27b0`; local method-id/arg slots at `0x27c4/0x27c8`;
  canary at `sp+0x1c = 0x27cc`; return address at `D[0x27d0]`; next word
  `D[0x27d4]` is the first word above the return slot.

Mode 7 flow (uses proven method `0x2f` write via method `0x2e` index error path):

1. Preflight/mask host interrupts/pretest SET+CLEAR (same as D6).
2. Write marker `D[0xd84] = 0x42424242`; verify via method `0x8b -> MAILBOX2`.
3. Write main loop continuation `D[0x27d4] = 0x00007ebf` (`lcall 0x306e` return
   address was `0x7ebf`).
4. Clear `MAILBOX2`, then write `D[0x27d0] = 0x000026d9` (index `0x662`).
   - Method `0x2f` handler writes `D[0x27d0]`, sets `MAILBOX0=1`, passes the
     canary check at `0x27cc`, then `mpopaddret $r4 0xc` returns to `0x26d9`.
   - `0x26d9` does `MAILBOX2 = D[0xd84]` (`0x42424242`) and `ret`.
   - `ret` pops `D[0x27d4]=0x7ebf`, resumes main loop with `sp=0x27d8`
     (shifted +4; main's saved-register slots are intentionally not restored
     in place).
5. Poll `MAILBOX2 == 0x42424242` (proves hijacked PC executed `0x26d9`, not the
   normal method handler path).
6. Send method `0x15` ping and require `MAILBOX0=1` to prove FECS main loop is
   still alive after the one-slot stack shift.
7. Restore mailboxes/host-int and report. **Any mode-7 run requires a console
   reboot afterward**; do not run further FECS modes before rebooting.

Staged artifacts (built `-Wall -Wextra -Werror`, not pushed by assistant):

- `kai-local/donors/nvgpu-probe.nso` — 117,155 B,
  sha256 `d3b65db31ecac169cf6401967ba4d77c1dd52c62284df558652be3b24d0fd905`
- `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
  sha256 `12e12f7aec57c49154e0ce4d91122b74228637608b1262783926ed1da4fae401`
- New menu entries: **FECS-D7** (return-address hijack, REBOOT AFTER) and
  **GSV1** (gsv1 KAC-donor SVC 0x87/0x88 probe; see GSV1-SVC87-88-AUDIT.md).
- `kai-local/donors/gsv1-probe.nso` — 88,138 B,
  sha256 `6fbd23cc0a3f11bc65728d053af6c017017281e8ecf55a8eefbc34cc919eb4ed`

## 1d. Mode 8 — host-driven FECS DMATRF external data-load probe (staged, not run)

Goal: determine whether the FECS Falcon external memory interface can read
memory outside DMEM, independent of method/PC hijack.

- FECS `DMATRF` (Falcon XFER) registers at BAR0 offsets documented in
  `dev_falcon_v4.h`:
  - `+0x409110` `DMATRFBASE` (`XFER_EXT_BASE`, external address bits >>8)
  - `+0x409114` `DMATRFMOFFS` (local Falcon address; DMEM `D[0xd84]`)
  - `+0x409118` `DMATRFCMD` (bits 4-5 mode: 0=data load; bits 8-10 size:
    0=4 B; bits 12-14 ctxdma port)
  - `+0x40911c` `DMATRFFBOFFS` (external offset low bits)
- Mode 8 flow (read-only external memory):
  1. Preflight, save DMATRF regs + mailboxes + `HOST_INT_ENABLE`, mask host
     interrupts, read original `D[0xd84]` via method `0x8b -> MAILBOX2`
     (require 0/1 for method `0x8a` restore).
  2. Program DMATRF: base=`0x082000000>>8=0x00820000`, fboffs=0,
     moffs=`0xd84`, cmd=`0x0000` (data load port0, size 4 B).
  3. Wait 10 ms, log `DMATRFCMD`, read `D[0xd84]` via `0x8b`. Expected value
     from known GPU carveout PA `0x082000000` is `0x0000000d` (first 4 bytes of
     the nvkernel 20 MiB dump).
  4. Restore `D[0xd84]` via method `0x8a` and verify; restore
     `DMATRFBASE/MOFFS/FBOFFS` to captured values (do not rewrite `DMATRFCMD`);
     clear any asserted `HOST_INT_STATUS`; restore `HOST_INT_ENABLE`, mailboxes,
     verify final status.
- **Live result (`pid=247`, tag `d3e6`): `FECS RESULT: NOT OK` (safe, DMATRF port0
  load had no visible effect).**
  - Initial DMATRF regs were non-default leftovers:
    `BASE=0x00800000`, `MOFFS=0`, `CMD=0x00000602`, `FBOFFS=0x0003f700` (external
    address `0x8003f700`, probably last boot-time load).
  - Wrote `BASE=0x00820000`, `FBOFFS=0`, `MOFFS=0xd84`, `CMD=0x0000` (data load,
    port0, 4 B). After 10 ms `DMATRFCMD=0x00000002` (bit1=1; fields cleared, no
    busy bit), `D[0xd84]` remained original `0x00000001` (expected `0x0000000d`).
  - Restored `D[0xd84]=1` via `0x8a`; restored DMATRF base/moffs/fboffs;
    `HOST_INT_STATUS=0`; host-int/mailboxes restored. No fault/SError/crash.
  - Port0 with address `0x82000000` therefore did not load the carveout word
    (likely port0 is a virtual/uCode context DMA port, or that PA is not mapped
    in it / DMATRF stream is gated while FECS is running).
- Next build tests ports **2, 3, 4, 1** in one run (`port<<12`, data-load size
  0, same PA `0x082000000`), stopping at the first port returning `0x0000000d`.
  Ports 2/3/4 correspond to physical local-FB / coherent-sysmem /
  non-coherent-sysmem in the analogous PMU DMAIDX map; port1 is VIRT.
  - Updated `kai-local/donors/nvgpu-probe.nso` — 121,973 B,
    sha256 `4def6370bbc70acf6c89cda95e3456fc52d0d93643c1ec1aa7a1c9a14b39db88`.
  - `gpu-cmpt-probe.nro` unchanged (`fe8eef05…`).
- **Second live run (`pid=253`, tag `b9ce`): all tested ports had no visible
  effect.**
  - Initial DMATRF now `BASE=0x00800000`, `MOFFS=0`, `CMD=0x00000002`,
    `FBOFFS=0x0003f700` (CMD fields zeroed after first run; base/fboffs same).
  - Ports 2, 3, 4, 1 (cmd `0x2000/0x3000/0x4000/0x1000`) each read back as
    `cmd | 0x0002` after 10 ms; `D[0xd84]` stayed original `1` for all.
    Restores/status clean; no faults.
  - Possible causes: DMATRFMOFFS/FBOFFS local/external role different than
    assumed, or PA mapping/port invalid, or DMATRF gated while LS FECS runs.
- Next test (staged): same value `0xd84` in **both** MOFFS and FBOFFS, with
  `base = (PA 0x082000184 - 0xd84) >> 8 = 0x0081fff4`, so either register role
  resolves to local `D[0xd84]` and external `PA 0x082000184` = known dump word
  `0xe17cb072`; tests ports `{0,2,3,4,1}` and logs `DMACTL (+0x40910c)`.
  - Updated `kai-local/donors/nvgpu-probe.nso` — 122,230 B,
    sha256 `a2ae2aa0660faea18c28769cf42d72fee28220962294b3adc2d7c4fb97d12638`.
- **Third live run (`pid=259`, tag `52eb`): equal MOFFS/FBOFFS also had no
  visible effect.**
  - Initial DMATRF `BASE=0x00800000`, `MOFFS=0`, `CMD=0x00001002`,
    `FBOFFS=0x0003f700`; `DMACTL=0`; `MEM_TARGET` etc. not yet logged.
  - Wrote `BASE=0x0081fff4`, `FBOFFS=0xd84`, `MOFFS=0xd84` (external
    `0x082000184` = dump word `0xe17cb072`) and tried ports `{0,2,3,4,1}` with
    `SEC=0`. Every port read back `cmd | 0x0002`; `D[0xd84]` stayed `1`.
    Restores/status clean.
- **Static follow-up (Falcon xfer interface):**
  - `xfer.rst`: `DMATRFCMD` bits 0-1 are status (bit0 pending-write, bit1
    idle), bits 3:2 = `SEC` (privilege/secret class), bit4 `IMEM`, bit5
    `WRITE`, bits 10:8 size (`4<<size`, 0=4 B), bits 14:12 `CTXDMA` port;
    external address = `(DMATRFBASE<<8) + DMATRFFBOFFS`; `DMATRFFBOFFS` is the
    external offset and `DMATRFMOFFS` the local Falcon address.
  - `XFER_STATUS (+0x409120)`: bit1 busy, bits 16-18 stores pending, bits
    24-26 loads pending.
  - FECS microcode helper `0x509` (called by ctx/arbiter paths) sets
    `$xtargets=0` (data port0), `MEM_TARGET (+0x409a20)` to `0x80000002/3/4`
    (target 2=VRAM/local FB, 3=SYSRAM non-coherent, 4=SYSRAM coherent, with
    bit31 set; `0x1` for target 1=VM), then issues `xdld`/`xdst` with
    `$xdbase` = external address>>8 and `$r3` = offset low byte. Mode 8/ports
    0-4 never set `MEM_TARGET` or `SEC`, so the missing configuration is the
    likely reason the host DMATRF loads had no effect.
  - FECS ctxctl `0x600` region is `FS`/`UNITS`/`CC` (0x604 is `FS`, confirmed
    by microcode read `0x75f7`), not a generic FBIF block; FECS MEMIF registers
    live at `0x409a00..` and `0x409120`/`0x409128` (DMATRFBASE1) are separate.
- **Mode 9 (FECS-D9, staged):** `MEM_TARGET + SEC` DMATRF load matrix.
  - Logs `XFER_STATUS`, `MEM_BASE/ARB_CTX_PTR/ARB_CTX_CMD/MEM_TARGET/ARB_CTX_ADR`
    (`0x409a04..0x409a3c`), `INTR/INTR_EN/CTXCTL SIGNAL`, `DMATRFBASE1`.
  - Saves/masks host interrupts, reads original `D[0xd84]` via `0x8b`, then
    tests in order: `SEC=3,2,1,0` on port0 with `MEM_TARGET=0x80000002` (VRAM),
    `SEC=3` port0 with `0x80000004` (syscoh) / `0x80000003` (sysncoh) /
    initial target, and `SEC=3` ports 1/2/3 with `0x80000002`.
  - Each case uses `BASE=ext_addr>>8`, `FBOFFS=ext_addr&0xff`,
    `MOFFS=0xd84` (external `0x082000184`, expected `0xe17cb072`), reads
    `XFER_STATUS` after wait (aborts if queue stalls), reads `D[0xd84]` via
    `0x8b`, restores `D[0xd84]` via `0x8a`, restores `MEM_TARGET` after every
    case, and restores `DMATRFBASE/BASE1/MOFFS/FBOFFS` at the end (never
    rewrites `DMATRFCMD`).
  - Stops at the first matching case; if any case changes `D[0xd84]` to a
    non-original value it is logged even on mismatch.
- **D9 live result (`pid=271`, tag `1b2c`): `FECS RESULT: NOT OK` — all 10
  cases had no visible effect.**
  - Diagnostics: `DMACTL=0`; `XFER_STATUS (+0x409120)=0x00000010` constant
    (bit4 set, busy/pending counts 0); `DMATRFBASE1 (+0x409128)=0xbadf5040`
    (write 0 readback unchanged; the `0xbadf5xxx` PRING-class error means the
    read is denied at PL0); MEMIF `MEM_BASE=0x001ffd20`,
    `ARB_CTX_PTR=0x300d7003`, `ARB_CTX_CMD=0`, `MEM_TARGET=0`,
    `ARB_CTX_ADR=0`, `+0xa2c=0`, `+0xa38=0`, `+0xa3c=0x40`;
    `INTR=0`, `INTR_EN=0xcf05`, `CTXCTL SIGNAL=0x190`.
  - Cases: `SEC=3/2/1/0` port0 + `MEM_TARGET=0x80000002`, `SEC=3` port0 +
    `0x80000004`/`0x80000003`/initial, `SEC=3` ports 1/2/3 + `0x80000002`.
    All read `D[0xd84]=1` (expected `0xe17cb072`).
  - `DMATRFCMD` readback after each wait: idle bit1=1, port bits persisted
    (`0x100c→0x1002`, `0x200c→0x2002`, `0x300c→0x3002`), SEC bits 3:2 read
    back 0; `XFER_STATUS` stayed `0x10` with `loads=0/stores=0`. All restores
    verified clean.
  - Interpretation: the host DMATRF command queue completes idly without
    writing DMEM even with `MEM_TARGET`/`SEC` configured; host DMATRF is either
    gated in Light-Secure mode or requires another (possibly protected) config
    such as `FBIF_CTL`/`ALLOW_PHYS_NO_CTX` or a usable `DMATRFBASE1`. Pivot to
    ucode-originated `xdld` via an existing FECS method.
- **Static finding — method `0x67` is a controllable FECS external read:**
  - Handler `0x36a1` checks `D[0xdec]!=0` and `D[0x200]==0` (else status 2),
    then sets `MEM_BASE (+0xa04) = (METHOD_DATA[7:0]<<24) | (MAILBOX4>>8)` via
    `0x64c`, and calls helper `0x509` with physical target `arg0=1`, load
    `arg1=1`, wait `arg2=2`, `$xdbase=0`, `ext_offset=MAILBOX4&0xff`,
    size 0 (4 B), local `D[0x900]`.
  - `METHOD_DATA[31:30]` selects target (`0→0x80000002` VRAM,
    `2→0x80000004` syscoh, `3→0x80000003` sysncoh; 1 enters error `0x51`).
    Effective address = `(METHOD_DATA[7:0]<<32) | MAILBOX4` (40-bit PA;
    `MEM_BASE<<8 + low8`).
  - Handler writes result `D[0x900]` to `MAILBOX1 (+0x409804)` and status
    (1 ok / 2 gate) to `MAILBOX0 (+0x409800)`, then restores
    `0xa04/0xa38/0xa3c` via `0x64c`. No return-address hijack or reboot needed.
- **First D10 run (`pid=274`, tag `9120`): `FECS RESULT: NOT OK` — status 2
  gate on all 3 cases.**
  - `MAILBOX4`/`MAILBOX1` self-test passed; method `0x67` wrote status 2 to
    `MAILBOX0` on try 2/100 for all three args, `MAILBOX1` stayed sentinel.
  - This is the handler's gate check (`D[0xdec]==0` or `D[0x200]!=0`); no
    external load was attempted. Mailboxes/host-int restored clean.
- **Gate opener found — method `0x68` (`0x3666`):**
  - Handler checks `(METHOD_DATA & 0x1ffff) == 0xde02` and `D[0x200] == 0`;
    if both true it stores `D[0xdec] = 1` and `MAILBOX0 = 1`; otherwise
    `D[0xdec] = 0`, `MAILBOX0 = 2`. Method `0x69`/`0x6a` only set `D[0xee0]`.
  - Mode 10 now calls method `0x68` arg `0xde02` to open the gate, runs the
    three method `0x67` external reads, then calls method `0x68` arg `0` to
    clear `D[0xdec]`, and does a final method `0x67` check expecting status 2.
- **Mode 10 (FECS-D10, updated)** — `fecs_ext_read_audit.cpp`:
  - Masks host int, saves/self-tests `MAILBOX4`/`MAILBOX1`, opens the gate with
    method `0x68` arg `0xde02`, then runs method `0x67` with
    `MAILBOX4=0x82000184` (low32 of PA `0x082000184`) and `METHOD_DATA` =
    `0x00000000` (VRAM), `0x80000000` (syscoh), `0xC0000000` (sysncoh);
    expects `MAILBOX1=0xe17cb072`.
  - Always clears the gate via method `0x68` arg 0 and verifies method `0x67`
    returns status 2 again; restores all mailboxes/host-int, final status check.
  - Safety: read-only external memory via `xdld` (no `xdst`), 4 B into
    FECS scratch `D[0x900]`, all host-visible registers restored.
- Safety: no external memory writes; invalid target/address could still stall
  the xfer queue/GPU — reboot if the console hangs.
- Staged artifacts (only NSO changed; NRO menu hash unchanged):
  - `kai-local/donors/nvgpu-probe.nso` — 136,815 B,
    sha256 `c5163005de539504828883e3bf177dbdfa5de1ed9cf2b9ce93aef85ef1953298`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
    sha256 `3e0f776471e9e4965f85eedcc5ed46d7df8e00cdea950fa3ad83bf17b3dae293`
- New menu entry: **FECS-D10** ("FECS: method 0x67 external read (xdld)").

## 2. Stage 2 draft — GPU-DMA / SMMU isolation probe (design only)

Precondition: Stage 1 modes 1–3 must live-prove readback + exact rollback and unchanged
`HOST_INT_STATUS` before any stage-2 work.

Question: if FECS control flow is taken over (hypothesis: method `0x2f` arbitrary DMEM write
-> overwrite saved return address at `D[0x27d0]`, index `0x662`), can FECS be driven to read
or write memory outside its carved-out context, and does the SMMU isolate a donor-owned
physical page?

Draft steps:
1. **Target asset:** allocate a donor-owned page, fill with known pattern, and pin its
   physical address. `nvkernel-probe` already has KAC-verified `SVC 0x81` PA query
   (`bss` and heap pages); `nvservices` KAC does not list `0x81`, so this likely needs
   either a two-donor handoff (nvkernel donor pins/stays alive and reports PA; nvservices
   donor drives FECS BAR0) or a verified `0x81`/nvmap alternative from the nvservices
   donor. Do not assume the PA retrieval path until it is tested.
2. **FECS-side primitive:** candidate external-memory path in FECS microcode
   `0x509` (`xdbase`/`xtargets`, `xdld`/`xdst`, `xdwait`; called from context
   save/restore paths) is the object to analyze for reachable address/size/target
   arguments. `0x196` is a CSB/mailbox-style helper and is not by itself a DMA proof.
   Static argument/register mapping for a controlled call still needs to be written out
   before any live attempt.
3. **Control-flow prerequisite:** before using `0x509`, validate the `D[0x27d0]` return
   address overwrite offline (call stack, canary avoidance, restore path). A failed
   return-address test can hang FECS/GPU; it requires its own explicit approval and a
   reboot-only rollback plan.
4. **Oracle:** start with a read-only test (have FECS report the pinned page's pattern
   back through a DMEM scratch/mailbox); only then consider a single-word write to a
   donor-owned page, verified from the CPU side via the original donor mapping. A blocked
   SMMU/translation should produce no write (and possibly a FECS fault/timeout); any
   observed read/write of the pinned page outside FECS's expected mappings would refute
   SMMU isolation for that path.
5. **Abort/restore:** stop on GPU clock loss, FECS halt/error status change, timeout, or
   console instability; restore modified DMEM words; reboot the console after any stage-2
   attempt (GPU/FECS state is RAM-only; no NAND writes).

Open unknowns: whether nvservices KAC can issue `SVC 0x81` (not probed), whether FECS
`0x509` addresses are physical/IPA/device-VA, which translation domain/stream ID the FECS
external-data path uses, and whether the overwritten return target can be made minimal and
recoverable on this console.
