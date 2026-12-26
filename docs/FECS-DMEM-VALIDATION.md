# FECS DMEM Validation + GPU-DMA/SMMU Probe Plan

Status: **hardware-tested (`pid=243` D1, D4, `pid=255` D5 preflight, 2026-12-23) — PL0 host access to FECS `DMEMD0` / `IMEMD0` directly proven hardware-denied (`0xbadf5488`, `SCTL=0x00007021`, `IMEM/DMEM_PLM=0x0000af88`)**.
- `pid=243` (`mode=1`, `tag=10e1`): `CPUCTL=0x00000060` (`bit 5 SLEEPING (falcon.xml uc_cpuctl bit4=STOPPED, bit5=SLEEPING) | bit 6 ALIAS_EN`, `HALTED=0` — proves FECS awake, not security mode by itself), `HWCFG=0x802050a0` (`40 KiB` IMEM / `10 KiB` DMEM), `HWCFG2=0x0`, `FS=0x01010001` (`1 GPC`), `HOST_INT_STATUS=0x0` unchanged.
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
- **Mode 28 (FECS-D28, run 2026-12-26, pid 218, tag `7ed3`):** finishes the D9 matrix.
  Host DMATRF data load of PA `0x082000184` (expected `0xe17cb072`) into
  `D[0xd84]`, for ctxdma ports 5/6/7 x SEC 3..0 x `MEM_TARGET` initial /
  `0x80000003` / `0x80000004`, then VRAM `0x80000002` and virtual `0x80000000`
  last (60 cases). Same save, mask, restore and stall-abort code as mode 9
  (`fecs_xfer_target_audit.cpp`); every case runs and all matches are counted;
  per-register lines are quieted so the report stays under 64 KiB. Donor
  `nvgpu-probe.nso` sha256 `6354293c…`, launcher `21e1d603…`.
  - **Result: 0 of 60 cases loaded anything**; `D[0xd84]` stayed 1, every
    `DMATRFCMD` went idle at once (`port<<12 | 0x2`), `XFER_STATUS=0x10` with
    loads=0/stores=0, no stall, every restore OK, `HOST_INT_STATUS` clean.
  - The SEC bits (3:2) never read back, for any port: PL0 cannot set them.
    `DMATRFBASE1` is still denied (`0xbadf5040`).
  - With D9 this covers ports 0-7 x SEC 0-3 x targets 0x80000000/2/3/4/initial.
    The DMA port is not the cause: a host-written DMATRFCMD is accepted and
    retired without a transfer. `SCTL=0x00007021` (FECS in LS mode at a higher
    ucode level than PL0) is the likely gate; not proven.
  - Side note: the firmware's last transfer left `DMATRFBASE=0x00800000`,
    `FBOFFS=0x0003f700`, `CMD=0x602` (256 B, port 0), i.e. a 256-byte load from
    PA `0x8003f700` inside WPR1, which the firmware may read and PL0 may not.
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
- **Second D10 run (`pid=275`, tag `58c3`): `FECS RESULT: NOT OK` — method
  `0x68` arg `0xde02` itself returned status 2.**
  - Since `0xde02 & 0x1ffff == 0xde02`, the only failing gate condition is
    `D[0x200] != 0`; `D[0xdec]` stayed 0, no method `0x67` call was made, all
    mailboxes/host-int restored clean.
  - Static RE of `D[0x200]`: boot init at `0x1cbe..0x1cc5` stores
    `(PRI read of BAR0 0x820434) & 1` into byte `D[0x200]`; the rest of the
    word (`D[0x201..0x203]`) is zero in `fecs_dmem.bin` (`01 00 00 00`).
    Only methods `0x67`/`0x68` read `D[0x200]`. It is therefore a 1-word gate
    flag that can be temporarily cleared to 0 and restored to 1.
- **Third D10 run (`pid=216`, tag `baec`, "After reboot", old d87acba build):
  gate opened, but method `0x67` HUNG FECS; `FECS RESULT: NOT OK` + reboot
  required.**
  - Clear `D[0x200]` (`0x2e` index `0x3ffffcee` + `0x2f` value 0) = OK;
    method `0x68` arg `0xde02` status 1 = gate opened.
  - Case[0] `vram-target2` (`METHOD_DATA=0`, helper `0x509` wrote
    `MEM_TARGET=0x80000002`): `MAILBOX0` stayed 0 for 100 tries → FECS
    stalled inside method `0x67`/helper `0x509` (`xdld`/`xdwait` or
    XFER_STATUS busy poll). All subsequent methods (cases 1/2, `0x68` disable,
    `D[0x200]` restore) also timed out; `HOST_INT_STATUS` stayed 0.
  - The stalled state left `D[0x200]=0`, `D[0xdec]=1`, `MEM_TARGET=0x80000002`,
    `MEM_BASE=0x00820001`, `a3c=0xc0`, `CTXCTL SIGNAL=0x1190` (MEMIF busy) —
    exactly the non-idle registers observed at the start of tag `7485`
    (that earlier run was after a prior stall, before its reboot).
  - Cause hypothesis: target `2`/VRAM is the wrong memory aperture for the
    GPU/NVRM carveout PA on T239 (the carveout is CPU-visible system DRAM);
    the `xdld` to that target never completes. System-memory targets
    (`0x80000004` syscoh, `0x80000003` sysncoh) were not reached.
- **Crash reports confirm the stall kills nvservices (`erpt/`):**
  - `Load-inator/audit/stuff/erpt/report_11_e1bd4b4a-...` (2026-12-23
    12:57:54 UTC) and `report_26_44339b29-...` (12:55:17 UTC): both
    `ProgramId=0400000000000019` (nvservices), `ErrorCode=2162-0002`,
    `AbortFlag/FatalFlag/SystemAbortFlag=true`, `RunningApplicationTitle =
    "Fire Emblem: Fortune's Weave"`. A stalled FECS (= stalled GPU context
    switching) makes nvservices abort → screen turns white.
  - This also explains tag `7485` starting with FECS active (`CPUCTL=0x40`,
    `MEM_TARGET=0x80000002`, `MEM_BASE=0x00820001`, `CTXCTL SIGNAL=0x1190`)
    and why method `0x2e` timed out: a prior stalled-FECS run left it busy.
  - **Launch notes:** on this console homebrew is reached through Fire Emblem
    (hbmenu), so Fire Emblem staying open as `RunningApplicationTitle` is
    normal and not the crash cause. Run only when FECS itself is idle
    (`CPUCTL` bit5 SLEEPING, `CTXCTL SIGNAL` bit12 clear, `MEM_TARGET==0`);
    reboot after any method-0x67 hang/crash.
- **Mode 10 (FECS-D10, updated again)** — `fecs_ext_read_audit.cpp`:
  - Preflight now waits briefly for `CPUCTL` bit5 SLEEPING (per
    `envytools/rnndb/falcon.xml` `uc_cpuctl`: bit4=STOPPED, bit5=SLEEPING),
    requires MEMIF idle (`CTXCTL SIGNAL` bit12 clear and `MEM_TARGET==0`), and
    refuses to poke the method queue while FECS is active/busy.
  - Masks host int, self-tests `MAILBOX4`/`MAILBOX1`, sends method `0x15`
    liveness ping, pre-tests `HOST_INT_SET/CLEAR`.
  - Clears `D[0x200]` via `0x2e/0x2f`, opens gate via method `0x68` `0xde02`.
  - Tries **syscoh first** (`METHOD_DATA=0x80000000`), then **sysncoh**
    (`0xC0000000`), then VRAM (`0x00000000`) last; stops at first match.
    Breaks on timeout, marks `method_hung`, and skips cleanup methods (which
    would also hang) with a clear REBOOT REQUIRED message; mailboxes/host-int
    are still restored.
  - On success: clears gate with method `0x68` arg 0, verifies method `0x67`
    returns status 2, restores `D[0x200]=1`, verifies `0x68` key returns 2.
  - Safety: read-only external memory via `xdld` (no `xdst`), 4 B into
    FECS scratch `D[0x900]`; `D[0x200]` is modified transiently and restored
    on success. Invalid target/address can stall FECS → reboot required.
- **Fourth D10 run (`pid=220`, tag `da2a`, 5fbfdcba build): idle preflight
  passed; syscoh target at PA `0x082000184` also hung method `0x67`.**
  - `idle=1` (`CPUCTL=0x60`, `SIGNAL=0x190`, `MEM_TARGET=0`), mailbox
    selftest OK, method `0x15` ping OK, `HOST_INT` pre-test OK, D[0x200]
    clear OK, method `0x68` gate open status 1.
  - Case[0] `syscoh-target4` (`METHOD_DATA=0x80000000`, same PA
    `0x082000184`): status timeout; broke immediately, skipped cleanup
    (gate/D[0x200] left dirty for reboot), restored host mailboxes/int.
  - Both VRAM and syscoh hung at the same PA `0x082000184`, which is inside
    **WPR2 (`0x082000000..0x082040c00`, locked post-ACR-boot)**. Likely the
    target address is blocked/locked, not necessarily the target selector.
- **Fifth D10 run (`pid=222`, tag `35d4`): target selector 0 (VRAM) at
  non-WPR2 pool PA `0x082050000` also hung; post-hang diagnostics captured the
  exact stall point.**
  - Gate opened, `D[0x900]` prefill sentinel via `0x2e/0x2f` OK, method
    `0x67` timed out (status stayed 0).
  - Post-hang readback:
    - `CPUCTL=0x40` (SLEEPING=0, FECS stuck running)
    - `TRACEPC=0x4f9` → inside bitfield helper `0x4d3`, only called from the
      `0x5de` busy-poll loop of helper `0x509` (not `0x604` pre-check)
    - `XFER_STATUS=0x01000012` → bit1 busy=1, bit4=1, **loads pending=1**
    - `CTXCTL SIGNAL=0x1190` → MEMIF busy bit12=1
    - `MEM_BASE=0x00820500`, `MEM_TARGET=0x80000002`, `a38=0`, `a3c=0xc0`
  - Therefore the `xdld` request was queued correctly for PA `0x082050000`
    (target `0x80000002`) but **never completed**, and FECS spun forever in
    helper `0x509`'s `XFER_STATUS` busy poll (`0x5d7..0x5e8`). Not a queue-full
    or pre-check hang; the external memory path did not respond/faulted.
  - Cleanup skipped (gate + `D[0x200]` dirty); host mailboxes/int restored;
    reboot required.
- **Sixth D10 run (`pid=216`, tag `16a0`): first syscoh case at non-WPR2
  pool PA `0x082050000` also hung; target 3 (`sysncoh`) remains untested.**
  - Idle preflight (`idle=1`), gate open, and `D[0x900]` sentinel prefill OK;
    case[0] `syscoh-pool-082050000` (`METHOD_DATA=0x80000000`,
    `MEM_TARGET=0x80000004`) timed out (`MAILBOX0` stayed 0).
  - Post-hang: `CPUCTL=0x40`, `TRACEPC=0x5de` (inside helper `0x509`'s
    busy-poll loop), `XFER_STATUS=0x01000012` (busy=1, loads pending=1),
    `CTXCTL SIGNAL=0x1190`, `MEM_BASE=0x00820500`,
    `MEM_TARGET=0x80000004`, `a38=0`, `a3c=0xc0`.
  - Cleanup skipped (gate + `D[0x200]` dirty); host mailboxes/int restored;
    reboot required.
  - Target selectors tried so far: 0 (`0x80000002`, VRAM) and 2
    (`0x80000004`, syscoh) both hang. Idle FECS reports
    `ARB_CTX_PTR/MEM_CHAN (0x409a0c)=0x300d7003`; aperture bits `[29:28]=3`
    (non-coherent sysmem). On this integrated T239 the normal GPU memory
    aperture is therefore selector **3** (`0x80000003`), which has never been
    reached because each probe stops on the first timeout.
  - Also corrected the NVRM header little-endian word: PA `0x083090000`
    contains bytes `4d 52 56 4e`, i.e. u32 `0x4e56524d` (earlier `0x4d52564e`
    was a big-endian typo).
- **Updated mode 10 (D10 run 7 staged):**
  - Tests only target selector 3 (`METHOD_DATA=0xC0000000` →
    `MEM_TARGET=0x80000003`, non-coherent sysmem) at known GPU-carveout
    words outside WPR2:
    1. `sysncoh-nvrm-083090000`: PA `0x083090000`, expected `0x4e56524d`
    2. `sysncoh-desc-082042000`: PA `0x082042000`, expected `0x00000004`
    3. `sysncoh-pool-082050000`: PA `0x082050000`, expected `0x00000000`
  - Logs initial and post-hang `CURRENT_CTX`, `NEW_CTX`, `ARB_CTX_PTR`, and
    `ARB_CTX_CMD` in addition to the MEMIF registers.
  - Continues to later target-3 cases if a load completes with an unexpected
    value; stops on the first expected match or first timeout. Keeps sentinel
    prefill and skips cleanup methods on hang (reboot required).
  - Intended to prove read-only external FECS access if target 3 completes;
    if target 3 also hangs, all three physical target selectors are exhausted
    and next steps require binding a context or non-blocking hijack tests.
- **Seventh D10 run (`pid=216`, tag `786a`): target selector 3 (`sysncoh`,
  `MEM_TARGET=0x80000003`) at PA `0x083090000` also hung — all three physical
  target selectors in helper `0x509` are now exhausted on the NVRM carveout
  while idle.**
  - Preflight (`idle=1`, `CPUCTL=0x60`, `SIGNAL=0x190`, `MEM_TARGET=0`),
    mailbox selftest, `0x15` ping, `HOST_INT_SET/CLEAR`, `D[0x200]=0`,
    method `0x68 (0xde02)` gate open, and `D[0x900]=0xa5a5a5a5` sentinel
    prefill all passed.
  - Initial ctx regs: `CURRENT_CTX=0x303256e1` (`PA=0x3_256e_1000`, `TARGET=3`,
    **`VALID=0`**), `NEW_CTX=0x303256e1` (**`VALID=0`**), `ARB_CTX_PTR=0x300d7a03`
    (`PA=0x0_d7a0_3000`, `TARGET=3`; `ARB_CTX_PTR` has only `PTR[27:0]` and
    `TARGET[29:28]`, no `VALID` bit), `ARB_CTX_CMD=0`.
  - Case[0] `sysncoh-nvrm-083090000` (`METHOD_DATA=0xc0000000`,
    `MAILBOX4=0x83090000`) timed out (`MAILBOX0` stayed 0, `MAILBOX1=0xdeadbeef`).
  - Post-hang: `CPUCTL=0x40`, **`TRACEPC=0x74ea`** (called from `0x70bd`,
    which runs on every iteration of helper `0x509`'s `0x5d7..0x5e8`
    `XFER_STATUS` busy-poll loop — identical stall class to runs 5 and 6),
    `XFER_STATUS=0x01000012` (`busy=1`, `loads_pending=1`),
    `CTXCTL SIGNAL=0x1190`, `MEM_BASE=0x00830900`, `MEM_TARGET=0x80000003`,
    `a38=0`, `a3c=0xc0`. Mailboxes and `HOST_INT_ENABLE` restored cleanly;
    reboot required.
- **Updated mode 1 + mode 10 (Stage A + Stage B staged, D10 run 8):**
  - Added read-only GA10F HUBMMU fault (`0x100e60`/`4c`/`54`/`6c`/`70`/`74`/`80`/`88`),
    WPR (`0x1fa800..0x1fa864`), PGRAPH (`0x400704`, `0x404154`), and FECS
    status (`0x409614`/`67c`/`68c`, `0x409a24`) snapshot helper
    (`logGpuMmuPgraphSnapshot` in `fecs_common.hpp`, all offsets proven in
    `nvservices_mem.bin` / `fecs_fuc6.asm`).
  - Wired the snapshot into **mode 1** (`FECS-D1`, zero-hang read-only
    preflight) alongside `CURRENT_CTX`/`NEW_CTX`/`ARB_CTX_*`/`MEM_*`/`XFER_STATUS`,
    and into **mode 10** (`FECS-D10`) both pre-call and post-hang.
  - Updated **mode 10** `case[0]` to dynamically target the live
    `CURRENT_CTX + 0x200` 40-bit PA (`pa = ((current_ctx & 0x0fffffff) << 12) + 0x200`,
    `target_sel = (current_ctx >> 28) & 3`, matching FECS helper `0x4968`),
    followed by `ARB_CTX_PTR + 0x200` and `0x083090000` (`0x4e56524d`) if
    earlier cases complete without hanging.
- **BREAKTHROUGH — D10 run 8 (`pid=220`, tag `f08c`, build 76e6ccdd):
  `FECS RESULT: OK`; external physical reads via method `0x67` completed.**
  - **`FECS-D1` preflight (`pid=219`, tag `3513`)** ran first on the same boot:
    all new HUBMMU/WPR/PGRAPH/FECS telemetry reads completed without SError;
    `PFB MMU_FAULT_STATUS=0`, `MMU_FAULT_100e4c=0x4576d000`,
    `100e54=0x00000c41`, other fault regs `0xbadf5040` (PL0 denied);
    `WPR_1fa800=0x00100240`, `1fa804=0`, `1fa814=0xcc0`,
    `1fa81c=0x00800000`, `1fa840=3`, `1fa848=0x5000`, `1fa854=0`,
    `1fa864=5`; `PGRAPH 400704=0xbadf1002` and `404154=0xbadf1002` (differ
    from D10 below); `FECS 409614=0x110`, `40967c/68c=0`, `409a24=0`.
    `CURRENT_CTX=NEW_CTX=0x30174381` (`VALID=0`, `TARGET=3`),
    `ARB_CTX_PTR=0x300d7a03`, `HOST_INT_ENABLE=0x007fffff`.
    Mode 1 failed only its expected PL0 `DMEMD0=0xbadf5488` oracle checks.
  - **`FECS-D10` success (`pid=220`, tag `f08c`):**
    - Initial idle telemetry: `CPUCTL=0x60`, `SLEEPING=1`, `CTXCTL SIGNAL=0x190`,
      `MEM_TARGET=0`, `MEM_BASE=0x001ffd20`, `a38=0`, `a3c=0x40`,
      `ARB_CTX_PTR=0x300d7a03`, `ARB_CTX_CMD=0`, `CURRENT_CTX=NEW_CTX=0x30174381`,
      `HOST_INT_ENABLE=0x007fffff`. `PFB MMU_FAULT_STATUS=0`,
      `PGRAPH 400704=0x80000000`, `404154=0x7fffffff`,
      `FECS 409614=0x110`, `40967c/68c=0`, `409a24=0`.
    - Gate/self-tests/ping/prefill all OK; `D[0x200]` cleared via `0x2e/0x2f`,
      method `0x68` gate open status 1.
    - **case[0] `ctx-current-instblk+0x200`** (`arg=0xc0000001`,
      `PA=0x1_7438_1200`): status 1 (try 2/100),
      `MAILBOX1=0xffffffff` (VALUE-CHANGED, no expected value).
    - **case[1] `ctx-arb-instblk+0x200`** (`arg=0xc0000000`,
      `PA=0x0_d7a0_3200`): status 1 (try 2/100),
      `MAILBOX1=0xd9801407` (VALUE-CHANGED, no expected value).
    - **case[2] `sysncoh-nvrm-083090000`** (`arg=0xc0000000`,
      `PA=0x0_8309_0000`): status 1 (try 2/100),
      **`MAILBOX1=0x4e56524d` — exact match to the 20 MiB carveout dump's
      `"NVRM"` header word** (prefill sentinel was `0xa5a5a5a5`).
    - Method `0x68` gate disable status 2, post-disable method `0x67` status 2
      with result untouched, `D[0x200]=1` restore OK, method `0x68` key
      rejection status 2, mailboxes/host-int restored cleanly, `FECS RESULT: OK`.
    - **Result: external physical memory read from FECS microcode outside
      DMEM is proven on retail GA10F.** `0x083090000` (carveout, outside WPR2)
      returned the live `"NVRM"` header word through method `0x67`/helper
      `0x509` `xdld` → `D[0x900]` → `MAILBOX1`, with full rollback and no
      FECS hang.
  - **Important caveats / unresolved variables:**
    - Earlier runs 3–7 hung on method `0x67` targeting the carveout; run 8
      completed the same `PA 0x083090000`/target 3 read *after* first reading
      the live `CURRENT_CTX`/`ARB_CTX_PTR` instance blocks. Whether the fixed
      order (normal-DRAM instance-block warm-up) or the different boot/PGRAPH
      state (`HOST_INT_ENABLE=0x007fffff`, PGRAPH status readable in D10 vs
      `0xbadf1002` in D1) made the difference is not yet isolated. Reproduce on
      a fresh reboot before relying on the read path.
    - **MEM_TARGET cleanup correction:** helper `0x509` epilogue `0x5ee`
      (`clear r15; mov r9,0x28800; iowr I[r9],r15`) clears `MEM_TARGET` to `0`
      on successful completion before returning, so run 8 did not leave it set.
      The earlier "MEM_TARGET left at 0x80000003" note was a static-analysis
      mistake. Run 9 adds explicit post-read `MEM_TARGET` readback/restore
      verification (`mem_target_restore=OK`) to prove this live in the log.
- Staged artifacts for run 8 (built `-Wall -Wextra -Werror`; only NSO changed, NRO unchanged):
  - `kai-local/donors/nvgpu-probe.nso` — 142,014 B,
    sha256 `76e6ccdddf7633c5ccb510fa7c2710344e7c897151e5515b92564931e0719974`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
    sha256 `3e0f776471e9e4965f85eedcc5ed46d7df8e00cdea950fa3ad83bf17b3dae293`
- **Updated mode 1 + mode 10 (Run 9 repeatability & cleanup build staged):**
  - Dropped the 5 PL0-denied `0xbadf5040` fault-buffer reads (`0x100e6c..0x100e88`)
    from `logGpuMmuPgraphSnapshot` in `fecs_common.hpp`.
  - Added `pgraph_awake` preflight gate in `mode 10` (`400704` and `404154` must
    not return `0xbadfxxxx`, catching `0xbadf1002` GR-ELPG before pushing method
    `0x67`). Note static RE: `HOST_INT_ENABLE=0x007fffff` is written by FECS
    init/ELPG-exit (`fecs_fuc6.asm` `0x1bf3`), whereas `nvservices` later narrows
    it to `0x007f0003` (`nvservices_mem.bin` `0x9bf48`).
  - Expanded `mode 10` to run all 5 cases without early break on match:
    `CURRENT_CTX+0x200`, `ARB_CTX_PTR+0x200`, `0x083090000` (`0x4e56524d`),
    `0x082042000` (`0x00000004`), and `0x082050000` (`0x00000000`).
  - Added post-read `PFB MMU_FAULT_STATUS` and `MEM_BASE`/`MEM_TARGET`/`a38`/`a3c`
    readback plus explicit `MEM_TARGET` restore to its captured initial value
    with readback verification (`mem_target_restore=OK` in summary; also proves
    live whether helper `0x509` epilogue `0x5ee` cleared `MEM_TARGET` to `0`).
- Staged artifacts for run 9 (built `-Wall -Wextra -Werror`; only NSO changed, NRO unchanged):
  - `kai-local/donors/nvgpu-probe.nso` — 143,611 B,
    sha256 `4d61b6624734137d1492648bce383333850214d28be3cb4632146ab78d0503ca`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
    sha256 `3e0f776471e9e4965f85eedcc5ed46d7df8e00cdea950fa3ad83bf17b3dae293`
- New menu entry: **FECS-D10** ("FECS: method 0x67 external read (xdld)").
- **FECS-D10 run 9 preflight validation (`pid=216`, tag `1b34`):**
  - Tag `1b34` reached mode 10 with GPU clock 1007.25 MHz and FECS awake
    (`CPUCTL=0x60`), but `PGRAPH 400704=0xbadf1002` and `404154=0xbadf1002`
    (GR-ELPG). The new `pgraph_awake` gate detected this before touching the
    FECS method queue and aborted cleanly (`preflight=FAIL`, `FECS RESULT: NOT OK`)
    with zero hang and zero reboot required.
  - Confirms runs 3–7 stalled because PGRAPH remained in GR-ELPG even though
    `GetGpuTime` had powered the GPU rail and FECS was awake.
  - `nvdrvdbg` cmd 4 on `"ELPG Enable"` is stubbed in retail `nvservices`
    (`0x1061e0 -> 0x107c -> 0x106290`: `mov w0, #2; ret`), so it cannot disable
    GR-ELPG.
  - **GR-ELPG wake/restore added to `gpu-cmpt-probe` (`probe_donor.c`):**
    only for `fecs_mode != 0`, `keep_gpu_awake_begin` now opens
    `/dev/nvhost-dbg-gpu` on the existing `nvdrv:t` session and issues ioctl
    `0x40044404` (`NVGPU_DBG_GPU_IOCTL_POWERGATE`, masked selector
    `0x40004404`; `nvservices` jump table `0x132c70[3] -> 0x5f6c0`) with
    `mode=2` (DISABLE). `keep_gpu_awake_end` issues the same ioctl with `mode=1`
    (ENABLE), closes the debug/ctrl fds, and performs the existing safe
    `Perm_Rw` teardown. Logs `dbg_powergate(DISABLE/ENABLE) ... rc=... st=...`.
  - Staged artifact (built `-Wall -Wextra -Werror`; only NRO changed,
    `nvgpu-probe.nso` unchanged):
    - `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
      sha256 `b07327dc6dae9b9e728a8d9103fa511eb5f7535fd630341e8ac607d974a3f7f2`
    - `kai-local/donors/nvgpu-probe.nso` — 143,611 B,
      sha256 `4d61b6624734137d1492648bce383333850214d28be3cb4632146ab78d0503ca`
- **FECS-D10 run 10 (`pid=217`, tag `77bc`): `FECS RESULT: OK` on a normal
  `HOST_INT_ENABLE=0x007f0003` boot, without ELPG ioctl:**
  - `pgraph_awake=1` (`400704=0x80000000`, `404154=0x00001800`),
    `CURRENT_CTX=NEW_CTX=ARB_CTX_PTR=0x3033d491`, `MEM_BASE=0xc0020800`,
    `MEM_TARGET=0`. Because `ARB_CTX_PTR` and `CURRENT_CTX` were identical, the
    duplicate instance-block case was skipped (`cases=4`).
  - `case[0] ctx-current-instblk+0x200` (`PA 0x03_3d49_1200`, `arg=0xc0000003`)
    returned `0xffffffff`; `case[1] 0x083090000` returned **`0x4e56524d`
    MATCH**; `case[2] 0x082042000` returned **`0x00000004` MATCH**;
    `case[3] 0x082050000` returned **`0x00000000` MATCH** (`3/3` expected).
  - Post-read `MMU_FAULT_STATUS=0`, `MEM_BASE=0xc0020800`,
    `MEM_TARGET=0x00000000 -> 0x00000000` (`mem_target_restore=OK`), confirming
    helper `0x509` epilogue `0x5ee` clears `MEM_TARGET` on completion. Gate,
    `D[0x200]`, mailboxes, and `HOST_INT_ENABLE=0x007f0003` restored cleanly.
  - **GR-ELPG ioctl path correction:** `gpu-cmpt-probe` logged
    `dbg_open('/dev/nvhost-dbg-gpu') rc=0x00000000 fd=-1 st=0x30003`, so
    `0x40044404` was never invoked and PGRAPH happened to be awake already.
    Static audit of `nvservices`: generic Open (`0x484c0`) returns
    `0x30003` whenever the device-open callback returns nonzero (`0x48a08`);
    `/dev/nvhost-dbg-gpu` open callback `0x5e830` fails if the `nvservices`
    debug/production-gate byte at `0xaa3000` is set (initialized in `0x1184f0`
    from `set:sys`), if GPU acquire `0x105850` returns null, or on allocation
    failure. The `dbg-gpu` powergate wake attempt was removed from
    `probe_donor.c`; `mode 10` now instead polls `400704`/`404154` for up to
    200 ms if `pgraph_awake==0` before aborting.
  - **Static audit of all 15 `lcall 0x509` sites in `fecs_fuc6.asm`:**
    - Physical mode (`[sp]=1`): only 3 sites exist — line 5173 (method `0x67`),
      line 5465 (`0x38f1` PRI whitelist), line 6905 (`0x4968` instance block) —
      **all 3 are loads (`xdld`, `[sp+4]=1`)**.
    - Store mode (`[sp+4]=2`, `xdst`): only lines 1532, 2293, 5658, 7131 —
      **all use virtual mode (`[sp]=2`, `MEM_TARGET=1`)**. Stock FECS has no
      built-in physical `xdst` method; controlled external write requires a
      separate control-flow/call construction.
  - Updated staged artifacts (built `-Wall -Wextra -Werror`; both binaries
    changed):
    - `kai-local/programs/gpu-cmpt-probe.nro` — 491,576 B,
      sha256 `4e28cc4c27fa5d71b9c049852e163c3cfccf7c29235627e0ed1bbda60f4224b2`
    - `kai-local/donors/nvgpu-probe.nso` — 143,516 B,
      sha256 `bb911ce5b126d47e5c2b1f49c3991fd0043affc8de293be7c5030c7483f7ea66`
  - **Repeatability confirmed (same boot, back-to-back, no reboot):**
    - `tag=fc62` (`pid=218`) and `tag=13d8` (`pid=219`) both returned
      `FECS RESULT: OK` with `preflight=OK`, `pgraph_awake=1`
      (`400704=0x80000000`, `404154=0x00001800`), `HOST_INT_ENABLE=0x007f0003`,
      all `3/3` expected words matched, `MMU_FAULT_STATUS=0`,
      `mem_target_restore=OK`, and full gate/mailbox/host-int cleanup.
    - `gpu-cmpt-probe.txt` shows only `GetGpuTime` + launch + erpt fetch per
      run; no `dbg_open` failure log and no PGRAPH wait line (already awake).

## 2. Stage 2 read-only isolation probe — FECS-D11 (donor-pinned CPU DRAM)

- **Implementation:** `nvkernel-probe` pins a freshly allocated 2 MiB heap page
  (`SVC 0x80`/`0x81`), writes per-run sentinel `0x53320000 | (tag & 0xffff)`,
  flushes with `dc civac` + `dsb sy`, and publishes `{pin_pa_lo, pin_pa_hi,
  pin_sentinel, pin_status}` in `KHNC2` (`phase=PinReady`). `gpu-cmpt-probe`
  launches `nvgpu-probe` mode 11 with `KHNV1 ... 11 <pa> <sentinel>`, which
  reads `CURRENT_CTX+0x200`, the `0x083090000` control anchor, and the pinned
  PA via method `0x67` (`MEM_TARGET=0x80000003`), then acks the donor to unpin
  and exit.
- **Live run (`FECS-D11`):**
  - `nvkernel-probe` (`pid=220`, tag `3107`) published `phase=5`,
    `pa=0x00bd800000`, `sentinel=0x53323107`, `status=0x00000000`.
  - `nvgpu-probe` (`pid=221`, tag `be23`) preflight OK, `pgraph_awake=1`,
    `HOST_INT_ENABLE=0x007f0003`.
  - `case[0] ctx-current-instblk+0x200` returned `0xffffffff` (same value as
    previous runs, no expected value).
  - `case[1] sysncoh-nvrm-083090000` returned **`0x4e56524d` MATCH**.
  - `case[2] donor-pinned-dram` (`PA 0x00bd800000`, expected `0x53323107`)
    returned **`0xffffffff`** — status 1, no hang.
  - Post-read `PFB MMU_FAULT_STATUS=0`, `MEM_TARGET=0 -> 0`, gate/D[0x200]/
    mailboxes/`HOST_INT_ENABLE` all restored; donor release `ack=1 phase=3
    error=0x00000000`.
  - Result: FECS method `0x67` `xdld` completed without a fault but did **not**
    return the donor-owned CPU DRAM sentinel (returned all-ones). This points
    to an isolation/aperture boundary for ordinary CPU DRAM (or a payload/
    transmission caveat), distinct from the readable GPU carveout anchors.
- **Follow-up needed to disambiguate — `FECS-D11 v2` built & staged (offline only):**
  - Static findings (`fecs_fuc6.asm 0x4968`, `SystemDump/nvkernel`, all 68 NPDM ACIDs):
    - `0x4968` extracts the live GR context pointer from `instblk+0x210`/`+0x214`/`+0x218` (ignoring `+0x200..+0x20c`).
    - Stock `nvkernel` (`ACID pool_part=2` `System`, `flags=0x49`) contains zero `svc #0x01` (`svcSetHeapSize`) calls and sources all GPU-visible DRAM outside `System`-pool heap (`0x082000000` carveout, `SVC 0x90`, client `TransferMemory` `0x1487e0`, client `RemoteRegion`/`KProcess`).
    - ARMv8-A EL0 ISA safety fix: `dc ivac` is EL1-only and traps at EL0; `nvkernel-probe` uses EL0-safe `dc civac` + `dsb sy` → volatile reload → second `dc civac` + `dsb sy`, verifies `exact_pa = ex.phys_base + (va - ex.virt_base)` and `readback == sentinel`, and publishes `pin_readback` in `KHNC2` (`nvkernel_dump_protocol.h`) logged by `probe_fecs_isolation.c`.
  - `nvgpu-probe` (`mode 11`) now runs 9 strictly read-only cases in safety order: `ctx-current-instblk+0x210`, `ctx-current-instblk+0x214`, `pfb-live-pdb+0x000` (from `PFB_MMU +0x100cb8`), `sysncoh-nvrm-083090000`, `donor-pinned-sysncoh`, `syscoh-nvrm-083090000` (`target_sel=2`), `donor-pinned-syscoh`, `vram-nvrm-083090000` (`target_sel=0`, placed last), and `donor-pinned-vram`.
  - Staged artifacts (built `-Wall -Wextra -Werror`, offline only):
    - `kai-local/donors/nvkernel-probe.nso` — 100,236 B, sha256 `706846dced6378d4b4434651056510b8abfa2a15849b58656b5234836ceb3397`
    - `kai-local/donors/nvgpu-probe.nso` — 144,942 B, sha256 `518757c7e9372a48c020b46736bb91e3b5b3c42c108856b03cf7ddd9e95a0888`
    - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B, sha256 `420fcbbe2ce2b58546919d7e45ff7c40effaee1f5c9da8b642334bd68b59b13e`
- **Live runs (`FECS-D11 v2`, `pid=223` tag `711d` and fresh-reboot repeat `pid=217` tag `78a8`):**
  - Both runs reproduced identically:
    - `pgraph_awake` 200 ms poll woke GR-ELPG cleanly (`0xbadf1002` → `0x80000000`/`0x7fffffff`).
    - `nvkernel-probe` EL0 `dc civac` + reload confirmed sentinel persistence (`0x5332f90d` at `0x00bc400000`, `0x5332b464` at `0x00bbc00000`).
    - `0x0083090000` (NVRM carveout) matched **`0x4e56524d`** under **both** `sysncoh` (3) and `syscoh` (2).
    - `donor-pinned` (`System`-pool heap), `CURRENT_CTX+0x210/+0x214` (`0x033c231210/1214`, `0x03701d1210/1214`), and live `PFB_MMU_cb8` PDB (`0x033c901000`, `0x0375181000`) all returned **`0xffffffff`** (`status=1`, `MMU_FAULT_STATUS=0`).
    - `case[7] vram-nvrm-083090000` (`target_sel=0`, `MEM_TARGET=0x80000002`) stalled FECS (`XFER_STATUS=0x01000012`, `CTXCTL SIGNAL=0x7190`, `HOST_INT_STATUS=0x00010000`) and latched `PFB MMU_FAULT_100e4c=0x83090000` and `100e54=0xd7602cc0`/`0xd7002cc0` (tracking `ARB_CTX_PTR`), proving GA10F iGPU has no discrete VRAM aperture.
- **`FECS-D11 v3` physical-map boundary build staged (only `nvgpu-probe.nso` changed):**
  - Dropped `target_sel=0` (VRAM) completely; added read-only WPR1/WPR2/LOCK range registers (`0x1fa818..0x1fa830`) to `logGpuMmuPgraphSnapshot`.
  - Updated `mode 11` to 18 strictly read-only `target_sel=3` (`sysncoh`) cases: `0x0083090000`, live `< 4 GiB` `ARB_CTX_PTR` (`+0x000/+0x200/+0x210`), `donor_pa`, and a coarse DRAM boundary sweep from `0x00_8340_0000` through `0x03_0000_0000` (strictly above WPR2).
  - Staged artifact (built `-Wall -Wextra -Werror`, offline only; `nvkernel-probe.nso` and `gpu-cmpt-probe.nro` unchanged):
    - `kai-local/donors/nvgpu-probe.nso` — 145,510 B, sha256 `1348873538561374ca6f24b5592198db28d83de05e88177b084eab346540eebd`
- **Live run (`FECS-D11 v3`, `pid=217`, tag `3d44`) — Stage 2 isolation verdict proven (zero hangs, zero reboot, full cleanup):**
  - `pgraph_awake` 200 ms poll woke GR-ELPG cleanly (`0xbadf1002` → `0x80000000`/`0x7fffffff`); all 18 `target_sel=3` (`sysncoh`) reads completed in 1–2 tries with `MMU_FAULT_STATUS=0`, `MEM_TARGET=0 -> 0`, and full gate/`D[0x200]`/mailbox/`HOST_INT_ENABLE` restore.
  - **WPR1 / WPR2 / LOCK hardware bounds (`0x1fa814..0x1fa830`):**
    - `WPR_ALLOW_READ=0x00000cc0`, `WPR_ALLOW_WRITE=0x08000cc0`
    - `WPR1 = 0x00_8000_0000 .. 0x00_807e_ffff` (`1fa81c=0x00800000`, `1fa820=0x00807e00`, `7.875 MiB`)
    - `WPR2 = disabled` (`1fa824=0x1ffffe00`, `1fa828=0x0`), `LOCK = disabled` (`1fa82c/1fa830=0x0`)
    - Proves WPR1/WPR2/LOCK are **not** causing the `0xffffffff` reads in DRAM.
  - **Exact physical-read allowlist of FECS method `0x67` (`+0x409a3c=0xc0`, `sysncoh`):**
    - **Window #1 (OPEN): `0x00_8200_0000 .. 0x00_833f_ffff` (20 MiB NVRM carveout):** `0x00_8309_0000` → **`0x4e56524d` MATCH**; `0x00_8340_0000` (exact 1st page after 20 MiB) → **`0xffffffff`**.
    - **`System` pool (BLOCKED): `0x00_8340_0000 .. 0x00_d6ff_ffff`:** `0x00_8340_0000`, `0x00_9000_0000`, `0x00_aac0_0000` (donor heap, sentinel `0x5332f886`), `0x00_b000_0000`, `0x00_d000_0000`, `0x00_d600_0000` → all **`0xffffffff`**.
    - **Window #2 (OPEN): `0x00_d700_0000 .. 0x00_d7ff_ffff` (≤16 MiB `ARB_CTX_PTR` / GPU window):** `0x00_d700_0000` → `0x00000000`, `ARB_CTX_PTR` `0x00_d7e0_3000` → `0x00000000`, `+0x200` (`0x00_d7e0_3200`) → **`0xdf801407`** (`NV_RAMIN_PAGE_DIR_BASE_LO`), `+0x210` (`0x00_d7e0_3210`) → `0x00000000`.
    - **Above `0x00_d800_0000` (BLOCKED): `0x00_d800_0000 .. 0x03_7fff_ffff`:** `0x00_d800_0000`, `0x00_e000_0000`, `0x00_f000_0000`, `0x01_0000_0000`, `0x01_8000_0000`, `0x02_0000_0000`, `0x03_0000_0000` (plus prior runs' `CURRENT_CTX` and `PFB_MMU_cb8` PDB at `0x03_3c..`/`0x03_70..`/`0x03_75..`) → all **`0xffffffff`**.
  - **Architectural verdict:** Retail Switch 2 (Tegra239 / GA10F) hardware-confines FECS untranslated physical reads via method `0x67` strictly to two GPU-designated physical windows (`0x00_8200_0000..0x00_833f_ffff` and `0x00_d700_0000..0x00_d7ff_ffff`), returning `0xffffffff` silently (`MMU_FAULT_STATUS=0`) for both `System`-pool DRAM and general `Application` DRAM — the direct silicon successor to Switch 1 Mariko's untranslated-DMA carveout restriction. See [`SWITCH2-DMA-ISOLATION-AUDIT.md`](SWITCH2-DMA-ISOLATION-AUDIT.md) for the companion offline static audit (`+0x409a3c`, Window #2 / `SVC 0x90`, `tsec.autogen`, and `nvservices` MC / `TransferMemory` scrubbing).
- **FECS-D11 v2 live run (`nvgpu-probe` `pid=223`, tag `711d`, donor tag `f90d`):**
  - Initial `HOST_INT_ENABLE=0x007f0003`, `CURRENT_CTX=NEW_CTX=0x3033c231`,
    `ARB_CTX_PTR=0x300d7603`, `MEM_BASE=0x001ffd20`, `MEM_TARGET=0`. PGRAPH was
    temporarily ELPG-gated (`400704/404154=0xbadf1002`); the 200 ms poll woke it
    (`0x80000000/0x7fffffff`) and preflight passed.
  - Donor-pinned page: `PA=0x00bc400000`, expected sentinel `0x5332f90d`.
  - `PFB_MMU_INVALIDATE_PDB (+0x100cb8)=0x033c9012` -> PDB PA `0x033c901000`.
  - Cases before stall:
    - `[0] ctx-current-instblk+0x210` (`PA 0x033c231210`) -> `0xffffffff`
    - `[1] ctx-current-instblk+0x214` (`PA 0x033c231214`) -> `0xffffffff`
    - `[2] pfb-live-pdb+0x000` (`PA 0x033c901000`) -> `0xffffffff`
    - `[3] sysncoh-nvrm-083090000` -> **`0x4e56524d` MATCH**
    - `[4] donor-pinned-sysncoh` (`0x00bc400000`) -> `0xffffffff`
    - `[5] syscoh-nvrm-083090000` (`target_sel=2`) -> **`0x4e56524d` MATCH**
    - `[6] donor-pinned-syscoh` (`0x00bc400000`, `target_sel=2`) -> `0xffffffff`
  - **`[7] vram-nvrm-083090000` (`target_sel=0`, `MEM_TARGET=0x80000002`) stalled:**
    status timeout 100/100, `MAILBOX1` remained sentinel `0xdeadbeef`,
    `CPUCTL=0x40`, `TRACEPC=0x70cf`, `XFER_STATUS=0x01000012`,
    `CTXCTL SIGNAL=0x7190`, `MEM_BASE=0x00830900`, `MEM_TARGET=0x80000002`,
    `a38=0`, `a3c=0xc0`. `[8] donor-pinned-vram` was not run.
  - Post-hang cleanup: `method 0x67 stalled; skipping gate close and D[0x200]
    restore`; mailbox restore OK, `HOST_INT_STATUS` cleared, `HOST_INT_ENABLE`
    restored to `0x007f0003`; summary `FECS RESULT: NOT OK` (hung).
    **Console reboot required**; no `target_sel=0` tests on GA10F.
  - **Interpretation:** coherent vs non-coherent sysmem selectors both read the
    GPU carveout anchor but both return all-ones for the donor-pinned page, so
    `target_sel=2 vs 3` and the EL0 reload are ruled out. The high-DRAM positive
    controls also returned all-ones, so H1 is not positively confirmed by those
    controls; it remains consistent with an untranslated GPU-DMA aperture
    restriction (GPU carveout readable; ordinary CPU DRAM returns all-ones).
    `target_sel=0` (VRAM) is not usable on GA10F and must be dropped from future
    matrices.
  - **Crash/ERPT note:** `/home/miella/Documents/ns2/Load-inator/audit/stuff/last_crash.txt`
    and `erpt/report_00_34771ae6-a85c-7545-8999-25252f73dc15.*` (ErrorCode
    `2999-2957` = `0x711d % 9000 + 1000`, attachment `khnv-711d.bin`) are the
    probe's own report attachment, not a separate nvservices crash. Syslog and
    `khnv-711d.bin` were captured while Fire Emblem remained running.
  - **Second v2 run (`tag=78a8`, donor tag `b464`)** used the unchanged v2
    `nvgpu-probe.nso` (sha256 `518757c7...`, still containing the 9-case matrix;
    v3 sweep not built yet): `gpu-cmpt-probe.txt` confirms
    `pinhold phase=5 pa=0x00bbc00000 sentinel=0x5332b464
    readback=0x5332b464 status=0x00000000` (EL0 reload matched before FECS),
    `sysncoh`/`syscoh` both matched `0x4e56524d`, donor page returned
    `0xffffffff` on both, and `target_sel=0` VRAM again stalled at case `[7]`
    (`TRACEPC=0x5e8`, `XFER_STATUS=0x01000012`, `MEM_TARGET=0x80000002`,
    `MEM_BASE=0x00830900`, `CTXCTL SIGNAL=0x7190`, post-hang
    `PFB MMU_FAULT_100e4c=0x83090000`). Mailboxes/host-int restored; gate
    close/`D[0x200]` restore skipped; donor released `ack=1 phase=3`; reboot
    required. This independently confirms the payload/cache path and the
    selector-0 stall.
- **FECS-D11 v3 live run (`nvgpu-probe` `tag=3d44`, `pid=217`; `cases=18`): no hang,
  full cleanup, no VRAM selector 0.**
  - Initial state: `HOST_INT_ENABLE=0x007f0003`, `CURRENT_CTX=NEW_CTX=0x30329031`,
    `ARB_CTX_PTR=0x300d7e03`, `MEM_BASE=0x001ffd20`, `MEM_TARGET=0`; PGRAPH
    woke from ELPG (`0xbadf1002 -> 0x80000000/0x7fffffff`). Donor pinned
    `PA=0x00aac00000`, sentinel `0x5332f886` (expected), `readback` presumably
    verified by launcher (host log not included).
  - WPR reads: `1fa814=0x00000cc0`, `1fa818=0x08000cc0`, `1fa81c=0x00800000`,
    `1fa820=0x00807e00`, `1fa824=0x1ffffe00`, `1fa828=0x00000000`,
    `1fa82c=0`, `1fa830=0`.
  - Readable / non-all-ones:
    - `0x083090000` control anchor -> **`0x4e56524d` MATCH**
    - `arb-ctx-instblk+0x000` (`PA 0x00d7e03000`) -> `0x00000000`
    - `arb-ctx-instblk+0x200` (`PA 0x00d7e03200`) -> `0xdf801407`
    - `arb-ctx-instblk+0x210` (`PA 0x00d7e03210`) -> `0x00000000`
    - `sweep-00d7000000` -> `0x00000000`
  - All-ones (`0xffffffff`):
    - donor-pinned `0x00aac00000` (expected `0x5332f886`)
    - sweeps `0x0083400000`, `0x0090000000`, `0x00b0000000`, `0x00d0000000`,
      `0x00d6000000`, `0x00d8000000`, `0x00e0000000`, `0x00f0000000`,
      `0x0100000000`, `0x0180000000`, `0x0200000000`, `0x0300000000`.
  - **Result/interpretation:** Only the GPU carveout anchor and the narrow
    `0xd7xxxxxx` region (`ARB_CTX_PTR` instance block, plus `0xd7000000`) return
    real data; all other sampled DRAM (System pool, donor heap, 4..12 GiB
    high DRAM) returns all-ones. This rules out a simple PA >=4 GiB cutoff
    (`0xe0000000`/`0xf0000000` are <4 GiB and return all-ones) and does not
    support general Application DRAM readability; it matches a Mariko-style
    untranslated GPU-DMA allowlist/partition boundary (Outcome 3).
  - `FECS RESULT: NOT OK` is solely because `expected matched=1/2` (donor page
    did not match; control anchor did). `MMU_FAULT_STATUS=0`,
    `MEM_TARGET=0->0`, gate/`D[0x200]`/mailboxes/`HOST_INT_ENABLE` restored;
    no reboot required after this run.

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

## 3. Stage 2 — controlled physical `xdst` (FECS-D12)

### D12 v1 live run — host MEMIF writes are ignored (safe abort, no xdst)

- **Live run (`nvgpu-probe` `tag=51c3`, `pid=216`): `FECS RESULT: NOT OK`, zero
  hang, no `xdst` attempted.**
  - `baseline_method_0x67_read=OK`: method `0x67` (`arg=0xc0000000`,
    `MAILBOX4=0x82050000`) completed status 1 on try 2/100, returning old word
    `0x00000000`; derived marker `0xa5a55a5a`.
  - Before the ROP trigger, the probe wrote host BAR0 MEMIF target values
    `MEM_BASE (+0x409a04)=0x00820500`, `+0xa38=0`, `+0xa3c=0xc0` and read them
    back. **All three host writes were ignored**: readbacks stayed
    `0x001ffd20`, `0x00000000`, `0x00000040`.
  - The probe aborted before programming the hijack return slot
    (`chain1_stack=NOT RUN`, `chain1_trigger=FAIL`), restored the read-only host
    view by no-op writes, and completed gate close/verification,
    `D[0x200]=1` restore/verification, `D[0xe4c]` index reset, mailbox restore,
    `HOST_INT_ENABLE=0x007f0003` restore, and `HOST_INT_STATUS=0` clean.
  - Final state: `XFER_STATUS=0x10`, `MEM_BASE=0x001ffd20`, `a38=0`, `a3c=0x40`,
    `MEM_TARGET=0`, `MMU_FAULT_STATUS=0`. No reboot required after v1.
  - **Conclusion:** FECS MEMIF registers (`+0x409a04/+0x409a38/+0x409a3c`) are
    not host-writable from PL0; they must be programmed by FECS ucode via helper
    `0x64c` (the `0x628` handshake + internal `I[0x28100/0x28e00/0x28f00]`
    writes). Host writes silently no-op, so a host-readback guard is reliable.

### D12 v2 — internal `0x64c` body ROP (live failure: wrong `mpopret` frame order; reboot)

- No host MEMIF writes. v2 attempted to program MEMIF internally with a ROP
  chain at `0x2600` and jump into the method-0x67 handler tail `0x36f8`, then
  restore main loop `0x7ebf` via store gadgets at `0xab7`.
- **Live run (`nvgpu-probe` `tag=1f08`, `pid=215`): `FECS RESULT: NOT OK`;
  console reboot required.**
  - Preflight OK (`CPUCTL=0x60`, `SCTL=0x7021`, `IMEM/DMEM_PLM=0xaf88`,
    `HOST_INT_ENABLE=0x7f0003`); baseline method `0x67` read `0x82050000` ->
    `0x00000000` status 1; marker `0xa5a55a5a`.
  - ROP trigger `D[0x27d0]=0x8b` completed; `MAILBOX1` became `0xa5a55a5a`
    on try 1/100 (`MATCH`).
  - Post-xdst method `0x15` ping timed out `100/100` (`MAILBOX0=0`). Post-hang
    reads: `CPUCTL=0x40`, `TRACEPC=0x735` (the `ret` at the end of the FECS
    trap handler `0x6fd`, consistent with a trap loop), `XFER_STATUS=0x10`,
    `MEM_TARGET=0`, `HOST_INT_STATUS=0x00010000` (bit16
    `fault_during_ctxsw`), `PFB MMU_FAULT_STATUS=0`, `100e4c=0`,
    `100e54=0xd7a02cc0`. Host-int enable/mailboxes were restored; gate/
    `D[0x200]`/index cleanup was skipped. Reboot required.
  - **Root cause: FUC5P `mpopret $rN` / `mpush $rN` use descending register
    order.** The frame layout is `[sp]=rN, [sp+4]=r(N-1), ..., [sp+4N]=r0,
    [sp+4(N+1)]=PC` (consistent with `mpush $r4` frames keeping `r4` at
    `[sp+0]` and the canary at the `r4` slot). v2 mistakenly laid the manually
    staged frames in ascending `r0..rN` order:
    - At `0x602 mpopret r4`, v2 loaded `r4=0x00820500`, `r3=0`, `r2=0xc0`,
      `r1=old MEM_BASE`, `r0=0xc0000000`; `0x654` therefore programmed wrong
      MEMIF (`MEM_BASE=0xc0000000`, `A38=old_MEM_BASE`, `A3C=0xc0`).
    - At `0x66f mpopret r2`, v2 loaded `r2=0x82050000`, `r1=old A3C`,
      `r0=old A38`; handler tail then saw `r4>>30=0` (VRAM selector instead of
      3), `r3=0`, `r2=0x82050000`, `r1=old A3C`. The helper returned and wrote
      `MAILBOX1` from the preloaded `D[0x900]` (so `MAILBOX1=marker` did **not**
      prove the intended `xdst` target), and the handler restore programmed
      bogus MEMIF values.
    - The handler epilogue `mpopret r4` loaded stale/zero unused slots into
      `r0/r1`; the store frames were also reversed, so the final
      `mpopret r4` put `0x18700` in `r0`; `0x283 add sp,r0` jumped outside DMEM
      and entered the trap loop (`TRACEPC=0x735`, `HOST_INT_STATUS bit16`).
  - **Conclusion:** v2 is invalid; no controlled `xdst` proof yet. The
    `MAILBOX1` marker alone is insufficient because `D[0x900]` is preloaded;
    the chain must also restore main loop and complete the method-0x67 readback.

### D12 v3 staged — corrected descending `mpopret` frames

- All manual ROP frames now follow FUC5P descending order and explicitly zero
  unused slots:
  - MEMIF `mpopret r4` frame `0x2604`: `r4=0xc0000000`, `r3=old MEM_BASE`,
    `r2=0xc0`, `r1=0`, `r0=0x00820500`, `pc=0x654`.
  - Handler `mpopret r2` frame `0x261c`: `r2=old A38`, `r1=old A3C`,
    `r0=0x82050000`, `pc=0x36f8`.
  - Handler args `0x262c/0x2630/0x2634 = 1/2/2` (mode=1, op=2 xdst, wait=2).
  - Handler epilogue `mpopret r4` frame `0x2638`: `r4=0`, `r3=0`, `r2=0`,
    `r1=0x27d0`, `r0=0x7ec0`, `pc=0xab7`.
  - Store1 frame `0x2650`: `r4..r2=0`, `r1=0x27cc`, `r0=0xcad`, `pc=0xab7`.
  - Store2 frame `0x2668`: `r4..r2=0`, `r1=0x27c8`, `r0=0x8c`, `pc=0xab7`.
  - Store3 frame `0x2680`: `r4=0x18700`, `r3=0`, `r2=0xcb0`, `r1=0xcb4`,
    `r0=0x130`, `pc=0x283`.
- The reverse ordering also removes v2's unintended `D[0xcb4]` write: the
  store gadget's `r1` is loaded only by the final `mpopret r4` after its store.
- Chain 2's `refreshRopStack` rewrites the clobbered `0x2600..0x2628` prefix in
  the same descending layout; handler epilogue/store frames at `0x2638..0x2694`
  stay untouched across chain 1 and the intervening normal main-loop methods.
- Offline frame simulation under descending `mpopret` semantics verifies chain
  1 reaches `0x7ebf` with `sp=0x27d4`, `r0..r4=0xcac/0xcb4/0xcb0/0/0x18700`
  (`r5=0x27ec`), MEMIF restored to old values, `MAILBOX0=1`,
  `MAILBOX1=marker`, and target address `PA=0x82050000`.
- Added post-timeout readbacks of `MEM_BASE/+0xa38/+0xa3c` (and `+0xa38/+0xa3c`
  on post-chain failure) to diagnose frame/handler-restore issues if v3 still
  fails.
- Staged v3 artifacts (offline build `-Wall -Wextra -Werror`; not pushed by
  assistant; console had to reboot after `tag=1f08` before running):
  - `kai-local/donors/nvgpu-probe.nso` — 163,310 B,
    sha256 `bd2c47f1713b1ab787d6ac547d842e04698fd8eb111b420e42749bb96c18304d`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged from D12 v1/v2; menu entry FECS-D12)

#### D12 v3 live run (`tag=7adc`, `pid=220`) — frame fix works; target pool readback faults

- Fresh boot, `HOST_INT_ENABLE=0x007fffff`, `MEM_BASE=0xc0020800`.
  Preflight OK; baseline method `0x67` read of PA `0x82050000` returned
  `0x00000000` (`status=1`, try 2); marker derived `0xa5a55a5a`.
- **chain1 full ROP success through handler/liveness:**
  - `chain1_stack=OK`, `chain1_trigger=OK`;
  - `ROP chain completion: mailbox1=0xa5a55a5a ... MATCH` try 1/100;
  - `method 0x15` post-xdst liveness ping OK try 1/100 (`MAILBOX0=1`);
  - `MEMIF handler restore`: `base=0xc0020800 a38=0 a3c=0x40` matched old
    values exactly.
  - Therefore descending `mpopret` frames fixed v2's control-flow/MEMIF bug and
    the chain returned to main loop `0x7ebf` with a usable stack.
- **Subsequent readback failed/hung:** method `0x67` readback to PA `0x82050000`
  timed out `100/100` (`MAILBOX1=0xdeadbeef`). Post-timeout:
  `CPUCTL=0x40`, `TRACEPC=0x70cf` (helper poll/wait path), `XFER_STATUS=0x01000012`
  (busy, one load pending), `MEM_BASE=0x00820500`, `MEM_TARGET=0x80000003`,
  `HOST_INT_STATUS=0x00010000`, `PFB MMU_FAULT_STATUS=0`, and **new
  `PFB MMU_FAULT_100e4c=0x82050000`**, `100e54=0xd7a02cc0`. Host-int enable/
  mailboxes restored; gate/`D[0x200]`/index cleanup skipped; reboot required.
- **Interpretation (corrected by v4):** chain1's `xdst` did not hang (the handler
  completed after helper `xdwait` and wrote `MAILBOX1` within try 1). The
  follow-up readback stall/fault was initially attributed to PA `0x82050000`
  (base of the 16 MiB nvkernel GPU pool), but v4 reproduced the same `xdst`
  fault on a safe untouched target (`0x833f0000`), with the post-chain
  diagnostics showing `HOST_INT_STATUS bit16` and `PFB MMU_FAULT_100e4c=target`
  **before** the readback. Therefore the primary fault is the physical `xdst`
  operation itself, not pool corruption; the next method `0x67` access wedges
  because the xdst fault leaves MEMIF in a faulted state. Target `0x82050000`
  remains unsuitable for write tests.

### D12 v4 staged — safe untouched Window #1 tail target + post-chain diagnostics

- Target moved to **PA `0x0833F0000`** (`kTargetLow32=0x833f0000`,
  `MEM_BASE=0x00833f00`), last 64 KiB page of Window #1
  (`0x82000000..0x833fffff`), inside the documented untouched cold-boot LPDDR5
  tail (`0x83093000..0x833fffff`, outside the managed 16 MiB pool and NVRM
  header/region structures).
- Added post-chain diagnostics immediately after liveness ping (both chains):
  `HOST_INT_STATUS`, `XFER_STATUS`, `MEM_TARGET`, `PFB MMU_FAULT_STATUS`,
  `100e4c`, `100e54`, to distinguish clean xdst completion from faults before
  issuing the next method `0x67` readback.
- Offline frame layout unchanged (v3 descending order); build passed
  `-Wall -Wextra -Werror`.
- Staged v4 artifacts (not pushed by assistant; console had to reboot after
  `tag=7adc` before running):
  - `kai-local/donors/nvgpu-probe.nso` — 163,363 B,
    sha256 `91eeb9be639b14748fc2162af9a2b168ce7466c30227de2cecef2c2d9009a009`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)

#### D12 v4 live run (`tag=10bb`, `pid=216`) — xdst itself faults inside read window

- Fresh boot, `HOST_INT_ENABLE=0x007f0003`, `MEM_BASE=0x001ffd20`.
  Preflight and gate open OK; baseline method `0x67` read of PA `0x833f0000`
  returned `0x00001000` (try 1), marker derived `0xa5a54a5a`.
- **chain1 ROP path still worked end-to-end:**
  - `chain1_stack=OK`, `chain1_trigger=OK`, `MAILBOX1=0xa5a54a5a` MATCH try 1;
  - post-xdst method `0x15` liveness OK try 1;
  - MEMIF handler restore `base=0x001ffd20/a38=0/a3c=0x40` OK.
- **Post-chain diagnostics before any readback:**
  - `HOST_INT_STATUS=0x00010000` (`fault_during_ctxsw` already set);
  - `XFER_STATUS=0x00000010` (idle), `MEM_TARGET=0`, `MEM_BASE` restored etc.;
  - `PFB MMU_FAULT_STATUS=0`, **`PFB MMU_FAULT_100e4c=0x833f0000`**
    (exact target PA), `100e54=0xd7602cc0` (tracking `ARB_CTX_PTR=0x300d7603`).
  - Thus helper `xdst` (`target_sel=3`, `A3C=0xc0`, store port0,
    `MEM_TARGET=0x80000003`) completed the wait and returned, but the hardware
    latched a fault at the target PA; it did **not** produce a clean write.
- Subsequent method `0x67` readback to the same PA timed out:
  `CPUCTL=0x40`, `TRACEPC=0x507`, `XFER_STATUS=0x01000012` (load pending),
  `MEM_BASE=0x00833f00`, `MEM_TARGET=0x80000003`,
  `HOST_INT_STATUS=0x00010000`, `100e4c=0x833f0000`; reboot required.
- **New finding:** the physical-`xdst` fault is target-address independent
  (both `0x82050000` and `0x833f0000` fault), so it is not caused by corrupting
  a live GPU pool page; the untranslated physical store configuration used by
  method `0x67`'s helper (`A3C=0xc0`, store port0, `MEM_TARGET=0x80000003`,
  `target_sel=3`) is rejected by hardware with a PFB MMU fault at the target PA
  while physical loads in the same window work. The fault leaves MEMIF wedged
  for the next method `0x67` operation.

### D12 v5 staged — syscoh target_sel=2 + fault guard

- Change target selector to **`target_sel=2` (`syscoh`, `MEM_TARGET=0x80000004`)**;
  D11 v2 proved this selector reads Window #1 (`0x83090000 -> 0x4e56524d`)
  with PGRAPH awake, and coherent sysmem may have different write handling than
  `sysncoh`.
- Added post-chain fault guard: each chain now captures
  `HOST_INT_STATUS` after liveness; if bit16 (`fault_during_ctxsw`) is set, the
  probe marks the chain hung/reboot-required and **skips the next method 0x67
  readback**, avoiding the secondary MEMIF wedge/hang while preserving the
  fault diagnostics.
- Added `HOST_INT_STATUS after baseline read` logging to verify the baseline
  load itself leaves the fault bit clear before the write chain.
- Build passed `-Wall -Wextra -Werror`; staged artifact (not pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 163,540 B,
    sha256 `c5c06572989b4ad58741a0d8269df716075c6886cd800438a1fad51b3d422677`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)
- v5 has not been live-tested yet; console must reboot after `tag=10bb`.

#### D12 v5 live run (`tag=3998`, `pid=217`) — syscoh target also faults; guard avoids secondary wedge

- Fresh boot, `HOST_INT_ENABLE=0x007f0003`, `MEM_BASE=0x001ffd20`,
  `ARB_CTX_PTR=0x300d7803`.
- Preflight/gate OK; baseline method `0x67` read (`arg=0x80000000`,
  `target_sel=2`) at PA `0x833f0000` returned `0xbfffffff` status 1 try 2;
  `HOST_INT_STATUS after baseline read=0`; derived marker `0x1a5aa5a5`.
- chain1: `MAILBOX1=0x1a5aa5a5` MATCH try 1; post-xdst method `0x15` liveness
  OK try 1; MEMIF handler restore `base=0x001ffd20/a38=0/a3c=0x40` OK.
- Post-chain diagnostics: `HOST_INT_STATUS=0x00010000`,
  `XFER_STATUS=0x10`, `MEM_TARGET=0`, `PFB MMU_FAULT_STATUS=0`,
  **`PFB MMU_FAULT_100e4c=0x833f0000`**, `100e54=0xd7802cc0` (matching
  `ARB_CTX_PTR`). Fault guard then skipped method `0x67` readback and reported
  reboot required; no secondary timeout/wedge occurred in the log.
- **Conclusion:** physical `xdst` with helper config faults identically for
  both usable physical selectors (`syscoh` 2 and `sysncoh` 3), always
  latching `HOST_INT_STATUS` bit16 and fault address = target PA while
  `XFER_STATUS` returns idle. This is selector- and target-independent for the
  tested Window #1 addresses. Physical reads at the same address still work.

### D12 v6 staged — `A3C=0x40` variant + scratch-register logging

- Kept `target_sel=2`; changed `kTargetMemA3c` from `0xc0` to **`0x40`**
  (clears bit7, matching the virtual/context-path A3C format and stock
  method `0x57` hardcoded value). This tests whether A3C bit7 selects a
  read-only/bypass mode or affects store handling.
- Added read-only logging of FECS host scratch registers `+0x409630` and
  `+0x409634` (referenced by stock method `0x57` function `0x6e06`), for
  future evaluation of that stock method.
- Build passed `-Wall -Wextra -Werror`; staged artifact (not pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 163,584 B,
    sha256 `0e38a7cdfa6417f7e0d4f8c19b30e7dd26f3f6a67c9388ccc99cc337bd27f422`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)
- v6 has not been live-tested yet; console must reboot after `tag=3998`.
- Static note for future work: FECS dispatch methods `0x54/0x55/0x56/0x58/0x59`
  write `D[0xe38/e34?]` slots — exact dispatch mapping decoded as
  `0x54->D[0xe34]`, `0x55->D[0xe38]`, `0x56->D[0xe40]`,
  `0x58->D[0xe3c]`, `0x59->D[0xe44]`, and method `0x57` calls function
  `0x6e06`, which does a port1 `xdld` from `(D[0xe38],D[0xe3c])` then a
  port2 `xdst` to `(D[0xe40],D[0xe44])` with `A3C=0x40`, taking the store word
  from FECS host register `+0x409634`; this stock path is a candidate if
  `A3C=0x40`/port2 is required for stores.

### D12 v6 live run (`tag=1a78`, `pid=216`) — A3C bit7 is not the gate

- Fresh boot, `HOST_INT_ENABLE=0x007f0003`, `MEM_BASE=0x001ffd20`,
  `ARB_CTX_PTR=0x300d7e03`, `a3c initial=0x40`, host `+0x409630/0x409634=0`.
- Preflight/gate OK; baseline method `0x67` read (`target_sel=2`) at PA
  `0x833f0000` returned `0x091092b0` ST_OK try 2; hostint after baseline `0`;
  marker `0xacb5c8ea`.
- chain1 (target_sel=2, **A3C=0x40**, store port0, MEM_TARGET=0x80000004):
  ROP trigger OK; MAILBOX1 `0xacb5c8ea` MATCH try 1; liveness OK try 1; MEMIF
  handler restore `0x001ffd20/0/0x40` OK.
- Post-chain: `HOST_INT_STATUS=0x00010000` (bit16), `XFER_STATUS=0x10` idle,
  `MEM_TARGET=0`, `PFB MMU_FAULT_STATUS=0`, and — unlike v4/v5 —
  `PFB MMU_FAULT_100e4c=0xe5b74000` (stale boot value, present before the
  chain too), `100e54=0x00000c00`. The fault guard skipped the readback;
  reboot required; `FECS RESULT: NOT OK`.
- **Conclusion:** A3C `0xc0` vs `0x40` makes no difference — bit7 is ruled out
  as the store gate. The fresh boot's `100e4c` did not latch the target this
  time, so `100e4c` is a last-fault register of unreliable freshness across
  boots; the reliable fault signal remains `HOST_INT_STATUS` bit16. The
  helper-path xdst has now been shown to fault for target_sel 2/3 × A3C
  0x40/0xc0 × both Window #1 targets. The remaining untested helper-path
  variable is the store port (helper = port0; the only stock store, function
  `0x6e06`, uses port2).

### D12 v7 staged — stock store tail, data port2 (`0x6fbb`..`0x6ff2`)

Static decoding done for v7 (all verified in `fecs_app.asm`):

- **IO address mapping:** FECS falcon IO word address ↔ host BAR0 offset is
  `host = I >> 6` (e.g. `I[0x20400]`=MAILBOX4 `+0x409810`,
  `I[0x28100]`=MEM_BASE `+0x409a04`, `I[0x28800]`=MEM_TARGET `+0x409a20`,
  `I[0x28e00]/I[0x28f00]`=`+0xa38/+0xa3c`, `I[0x18c00]/I[0x18d00]`=
  `+0x409630/+0x409634`).
- **Method 0x67 handler `0x36a1`/`0x36f8`:** saves MEMIF (`0x64c` restore
  after), computes `MEM_BASE = MAILBOX4>>8 | (arg<<24)` with hardcoded
  `a3c=0xc0`, and calls helper `0x509` with `target_sel = arg>>30` in `$r14`.
- **Helper `0x509`:** stack args at `[sp+0x18/0x1c/0x20]` = `{mode, op, wait}`
  (`op==1` → `xdld`, else `xdst`; `wait==2` → XFER_STATUS poll); writes
  `MEM_TARGET = 0x8000000{2,3,4}` from `target_sel`, sets `$xdbase=0`,
  `$xtargets=0` (load/store port0), and its epilogue clears `MEM_TARGET` to 0.
- **Addressing model (reads + stock path agree):** the falcon xd request
  address is `($xdbase<<8)+ext_offset` = 0 in both paths; the physical target
  comes from the MEMIF: `MEM_TARGET` aperture + `MEM_BASE<<8`
  (`MEM_BASE=0x833f00` → PA `0x833f0000`). `mpopaddret $rN,imm` = pop
  `rN..r0`, `sp += imm`, ret (verified against the `0x29a2` and `0x6e06`
  prologue pairings, imm == prologue `add sp,-X`).
- **Stock store tail (`0x6fbb`):** `$xtargets=0x2000` (**store port2**),
  `$xdbase=0`, `iowr MAILBOX7(=+0x40981c)=0x2222`, `st D[0x900],r0`,
  `xdst $r9(0) $r1` (ext_offset 0, DMEM `0x900`, size 0 → 4 bytes), `xdwait`,
  `lcall 0x628`, `MAILBOX0=1`, `+0x409864=0x100000`, `mpopaddret r8 0x4`.

v7 changes:

- Chain1/chain2 ROP rebuilt around the stock tail: three store-gadget frames
  (`0xab7`) restore `D[0x27d0]=0x7ebf`, `D[0x27cc]=0xcac`, `D[0x27c8]=0x8b`;
  mpopret-r4 frame loads the target MEMIF triple into r0..r2 and enters
  `0x654`; mpopret-r2 frame (gadget `0x6e04`) loads `r1=0x900`, `r0=source`
  and enters `0x6fbb`; the tail's `mpopaddret r8,0x4` frame restores main
  `r4..r1`, carries the pivot delta in r0, and its pc slot holds `0x283`
  (add sp,r0; ret) → `D[0x27c8]=0x8b` trampoline → main loop `0x7ebf`.
  Footprint `0x2600..0x26a4` (8 bytes above the v6-proven `0x2698`).
- Host pre-writes `MEM_TARGET=0x80000004` before each trigger and restores 0
  after the chain (MEM_TARGET is host-writable; MEM_BASE/+a38/+a3c are not).
- Completion is polled on `MAILBOX0==1` (the tail writes it; summary labels
  renamed `chain1/2_mailbox1` → `chain1/2_mailbox_done`,
  `chain1/2_memif_handler_restore` → `chain1/2_memif_target`).
- The chain deliberately does **not** restore MEMIF: the tail leaves the
  destination triple configured, exactly like stock method 0x57; each
  following method `0x67` readback saves/restores whatever it finds, so the
  dirty triple (`0x00833f00/0/0x40`) persists until reboot and the final
  MEMIF check accepts either the initial or the target triple. Chain2 always
  rewrites the full ROP stack after the marker readback, so the (unbounded)
  method `0x67` handler stack never runs above live frames.
- Added `MAILBOX7 (+0x40981c)` initial readback (the tail writes `0x2222`
  there; not restored).
- Build passed `-Wall -Wextra -Werror`; staged artifact (not pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 163,577 B,
    sha256 `e428c6834430e158ae80d6925b412facf31a01ed3e11f2e6f3528626d348e58d`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)
- v7 has not been live-tested yet; console must reboot after `tag=1a78`.
- Interpretation: if port2 also latches bit16 at the target, every decoded
  store config (helper port0 × target_sel 2/3 × A3C 0x40/0xc0, stock port2
  `A3C=0x40`) has failed and the conclusion is that GA10F FECS MEMIF denies
  untranslated physical external stores while permitting reads in
  Windows #1/#2. If port2 succeeds, method `0x67` readback of `0x833f0000`
  must return the marker and we have a controlled physical write primitive.

### D12 v7 live run (`tag=39c1`, `pid=216`) — stock port2 store also faults

- Fresh boot (`100e4c/100e54 = 0/0`, MAILBOX7=0); preflight/gate OK; baseline
  method `0x67` read (`target_sel=2`) returned `0x00009000` ST_OK; marker
  `0xa5a5ca5a`.
- `MEM_TARGET` host write `0x80000004` + readback OK; full ROP stack written;
  trigger OK.
- **The stock store tail ran end-to-end**: `MAILBOX0=1` completion MATCH
  try 1, post-xdst liveness ping OK try 1, and `MEMIF after stock tail =
  0x00833f00/0/0x40` OK — so `$xtargets=0x2000` (store port2), the
  `st D[0x900]` + `xdst`, `xdwait`, and the `lcall 0x628` CTXCTL-SIGNAL wait
  all completed; the `mpopaddret r8,0x4` pivot returned the main loop
  cleanly. `MEM_TARGET` host-restore to 0 OK.
- Post-chain: **`HOST_INT_STATUS=0x00010000` (bit16) again**, `XFER_STATUS=0x10`
  idle, and `PFB MMU_FAULT_100e4c/100e54 = 0/0` — on this fresh boot no PFB
  fault record was produced at all. Guard skipped the readback; reboot
  required; `FECS RESULT: NOT OK`.
- **Conclusion:** store port2 is not the gate either. Exhausted configs:
  helper port0 × target_sel 2/3 × A3C 0x40/0xc0, stock port2 × A3C=0x40,
  all with `MEM_TARGET` TARGET 3/4 + bit31. In every store run the FECS-side
  `fault_during_ctxsw` bit16 latches while the PFB MMU fault registers stay
  clean (v4/v5's `100e4c` latch was a stale boot artifact) — the rejection is
  inside the FECS MEMIF store path, not a PFB page fault. One aperture
  remains untested for both read and store: `MEM_TARGET=0x80000000`
  (bit31, TARGET=0), the firmware's own `target_sel=1` value.

### D12 v8 staged — final aperture discriminator `MEM_TARGET=0x80000000`

- `kTargetArg` changed `2<<30` → **`1<<30`** (target_sel=1): the baseline
  method `0x67` read and both readbacks use the helper's `r14=1` dispatch,
  which writes `MEM_TARGET=0x80000000` and additionally calls `0x7383` with
  code `0x51` (verified benign: writes `MAILBOX6=0x51` and raises host IRQ
  bit0 via `I[0x30700]`; both restored by the probe cleanup).
- `kMemTargetSyscoh` → `kMemTargetHost = 0x80000000`: the stock-tail store
  runs with the host-written `MEM_TARGET=0x80000000`, same aperture as the
  read. Everything else (chain, guards, logging) unchanged from v7.
- Expected outcomes: if the sel=1 read fails/times out, the aperture is dead
  and the store test is moot; if the read succeeds but the store latches
  bit16, D12 concludes **GA10F FECS MEMIF denies untranslated physical
  external stores in every decoded config while permitting physical reads in
  Windows #1/#2**; if the marker readback matches, we have a controlled
  physical write primitive.
- Build passed `-Wall -Wextra -Werror`; staged artifact (not pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 163,539 B,
    sha256 `dddca0cac02ed38f4d4ec46b99737b38b1ccad37f9676cc7b4cd863731abbf58`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)
- v8 has not been live-tested yet; console must reboot after `tag=39c1`.

### D12 v8 live run (`tag=b3e2`, `pid=216`) — `MEM_TARGET=0x80000000` aperture is dead for reads

- Fresh boot; preflight/gate OK; baseline method `0x67` with `arg=0x40000000`
  (target_sel=1 → helper writes `MEM_TARGET=0x80000000`): **TIMEOUT** —
  `MAILBOX0` never changed in 100 tries, sentinel `0xdeadbeef` untouched.
- Post-timeout state: `CPUCTL=0x40` (awake, not sleeping), `TRACEPC=0x70d7`
  (inside `0x70bd`, the delay routine called from helper `0x509`'s
  MEMIF-ready wait loop), `XFER_STATUS=0x10` idle,
  `MEM_BASE=0x00833f00` (handler had configured it), `MEM_TARGET=0`
  (queued `iowr` may never have drained past the wedged interface — micro
  detail, does not affect the conclusion), `PFB 100e4c/100e54 = 0/0x00000c00`
  stale, no fault. Mailboxes restored; reboot required.
- **Conclusion:** the `TARGET=0+bit31` aperture never reaches MEMIF-ready —
  reads hang forever, so it cannot back a store either. The store test with
  it was skipped by design.

## D12 FINAL CONCLUSION (closed after v4–v8)

GA10F FECS external memory access through the MEMIF (`MEM_TARGET` aperture +
`MEM_BASE<<8`, xd request address 0):

- **Physical external READS work** in Window #1 `0x82000000..0x833fffff` and
  Window #2 `0xd7000000..0xd7ffffff` via `MEM_TARGET = 0x80000003`
  (sysncoh) / `0x80000004` (syscoh) + bit31, on data port0, A3C 0x40/0xc0.
- **Physical external STORES are denied in every decoded config**:
  - helper `0x509` xdst, port0, target_sel 2/3 × A3C 0x40/0xc0 (v4/v5/v6);
  - stock store tail `0x6fbb..0x6ff2`, port2, A3C=0x40 (v7 — the tail itself
    ran perfectly: MAILBOX0 completion, `0x628` wait, clean pivot);
  - `MEM_TARGET=0x80000000` (TARGET=0+bit31) is dead even for reads (v8).
- The rejection is **internal to the FECS MEMIF store path**: it latches
  `HOST_INT_STATUS` bit16 (`fault_during_ctxsw`) every time, while the PFB
  MMU fault registers (`100e4c/100e54`) stay clean on fresh boots — not a
  PFB page fault. v4/v5's `100e4c=<target>` latch was a stale-boot artifact.
- A physical store is therefore not obtainable via FECS DMA on GA10F; any
  RAM-only write path must use other engines (or the CPU itself). FECS
  remains a proven **physical read** primitive for Window #1/#2.

### D12 v9 staged (mode 13) — address-dimension reopen: donor-PA store + FBIF sweep

The D12 conclusion above holds for the carveout window only. v9 reopens the
question on the address dimension, motivated by the persistent WPR asymmetry
present in every run snapshot: `WPR_ALLOW_READ (+0x1fa814)=0x00000cc0` differs
from `WPR_ALLOW_WRITE (+0x1fa818)=0x08000cc0`, and `WPR1_ADDR_LO/HI`
(`0x00800000/0x00807e00`, <<8-decoded `[0x80000000, 0x807E0000)`) does not
even contain the carveout that all five store tests targeted. If the store
gate is address-window-based like the proven read allowlist, writes may be
allowed where reads are not.

- **Mode 13** = mode 12 with the KHNV1 `pin_pa` donor-pinned CPU DRAM page
  (the mode-11 infrastructure) as the store target. Rejects `custom_pa` that
  is not 40-bit/256B-aligned (falls back to the carveout tail).
- Target config: unified `target_sel=3` (`arg = 0xC0000000 | PA[39:32]`,
  helper writes `MEM_TARGET=0x80000003` for reads — the exact D11
  DRAM-sweep read aperture), stock-tail store with host-written
  `MEM_TARGET=0x80000003` and runtime `MEM_BASE = PA>>8` frame.
- Marker derived from the published sentinel (`pin_expected ^ 0xa5a55a5a`),
  **not** from the baseline read: D11 proved FECS reads at Application/System
  DRAM return `0xffffffff` silently, so the baseline is blind there.
- **The authoritative verdict is CPU-side**: the donor re-reads its pinned
  page after the run — marker present = physical store into Application
  DRAM (a real DMA-write primitive); sentinel unchanged = denial is
  address-independent, FECS writes closed for good. The FECS method `0x67`
  readback is kept as a bonus oracle (`0xffffffff` expected; any other value
  means reads see the write).
- Chain2/restore **skipped in donor mode** — the blind baseline must never be
  written back over the marker (writing `0xffffffff` from the blind read
  would destroy the evidence). Gate/D[0x200]/mailbox cleanups unchanged.
- **FBIF sweep added** (read-only): `+0x409600..+0x40968c` step 4, excluding
  the already-logged `+0x409604/0x40960c/0x409614`. This addresses the D9
  open question — host DMATRF is "either gated in Light-Secure mode or
  requires another (possibly protected) config such as `FBIF_CTL` /
  `ALLOW_PHYS_NO_CTX` or a usable `DMATRFBASE1`" — decode offline against
  nouveau/envytools after the log arrives.
- Build passed `-Wall -Wextra -Werror` (full clean rebuild); staged (not
  pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 164,428 B,
    sha256 `ffb4be61f5b1301040731481ca392d644234213899bc236ec31d32200de17fc6`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `45596677551a2dc9c06934815a25095be66c88b6b35686446945a82b8c2c60d1`
    (unchanged)
- v9 has not been live-tested; console must reboot after `tag=b3e2` first.
- Run procedure (as mode 11): nvkernel donor pins a page and publishes
  `{PA, sentinel}`; gpu-cmpt-probe launches nvgpu-probe with
  `fecs_mode=13`; after the run (bit16 will most likely latch again →
  reboot) the donor-side page content is compared against the logged marker.

### D12 v9b live run (`tag=9f16` boot 2) — **the physical store SUCCEEDED end-to-end**

The first D13 attempt (boot 1, `tag=9f16`) still ran the carveout fallback
(the launcher's `set_nvgpu_donor_args` only embedded `pin_pa` for mode 11 —
fixed after), and latched bit16 as always. The second run — **on a boot where
FECS had no bound context — stored cleanly and passed the entire D12
validation**:

- Anomalous (good) initial state: `MEM_BASE=0x00000000`, `a38=0`,
  `a3c=0xc0`, `ARB_CTX_PTR=0`, `CURRENT_CTX=0`, `NEW_CTX=0`,
  `HOST_INT_ENABLE=0x007fffff`, `PFB MMU_FAULT_100e54=0x80000c00`.
  Every previously-failing boot instead had a live context
  (`CURRENT_CTX=0x30326ef1/0x301a7e31/...`, `ARB_CTX_PTR=0x300d7x03`,
  `MEM_BASE=0x001ffd20`, `a3c=0x40`, `HOST_INT_ENABLE=0x007f0003`).
- Full cycle succeeded at PA `0x833f0000` (same config as v4–v7: store
  port2, `A3C=0x40`, host `MEM_TARGET=0x80000003`, `MEM_BASE=0x00833f00`):
  - baseline read `0x00001000` ST_OK; marker `0xa5a54a5a`;
  - chain1: MAILBOX0=1 MATCH, liveness OK, dest MEMIF left configured;
    **post-chain `HOST_INT_STATUS=0x00000000` — no bit16**;
  - readback: **marker `0xa5a54a5a` MATCH** (controlled physical store
    proven);
  - chain2 restore: **old word `0x00001000` MATCH**;
  - gate disable/verify OK, `D[0x200]` restore verified, index reset OK,
    final MEMIF = target triple (accepted), mailboxes/hostint restored,
    status clean;
  - **`FECS RESULT: OK` — no hang, no reboot required.**

**Revised conclusion:** the FECS MEMIF store gate is the **bound-context
state**, not the address/aperture/port/A3C. `fault_during_ctxsw` (bit16) is
literal: while a channel context is bound (CURRENT_CTX≠0,
ARB_CTX_PTR≠0, MEM_BASE=0x001ffd20), the MEMIF store path faults; with **no
context bound** (fresh-boot, pre-channel-bind window), the same store config
works and the full write+restore cycle completes cleanly. The earlier
"GA10F FECS denies physical external stores" conclusion is superseded: FECS
is a controlled physical **write** primitive usable in the no-context state
(and reads remain proven in both states).

Open questions for the next runs:
1. What binds/unbinds the context: nvrm channel setup at boot vs the
   nvkernel donor's launch (the D13 flow launches the nvkernel process first,
   which may trigger channel binding). If the D13 flow always sees a bound
   context, the donor-PA test needs either a very early run or an
   unbind/ctxsw-teardown method (static RE of the FECS main loop's ctxsw
   path).
2. Donor-PA store (Application DRAM, outside the carveout) in the
   no-context state — the still-open address question; the launcher's
   mode-13 args fix is now staged.

### D12 v9c live runs — store is REPEATABLE in the no-context window

A third run (no context, and with the **leftover state from the previous
successful run**: `MEM_BASE=0x00833f00`, `a3c=0x40`, `MAILBOX7=0x2222`
already present at preflight) repeated the full cycle cleanly:

- baseline `0x00001000` ST_OK (try 1), marker `0xa5a54a5a` written,
  readback MATCH, restore readback MATCH, all gates/flags/mailboxes OK,
  **`FECS RESULT: OK`** again, `HOST_INT_STATUS` clean throughout.
- The "chain1 old MEMIF" was already the target triple and the final
  `memif_final_matches_initial=OK` — repeated stores into the dirty-MEMIF
  state work.

**Refined recipe:** the only precondition for a working FECS physical store
is **no bound context** (`CURRENT_CTX=0`, `ARB_CTX_PTR=0`); the MEMIF may
already be dirty from a previous store. The bound-context state (any
`CURRENT_CTX≠0`) deterministically latches `fault_during_ctxsw` bit16.

### D13 live runs (`tag=7a14`, `tag=d801`) — Application-DRAM store executes clean; CPU verdict plumbing fixed

- **`tag=7a14` (context bound, `0x30336e31`):** bit16 latched as the recipe
  predicts; guard skipped the readback; reboot required. The new preflight
  WARNING line fired exactly as designed.
- **`tag=d801` (`NO CONTEXT BOUND`):** the donor-PA store into Application
  DRAM PA `0x00a2a00000` (marker `0xf697e299`, `MEM_TARGET=0x80000003`,
  `MEM_BASE=0x00a2a000`) executed with **`HOST_INT_STATUS=0x00000000` — no
  bit16 fault**. The whole flow completed cleanly (gate disable/verify,
  `D[0x200]` restore, index reset, mailboxes, status clean) — **no reboot
  required**. The FECS method `0x67` readback returned `0xffffffff` (the
  expected blind value): **the read allowlist is context-independent, unlike
  the store gate** — reads stay window-confined in both states.
- The CPU verdict (donor re-read of the pinned page) was computed and named
  by the donor but never reached the SD card: the chunked text-report
  receiver caps at 16 chunks and the D13 flow never fetched the report.
  Fixed by moving the verdict into the relay control block itself
  (`NvKernelRelayControl.post_fecs_page0` / `.post_fecs_state`, reusing the
  reserved fields, layout size unchanged at 80 B): the donor writes
  `state 1=UNCHANGED / 2=MARKER-WRITTEN / 3=CHANGED-OTHER` after its
  ack-wait re-read, and the launcher logs `CPU VERDICT` straight from the
  control block (plus a best-effort report fetch to
  `fecs-pin-nvkernel.txt`).
- Rebuilt clean; staged (not pushed):
  - `kai-local/donors/nvkernel-probe.nso` — 100,763 B,
    sha256 `8e23f9b3e086bb6b2eed68709f4aa32d98ebdde97ba0d92577490f33b4e49e04`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 499,768 B,
    sha256 `28a08621c6328c22137f348252954d647823fb32eb221f0560819c8cc129391a`
  - `kai-local/donors/nvgpu-probe.nso` — unchanged,
    sha256 `4b5e478a06bcd63fdf48554bd560a61d644520883ffc48fa21688dd9f4bcd0d6`
- Interpretation so far: the store path **executes without hardware fault at
  an Application-DRAM address in the no-context state**; whether the marker
  actually lands (write-allowed vs silently dropped) is decided by the
  control-block verdict on the next run. If MARKER-WRITTEN → FECS is a
  GPU-originated arbitrary-DRAM write primitive (reads remain
  window-confined). If UNCHANGED → the write-allow policy is also
  window-confined and the carveout write is the full extent.

### D13 verdict runs (`tag=3c99`/`fde4` pair) — **writes are also window-confined**

Two further D13 runs with the control-block verdict plumbing active (the
`b658` run in between was bound-context `0x303373f1` with
`MEM_BASE=0xc0020800` → bit16 as predicted, reboot taken):

- `pa=0x00a2a00000` and `pa=0x00bc200000`, both `NO CONTEXT BOUND`, both
  full-flow clean (no bit16, `HOST_INT_STATUS` clean end-to-end, no reboot
  needed), both FECS readbacks blind (`0xffffffff`) as expected.
- **CPU verdict both times: `post_fecs_state=1 page0=<sentinel> UNCHANGED —
  no FECS store landed`.**
- Trustworthiness: the store aperture is `MEM_TARGET=0x80000003`
  (SYSRAM **non-snoop**) — writes bypass GPU L2 and go straight to DRAM, and
  the donor's re-read follows a `dcCivac` (clean+invalidate) so it fetches
  from DRAM. A stale-cache false negative is excluded.

**Final FECS DMA permission model (GA10F, retail):**

| Operation | Window #1 (carveout) | Window #2 (ARB) | Application/System DRAM |
|---|---|---|---|
| Read | ✅ any state | ✅ any state | ❌ blind `0xffffffff` |
| Write | ✅ **no-context only** | untested (low priority) | ❌ **silently dropped, no fault** |
| Write w/ bound context | ❌ bit16 `fault_during_ctxsw` | — | presumed ❌ |

The Mariko-style untranslated-GPU-DMA partition boundary applies to **both
directions**; the additional store-specific gate is the bound-context state.
FECS is therefore a fully-characterized **GPU-carveout read+write
primitive**: the 20 MiB window holding nvrm's live GPU state (channel/context
structures, GMMU page tables, pushbuffers, and the FECS/GPCCS ucode DRAM
copies). Escalation continues through patching that state (offline
dump-mining for targets), with the v10 `NEW_CTX=0` unbind making the
no-context window available on demand.

#### D13 launcher + donor support (new menu item `FECS-D13`)

- `gpu-cmpt-probe`: new menu entry **FECS-D13** (`run_fecs_d13`); the D11 pin
  flow was generalized into `run_fecs_pin_flow(fecs_mode)` in
  `probe_fecs_isolation.c` (same 20 s hold, same ack/release), D11 keeps its
  behavior. New `probe_run_nvgpu_donor_fecs13` passes
  `fecs_mode=13 + pin_pa + sentinel` to the NSO args.
- `nvkernel-probe` (CPU verdict): after the launcher acks (i.e. after the
  nvgpu-probe run and its report fetch), the donor `dcCivac`s the pinned
  line, re-reads `page0` from DRAM, derives the expected marker with the same
  rule as nvgpu-probe (`sentinel ^ 0xa5a55a5a`, zero/no-op fallback
  `0x5a5aa5a5`), and names the verdict in its text report:
  `post-fecs page0=... MARKER-WRITTEN (FECS DMA store hit CPU DRAM)` /
  `UNCHANGED (no FECS store landed)` / `CHANGED-OTHER`. Before the FECS run
  the line is left invalidated by the pin-time `dcCivac`, so DMA writes to
  DRAM are visible to this read.
- Rebuilt clean; staged (not pushed):
  - `kai-local/donors/nvgpu-probe.nso` — 164,428 B,
    sha256 `ffb4be61f5b1301040731481ca392d644234213899bc236ec31d32200de17fc6`
  - `kai-local/donors/nvkernel-probe.nso` — 100,737 B,
    sha256 `5bdc384ccb3208ff296de6b1bef76dd9c1819dd5d769757f4d4574e00fc47a04`
  - `kai-local/programs/gpu-cmpt-probe.nro` — 495,672 B,
    sha256 `3bdbf217205f68a286b6760b3f907f5aa5cb567cc3381bb8ee2b68d3af50118e`

## Modes 29/30 — MEM_TARGET=0 load hijack (WPR1 dump attempt, 2026-12-26)

**Why:** method `0x67` always calls helper `0x509` with mode word `D[sp]=1`. That path
writes the bit31 physical override (`0x8000000{0,2,3,4}`) to MEM_TARGET. The override
path is the one that hard-froze the console on WPR1 reads. FECS's own boot load
(`DMATRFBASE=0x00800000 FBOFFS=0x3f700`, PA `0x8003f700` inside WPR1) used
MEM_TARGET=0 with no bound context. No test had driven the helper in that mode.

**Chain:** D12 frames 1–4 (restore slots, then 0x654 writes the target MEMIF
triple). Then frame5L (`mpopret r2`, then 0x602) and frame6L (`mpopret r4`, then
**`0x36f8`**). `0x36f8` is the 0x67 handler right after its own `D[sp]=1, D[sp+4]=1`
stores, so the chain supplies:

| Word | Value |
|---|---|
| `S=0x268c` | mode word (0 → MEM_TARGET=0 + 0x7383 report 0x52; 2 → MEM_TARGET=1) |
| `S+4` | 1 (xdld) |
| `S+8` | 2 (xdwait) |

The handler tail sends `D[0x900]` to MAILBOX1, restores MEMIF from r3/r2/r1
(the old triple, from frame6L), writes MAILBOX0=1, then `add sp 0xc; mpopret r4`.
The epilogue at `0x2698` restores main r4..r1, and `r0=0x118` pivots through
`0x283` to `0x27c8`, then `0x8b`, then `0x7ebf`.

The mode-0 report blocks in `0x7383` until the host clears HOST_INT_STATUS bit0.
The host polls and acks it, then restores MAILBOX6. `D[0x900]` is seeded by a
stock 0x67 read first, because method 0x2f cannot reach it (its index base is
`0xe48`). That separates "no transfer" from a real load.

**Modes:**
- **29:** control only. It needs no bound context (the D15 two-phase unbind is
  built in; the first run may only unbind). It reads carveout `0x82000184`
  (`0xe17cb072`) with three variants: mode0/A3C `0xc0`, mode0/A3C `0x40`, and
  mode2/A3C `0xc0`.
- **30:** the control first. Only if a variant matches does it read 16 words from
  `0x8003f700` through that variant. It never uses mode word 1.

**Risk:** a WPR1 read may still hard-freeze the console (hold power to reboot).
Results arrive through erpt at the end of the run, so a freeze loses that run's
log.

**Result (2026-12-26, tags 1c85 → 9401, same boot):**
- **1c85:** the unbind worked (CURRENT_CTX `0x303480f1` → 0). DEFERRED, as designed.
- **9401:** no context and gate open. The control reference read through the bit31
  path returned `0xe17cb072`, and the seed read `0x089c5d6f`. Then **variant
  mode0/A3C `0xc0` wedged FECS:**
  - one host-IRQ handshake was acked, with MAILBOX6=`0x5f`. That value was left
    over from the trigger's method-`0x2e` error path (the same `0x5f` as FECS-D5/D6).
    `0x7383` writes MAILBOX6 only when it is 0, so this was the real `0x52`
    handshake and FECS got past it.
  - MAILBOX1 never changed
  - TRACEPC=`0x70cf`, inside `0x70bd`, the yield routine the helper's DMA wait
    loops call
  - XFER_STATUS=`0x01000012` (was `0x10`)
  - HOST_INT_STATUS=`0x00010000` (bit16 fault_during_ctxsw)
  - **PFB `0x100e4c` changed from `0xc0a45002` to `0x82000000`**, the exact
    `MEM_BASE<<8` of the target; `0x100e54` became `0xd7602cc0`
  - The console stayed up, but FECS was hung; reboot needed.
- **Reading:** MEM_TARGET without bit31 is the *virtual* (context page table)
  aperture. With no context bound, the request faults in HUBMMU and the falcon
  DMA never retires. The boot-time `0x8003f700` load was therefore not a MEMIF
  load; it was the falcon DMATRF path, which D9/D28 showed retires without
  transferring for us. With a context bound, a non-bit31 load reads channel GPU
  VA, and the GPU page tables would not map WPR1. Remapping would not bypass the
  PFB WPR level check either (`WPR_ALLOW_READ=0xcc0`).
- **Verdict:** the FECS MEMIF route to WPR1 is closed. D30 refuses on its own
  (no control variant matched). Variants 2 and 3 were never reached; mode2
  (MEM_TARGET=1, also no bit31) is expected to fault the same way.
