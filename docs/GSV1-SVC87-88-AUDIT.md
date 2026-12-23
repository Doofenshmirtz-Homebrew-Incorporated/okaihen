# GSV1 Private `SVC 0x87` / `SVC 0x88` Static Audit

Source: `Documentation/SystemDump/gsv1__85ea920c7df54ee5c019f530193ee764/exefs/main`
(`sha256 07de179da311c1c3c82f258afbd16acc7ea87d88611edc91d18318ba98675f5f`, NSO
decompressed module-relative image `0x29c4c0` B, no live execution).

## 1. Binary occurrence

Raw AArch64 instruction scan of the decompressed image:

- `svc #0x87` (`0xd40010e1`) appears exactly once at `0x3b0` (`ret` at `0x3b4`).
- `svc #0x88` (`0xd4001101`) appears exactly once at `0x3b8` (`ret` at `0x3bc`).
- `gsv3` / `gsv4` / `gsvm` contain zero `svc #0x87` / `svc #0x88` instructions
  (they still contain the shared `svc #0x90/#0x91` wrappers at `0x398/0x3a0`).
  This matches the prior SystemDump NPDM scan: gsv1 is the sole KAC holder.

## 2. Wrappers and exact kernel ABI

| Wrapper | Calls | Kernel arguments | Return handling |
|---|---|---|---|
| `0xc9570` | `mov x1,x2; bl 0x3b0` | `x0 = VA`, `x1 = size` (original `x2`) | `0xce01 -> 0x1203`; `0xd001 -> 0x1003`; `0xd401 -> 0x3ec03`; any other nonzero -> panic (`0x4780` + `udf 0x8006`) |
| `0xc95f0` | `mov x1,x2; bl 0x3b8` | `x0 = VA`, `x1 = size` (original `x2`) | **any** nonzero kernel return -> panic (`0x4780` + `udf 0x8006`); no error mapping |

Only two source-level arguments matter to the SVC: `(x0=VA, x1=size)`; the caller
passes `x1=0, x2=size` and the wrapper moves `x2` into `x1`. Error comparison is
on the low 22 bits (`and w8, w0, #0x3fffff`). The SVC 0x87 wrapper does **not**
map `0x10801` (the SVC 0x90 wrapper at `0xd3ce0` does map `0x10801 -> 0x1003`).

The SVC 0x90/0x91 wrappers at `0xd3ce0`/`0xd3d80` are structurally identical and
share the same `(VA,size)` ABI and `0xce01/0xd001/0xd401` mapping.

## 3. SVC 0x87 caller — secure/protected buffer allocator `0xc92c0`

Single call site: `0x35950` calls `0xc92c0(out_ptr, size)`; no other direct
callers or pointer references were found.

`0xc92c0` behavior:

1. Size gate:
   - `size < 0x1000` -> immediate failure `0x3f403`.
   - `0x1000 <= size < 0x10000` -> allocate with alignment `0x1000`.
   - `0x10000 <= size < 0x200000` -> try alignment `0x10000`, then `0x1000`.
   - `size >= 0x200000` -> try alignment `0x200000`, `0x10000`, then `0x1000`.
2. Allocation from gsv1's singleton pool object at `0xc57988` via `0x19160`
   (returns a VA range/object or NULL).
3. Calls SVC 0x87 through CFI veneer `0x11bc` (`adr x25,#0x11bc`, validated by
   `0xa4a50`) with `(VA, size)`.
4. If wrapper returns `0x3ec03` (kernel `0xd401`), retries the whole
   pool-allocate + SVC 0x87 sequence up to `0x40` times; other wrapper errors
   are returned directly.
5. On SVC 0x87 success, probes two adjacent `0x4000` ranges at `VA-0x4000` and
   `VA+size` through the pool singleton's vtable (`[0xc57988]` -> method 0).
   If either probe fails (bit 0 == 0), calls SVC 0x88 through CFI veneer
   `0x17f8` to unmap the just-mapped range, clears the returned pointer, and
   returns success with NULL.
6. On success, caller `0x35950` records an object: `+0 type=1`, `+8 base VA`,
   `+0x10 size`, `+0x18 release callback` = `0x42f20` (stored through veneer
   `0x13d0`), `+0x20` owner/refcounted object.

The sibling SVC 0x90 allocator (function around `0xd3a..`) has the same shape
and returns `0x1803` on pool exhaustion; the SVC 0x87 path returns `0x3f403`.
This is consistent with a protected/secure counterpart to the insecure physical
memory mapping pair: strings in gsv1 include `video_decoder.*.secure`,
`/dev/nvhost-tsec`, and `/dev/nvmap-tsec`.

## 4. SVC 0x88 callers — release `0x42f20` and rollback

- **Rollback inside `0xc92c0`:** calls SVC 0x88 via veneer `0x17f8` on the
  adjacent-range checks failure path (section 3 step 5).
- **Release `0x42f20`** (object callback at `+0x18`, also a dispatch-table stub
  at `0x13d0`):
  - Requires `[x0] == 1` (`type=1`), reads `base=[x0+8]`, `size=[x0+0x10]`.
  - Walks `[base, base+size)` with `svcQueryMemory` (`0xe8` wrapper of SVC
    `0x06`, `x0=MemoryInfo`, `x1=pageinfo`).
  - Reads `MemoryInfo.device_refcount` at `+0x20` (GA10F `MemoryInfo` layout:
    `addr+0, size+8, type+0x10, attr+0x14, perm+0x18, ipc_refcount+0x1c,
    device_refcount+0x20, padding+0x24`). While any covered page has
    `device_refcount != 0`, sleeps `0x186a0` ns (100 µs) via SVC `0x0b` and
    re-queries, with a separate coarse `cntpct_el0` throttle path.
  - Once all `device_refcount`s drain to 0, calls `svc #0x88` directly at
    `0x43058` with `(base, size)`.
  - `svcQueryMemory` failure or any nonzero SVC 0x88 return immediately panics
    (`0x43144` / `0x4314c`: `0x4780` + `udf 0x8006`).
  - Then releases the object/owner references and returns.

This wait-before-unmap behavior indicates the mapped pages are expected to be
device-referenced (TSEC/codec/SMMU clients) before unmap, and gsv1 treats unmap
failure as a fatal invariant violation.

## 5. Donor audit (read-only static)

- **KAC requirement:** calling `svc #0x87` / `svc #0x88` requires gsv1's signed
  policy (`program_id 0400000000000081`). It is not reachable from
  `nvservices`/`nvkernel` KAC donors.
- **Donor launch feasibility:** `HenHomebrewCommand_LaunchDonorProgram` can
  launch a payload under `program_id 0x0400000000000081` using the stock
  built-in-system signed policy, same mechanism as `nvgpu-probe` (nvservices)
  and `nvkernel-probe` (nvkernel).
- **Report transport constraint:** gsv1 NPDM `service_access` does **not**
  include `erpt:c` or `fs:*`; it includes `fatal:u`, `srepo:u`, `set:sys`,
  `gsv:sv`, `gpuk:gsv`, `host1x`, `nvdrv:s`, `nvdrv:v`, `cam:u`, `psc:m`,
  `vi2:v`, `lm`. Thus the `erpt:c` attachment relay used by `nvgpu-probe`
  cannot be reused directly; a gsv1 donor report needs `srepo:u` (like
  `nvkernel-probe`) or another allowed relay.
- **Suggested minimal gsv1 donor probe (not built / not run):**
  1. Preflight KAC identity + policy (`svcGetInfo` ProgramId, SVC 0x87/0x88
     raw calls with invalid arguments first: e.g., `(0,0)` and `(0,0x800)`),
     expecting kernel error results (`0xce01/0xd001/0xd401` class) without
     mutating state.
  2. Only after observing successful error-path KAC acceptance, test
     `svc #0x87` on a controlled 0x4000-aligned, 0x4000-byte heap/alias
     mapping; if it returns 0, record post-state via `svcQueryMemory`
     (`type/attr/perm/device_refcount`), immediately call `svc #0x88(va,size)`,
     then verify the mapping state is restored and exit.
  3. Do **not** invoke `svc #0x87` on pages still referenced by a live device;
     release `0x42f20`'s device_refcount wait means unmap can hang otherwise.
  4. Everything stays in RAM; zero NAND writes.

## 5b. Built gsv1 KAC-donor probe (`gsv1-probe.nso`, staged, not run)

- Source: `kaihen/programs/donors/gsv1-probe/source/main.cpp` (static 64 KiB
  BSS heap, `SrepoTextRelay` over `srepo:u` cmd 13005, tag prefix `KHG1`).
- Launcher: `gpu-cmpt-probe` menu **GSV1** (`probe_gsv1_donor.c`,
  `PID_GSV1=0400000000000081`, `/kaihen/bin/donors/gsv1-probe.nso`), output
  `sdmc:/kaihen/logs/gsv1-probe.txt`.
- Probe behavior:
  - Reports PID/program id and relay slot count.
  - Raw `svc #0x87` / `svc #0x88` invalid-arg calls: `(0,0)`, `(0,0x1000)`,
    `(0x1000,0x1000)`, `(0x1001,0x1000)` for 0x87; `(0,0)`, `(0,0x1000)`,
    `(0x1000,0x1000)` for 0x88; records exact raw Result values (no state
    changes expected).
  - One controlled test on a dedicated `alignas(0x4000)` 0x4000-byte BSS page:
    logs `MemoryInfo` before, calls raw `svc #0x87(page,0x4000)`, logs
    `MemoryInfo` after (type/attr/perm/ipc_refcount/device_refcount), and if
    the call succeeded immediately calls raw `svc #0x88(page,0x4000)` and logs
    final `MemoryInfo`. Never touches NAND or MMIO; exits after reporting.
- Staged artifact: `kai-local/donors/gsv1-probe.nso` — 88,138 B,
  sha256 `6fbd23cc0a3f11bc65728d053af6c017017281e8ecf55a8eefbc34cc919eb4ed`.

## 5c. First live gsv1-probe run (pid=215, tag=fc87) + fixed build

- **Raw SVC 0x87 / 0x88 are present and KAC-authorized under gsv1 policy**
  (no permission error/panic). KAS result decode (Module_Kernel low 22 bits):
  - `svc87(0,0)` -> `0xca01` = `InvalidSize`
  - `svc87(0,0x1000)` / `svc87(0x1000,0x1000)` -> `0xdc01` = `InvalidMemoryRange`
  - `svc87(0x1001,0x1000)` -> `0xcc01` = `InvalidAddress` (alignment)
  - `svc88(0,0)` -> `0xca01`; `svc88(0,0x1000)` / `svc88(0x1000,0x1000)` -> `0xdc01`
- **Controlled BSS page test:** page at `0x5901a38000` (`0x4000` BSS inside
  `0x4000`-aligned region; `MemoryInfo type=4 CodeMutable attr=0 perm=3 ipc=0
  dev=0`) -> `rawSvc87(page, 0x4000)` returned **`0xd401` = `InvalidMemoryState`**.
  `MemoryInfo` was unchanged before/after. So SVC 0x87 rejects ordinary
  CodeMutable BSS; gsv1's own allocator must supply a special memory state/pool
  before calling it.
- Cleaner run (`pid=228`, tag `f83b`): logging fixed (labels/va/size correct).
  - Raw invalid probes confirm: `svc87(0,0)=0xca01` (`InvalidSize`);
    `svc87(0,0x1000)`/`svc87(0x1000,0x1000)=0xdc01` (`InvalidMemoryRange`);
    `svc87(0x1001,0x1000)=0xcc01` (`InvalidAddress`); `svc88` same pattern.
  - BSS page `0x17caa38000` (`type=4 CodeMutable`, attr=0, perm=3):
    `rawSvc87(page,0x4000)=0xd401` (`InvalidMemoryState`), unchanged.
  - `svc80(page,0x4000,0x20,0x20)` succeeded (`attr 0->0x20`), but
    `rawSvc87(page,0x4000)` still returned **`0xd401`** (`InvalidMemoryState`);
    `svc80(clear 0x20)` restored attr to 0. So `attr 0x20` is not sufficient;
    SVC 0x87 requires a different memory state (likely an unmapped/reserved VA
    range in the ASLR region, analogous to SVC 0x90).
  - Heap test still skipped: `svcSetHeapSize(0x20000)=0xca01` (`InvalidSize`).
- Next added test: find a >=0x4000 aligned **unmapped VA gap in the ASLR region**
  via `svcGetInfo(InfoType_AslrRegionAddress/Size)` + `svcQueryMemory(type=0)`,
  then `rawSvc87(va,0x4000)` -> `MemoryInfo` -> `rawSvc88` if success ->
  `MemoryInfo`.
- Run `pid=234`, tag `6a16` (with ASLR test):
  - BSS and BSS+attr0x20 still both `0xd401` (`InvalidMemoryState`); attr clear OK.
  - `svcSetHeapSize(0x20000)=0xca01` (`InvalidSize`) as before.
  - ASLR scan reported "no >=0x4000 unmapped aligned gap found" — needs
    diagnostics; updated scanner to mirror `track_audit.cpp::findFreeAligned`
    (clamp `rs=max(mi.addr,cur)`, `re=min(mi.addr+mi.size,end)`, align to
    0x4000, up to 16384 segments) and log the first 16 segments plus
    `unmapped_seen`/`max_unmapped`.
  - ASLR-region test (`pid=240`, tag `68a0`): `AslrRegionAddress/Size =
  0x08000000/0x7ff8000000`. `svcQueryMemory` at the start of the region returns
  `addr=0, size=0x4998815000, type=0 (Unmapped)` (a zero `addr` for an unmapped
  span; `findFreeAligned` clamping selects `0x08000000`). `rawSvc87(0x08000000,
  0x4000)` returned **`0x10801`** (Kernel Module 1, descriptor 132 =
  `OutOfResource`); `MemoryInfo` remained `type=0 Unmapped` before/after. No
  mapping was created and no SVC 0x88 cleanup was needed.
- **Conclusion:**
  - SVC 0x87 requires an unmapped ASLR-region VA range; mapped BSS/CodeMutable
    (even with attr `0x20`) returns `InvalidMemoryState` (`0xd401`).
  - With a valid unmapped ASLR range, kernel accepts the call and attempts the
    protected allocation, returning `0x10801` when no protected resource/pool
    page is available in this process context; it does not take a physical
    address argument.
  - This matches the static reading: caller supplies only `(VA,size)`, gsv1's
    software pool selects ASLR VA ranges, and the kernel owns the protected
    backing. Not an arbitrary physical-mapping primitive.
  - Note: gsv1's SVC 0x87 wrapper `0xc9570` does not map `0x10801` (unlike the
    SVC 0x90 wrapper `0xd3ce0`, which maps it to `0x1003`), so gsv1 would treat
    this result as fatal in its own flow.

## 5d. Current staged gsv1-probe

- `kai-local/donors/gsv1-probe.nso` — 89,942 B, sha256
  `0228f2223e9dbbe6b3cd08a9d709d79a83f63d4fe75691f33711a3b568b68648`
  (diagnostic ASLR scanner; live-tested by `pid=240`).
- Updated staged `kai-local/donors/gsv1-probe.nso` — 89,488 B,
  sha256 `05f167a61c4f22308c0e15fbea4938cb52a74a1e76a74c126d4c4f18da920a26`.

## 6. Open questions

- Exact kernel semantics of SVC 0x87 vs 0x90 (what memory pool/attributes are
  applied; whether SVC 0x87 allocates protected/secure pages or only changes
  memory accounting) requires a live gsv1-KAC donor probe or kernel EL1
  disassembly (not present in SystemDump).
- The purpose/owner of the two 0x4000 adjacency probes in `0xc92c0` is not
  resolved from static code; they use the gsv1 pool singleton vtable.
