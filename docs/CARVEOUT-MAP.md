# GA10F GPU carveout map (Window #1) — first-pass dump mining

Source: `Load-inator/audit/gpu_carveout_082000000_083400000.bin`
(20 MiB, PA `0x082000000..0x083400000`, dumped 2026-12-22 via the nvkernel
donor; a snapshot of one boot — live structures move, the map below is that
boot's layout).

Purpose: pick patch targets for the proven FECS carveout write primitive.
All offsets below are absolute PAs.

## Region map

| PA range | size | content |
|---|---|---|
| `0x082000000..0x082001000` | 4 KiB | small manifest/config words (`0x0d`, `0x00010000`, counters, `0x0000f102`-style ids), then zeros |
| `0x082001000..0x082027000` | **152 KiB** | **high-entropy block** — no strings, no visible structure; encrypted/compressed secure workspace (WPR-class?) or GSP-RM encrypted state. Not parseable without the key/codec. |
| `0x082030000` | 0x4500 | **GPCCS falcon ucode**: LSB header (`gpccs_lsb_hdr.bin` matches exactly at `0x082030000`), app code at `0x082030100` (17,408 B), DMEM image at `0x082034500` (4,096 B) |
| `0x082036000` | 0x8100 | **FECS falcon ucode**: LSB header at `0x082036000`, app code at `0x082036100` (32,768 B — the exact image `re/fecs_app.asm` was disassembled from), DMEM image at `0x08203e100` (5,632 B) |
| `0x08204aa00` | 0x480 | small structure with GMMU-style packed 64-bit entries (`0x0000000200000000`, `0x0000800020000200`, …) |
| `0x083090000` | — | **NVRM descriptor**: `4d 52 56 4e` ("NVRM" LE), `0x000100b8`, pointer `0x00083091000`, size `0x2000` (pointed area zero in this snapshot) |
| `0x0830cf180..0x0833c41c0` | ~17 objects | **page-aligned per-object structures** (0x440-0x480 B each, spacing 0x5-0x33 KiB): packed 64-bit GMMU-PDE-like entries (`0x1000000080000010`, `0x0000002000000008`, `0x9000000000000000`, …). Two sampled objects are 877/1152 bytes identical → same structure type, per-channel/per-object instance. Strongest candidates for **channel PDB / page-table structures**. |
| everything else | — | zeros (free carveout space) |

## Patch-target assessment (for the FECS write primitive)

1. **Falcon ucode images** (`0x082030000` GPCCS, `0x082036000` FECS): the
   ACR-loaded signed images. A patch here only executes if a reload path
   runs (falcon reset / engine re-init / GSP reload) — the reload trigger is
   the open question. Patching the running FECS's *own* IMEM is a separate
   path (host PL0 IMEM writes are PLM-blocked; a FECS-side IMEM write via
   ROP is theoretically possible but the falcon can't DMA to its own IMEM
   while running).
2. **The ~17 page-table-like objects** (`0x830cf180+`): if these are channel
   PDBs/PDEs, editing one entry with the store chain re-routes a GPU VA to
   an arbitrary PA through nvrm's *legitimate* GMMU path — the cleanest
   route to full-DRAM GPU DMA (bypasses the FECS window confinement
   entirely). Requires identifying which object belongs to a channel we can
   drive (needs live-offset correlation: re-dump while a known allocation is
   active and diff).
3. **The high-entropy 152 KiB block** (`0x082001000`): unreadable without
   knowing the codec; ignore until the structures around it are mapped.
4. **NVRM descriptor chain** (`0x083090000`): header points to a 0x2000
   region; re-dump with GPU activity to see it populated.

## Method notes

- The dump is from a *different* boot than the FECS runs; absolute structure
  addresses shift per boot. For a targeted patch the flow must be:
  re-dump → locate target in *that* boot → store within the same boot.
- The FECS store is one 4-byte word per chain execution (ext_offset 0,
  size 0); larger patches need repeated chains or a size>0 xdst variant
  (`SRC2>>16` size field — the stock tail hardcodes size 0; a custom
  ROP-built xdst with size N is possible with the same gadgets).
- GPCCS disassembly exists at `kaihen/re/gpccs_app.asm` for the second
  falcon's RE.

## Second dump comparison (2026-12-24 late dump, `stuff/` — same 20 MiB region,
captured after the FECS sessions in one session)

- **Ucode images are byte-identical across boots and at fixed PAs**
  (`0x082030000` GPCCS, `0x082036000` FECS; 0/61,440 byte diffs in the ucode
  area). The most stable patch targets.
- **The live region only fills with GPU activity**: the early-boot dump had
  ~17 small objects; this dump (captured after FECS sessions) has ~3 MB of
  dense data from `0x083050000` to the carveout end, plus new regions at
  `0x82040c00` and `0x82043000..0x82050000` (covering the nvkernel pool
  start). 95% nonzero qwords but **entropy only 4.43 bits/byte** →
  structured/compressed data, not clean tables.
- The per-object structures persist at fixed PAs (`0x830cf180` etc.) with
  **live-mutating contents** (old `0x30` → new `0x4100xxxx` at +0). The
  earlier "GMMU PDE" reading is downgraded: the packed-entry patterns also
  appear at *unaligned* offsets (`0x1000000080000010` at 4 unaligned sites),
  so the region is likely bit-packed/compressed context data. Patching there
  requires decoding the format first; the ucode images remain the primary
  targets.
- NVRM descriptor at `0x083090000` ("NVRM" LE, ptr `0x83091000`, size
  `0x2000`) is present in both dumps — a stable boot-invariant structure.

## Stability check (2026-12-26)

Two NVKERNEL dumps from the same boot, taken before and after launching a
different game (`kai-local/audit/carveout-A.bin` and `carveout-B.bin`), are
**byte-identical** (SHA-256 `3f825b810586cb6b…`). Each run rewrites the dump file
(`fopen "wb"` in `probe_nvkernel.c`).

Against the Dec 22 and Dec 24 boots, 956 pages differ, all between
`0x82040000` and `0x83400000`. The 152 KiB entropy block at `0x82001000` and the
GPCCS/FECS ucode images match in every dump.

Reading:
- The carveout holds per-boot RM/ACR-global state, not per-application
  allocations.
- The page-table-like objects at `0x0830cf180+` don't change when a game starts,
  so they are not the running game's channel PDBs. They are probably RM-internal
  or system channels created at boot.
- The entropy block is a fixed encrypted image, identical across boots.
