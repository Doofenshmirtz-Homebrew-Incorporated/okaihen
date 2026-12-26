# GMMU v2 offline stitch of newnew/ — pwgen cubin #2 tail verdict (2026-12-25)

> **Corrected 2026-12-25:** the targeted `0xdc5b` read will probably fail, and the ELF at `0xdef4a5e0` is a real cubin. See section 8 of `HANDOFF-WPR1-CAMPAIGN-2026-12-25-GEMINI-CORRECTIONS.md`.

Task: *offline GMMU v2 page-table stitch of `Load-inator/audit/stuff/new/newnew/` to
recover the rest of pwgen cubin #2 without touching the console* (GEMINI-CORRECTIONS
immediate-actionable #3). Verdict: the walk is built, validated, and complete for the
captured set; the remaining 0x4b0 bytes of cubin #2 were **never read by any sweep**
and are provably absent from all captured data — they need one targeted console read
to recover for real. Details and the four-way proof below.

## Data set

- 3,433 segments from 95 dumps: `new/newnew` (46 runs, pass 1), `new/newnew/newdump`
  (46 runs, pass 2), `new` (3 runs). Pass 1 vs pass 2 are byte-identical per block.
- Merged pool: **1,652 unique 64 KiB blocks** (102 MiB of captured words), zero
  conflicts after first-write-wins (re-dumps agree).
- Block `0xdc5b` — which holds the cubin #2 tail — is present in **none** of the 95
  dumps. (Closes the "D20C 4-run deterministic fetch loss" thread: nothing was lost;
  the dense cursor simply never selected that block in any run.)

## GA10F GMMU v2 walk (validated)

Entry decode (verified against known regions):

- pointer field = `((e >> 8) & 0xFFFFFFFFFF) << 12` (PA, 4K granular; bits 8..47)
- flags = `e & 0xff` (dir-to-4K-table `0x0e`, leaf RW `0x07`, leaf `0x0f`, leaf `0x4f`)
- kind = `e >> 56` (`0x06` on all pwgen/SASS leaves)

Levels (per `Documentation/ns2research/HANDOVER-NVKERNEL-PAGETABLE.md`, confirmed):
PD0 4 @47, PD1 512 @38, PD2 512 @29, PD3 256 dual pairs @21 (even=big 64K, odd=small 4K),
leaf 512×4K or 32×64K.

Roots found (upward closure from 302 dense leaf tables): `0x00de801000`,
`0x00de802000` (the big-page tree, 174 × 2 MiB leaves), `0x00de811000`,
`0x00f0756000`, `0x00fd967000`. Top-down walk yields 132k mapped 4K pages across the
three compute ASes with **0 uncaptured directory refs**.

Anchor cross-check (VA → IOVA):

- 28 MiB RO constant table `0x0060000000` — mapped in all three ASes (e.g. VA
  `0x00a000000000` / `0x00c000000000`).
- RGBA framebuffers `0x00f0000000..` — mapped (VA `0x0059c8010000`, `0x00c800000000`, …).
- SASS page `0x00deb71000` — VA `0x007e63971000` in AS `0x00de811000` (leaf
  `0x00de835000`, kind `0x06`).
- Carveout `0x082000000` — not GMMU-mapped (expected: CPU/SMMU-only carveout).

Tooling: `re/gmmu_walk.py` (prior session) reproduces these roots;
`re/decode_gpupool.py` decodes segments. The corrected PA decode above fixes the
earlier `((hi&0xff)<<36)` composition, which mis-decoded kind≠0 entries.

## pwgen cubin #2 = ResizeVectorizedH2x4BilinearKernel

Image (module ELF) at IOVA `0x00dc5ae800`, ELF header **real and captured**:
`e_type=2, e_machine=0xbe (EM_CUDA), e_flags=0x580558, e_phoff=0x1d50, e_shoff=0x1990,
phnum=4, shnum=15, shstrndx=1` → total size 0x1e30 (real header fields, not derived).

Real vs reconstructed bytes in `decoded/cubin-0xdc5a-stitched.cubin` (0x1e30):

| range | content | source |
|---|---|---|
| `[0x0000..0x1800)` | ELF hdr, .shstrtab, .strtab, .symtab, .debug_frame, .nv.info(+K), .nv.callgraph, .nv.rel.action, .rel.*, .nv.constant4/0, .text[0..0xa80) | **captured** (block `0xdc5a`) |
| `[0x1800..0x1980)` | .text tail (0x180 B) | **real** — code-segment staging upload at `0xdfff+0xc200` |
| `[0x1980..0x198f)` | .nv.global.init (15 B) | **inferred** (copied from cubin #1) |
| `[0x1990..0x1d50)` | 15 section headers | **derived** (offsets/sizes from captured content, flags/link/align from cubin #1's real table) |
| `[0x1d50..0x1e30)` | 4 program headers | **derived** (same) |

`re/stitch_cubin2.py` run on `new/newnew` reproduces the artifact **byte-identically**;
`nvdisasm -c` exits 0 and yields valid SASS with clean `EXIT` flow.

## Why the remaining 0x4b0 bytes are not recoverable offline (four-way proof)

They live at IOVA `[0xdc5b0000..0xdc5b0630)` (block `0xdc5b`):

1. **Never captured.** Block `0xdc5b` is absent from all 95 dumps (both passes).
2. **No alternate path via page tables.** No captured PTE in any of the five walked
   trees maps `[0xdc5a1000..0xdc5b1000)`. The last captured mapping is VA
   `0x7e645a0000` → `0xdc5a0000` (leaf `0x00de84b000` idx 416, kind 0x06); entries
   417+ are zero in the captured leaf, and the image's own mapping leaf was never
   captured. Gemini's "virtually contiguous ⇒ tail recoverable from other PFNs"
   hypothesis is disproved for this image: the captured `[0x0000..0x1800)` is
   IOVA-contiguous and coherent, so the tail is IOVA-contiguous too — exactly in the
   uncaptured block.
3. **No second copy of the image.** ELF-magic scan over all 1,652 blocks finds only
   the two real images (`0xdc10b800`, `0xdc5ae800`) and one false positive
   (`0xdef4a5e0`, EI_OSABI=0x41 = garbage). Content-window searches for .nv.info/
   .text/strtab windows find no other copy; the four extra .text hits are staging
   copies of the code segment only.
4. **The loader never stages the data segment.** Decisive experiment on *complete*
   cubin #1: its staging buffer at `0xdfe4+0x710c` contains exactly image
   `[0x90c..0x1180)` — the code segment (ph[1]), ending at `.text` end — and the
   known real `global.init` bytes (`08 00 00 00 04 00 00 00 80 00 00 00 80 ff 7f`)
   have **no** uploaded copy anywhere in captured memory. Same shape confirmed for
   cubin #2's staging buffer at `0xdfff+0xbf5c` (image `[0xadc..0x1980)`, zeros
   after). A data-segment (15 B R+W, ph[2]) upload buffer is nowhere in the pool.

## Run result 2026-12-25 22:30 — block 0xdc5b is UNMAPPED in the SMMU

`CUBIN-TAIL` ran cleanly (`gpupool-full-15c6.bin`, one full segment, no hang):
**all 16,384 words = 0xffffffff** — the documented unmapped-IOVA signature
("unmapped IOVAs return 0xffffffff with PFB_MMU_FAULT_STATUS = 0").

This reframes the "fetch loss" completely: the loader's staging nvmap for the
cubin image **ends exactly at 0xdc5b0000** — the staged copy is precisely the
first 0x1800 bytes of the image, filling the mapped region to its end. The tail
bytes were never staged into GPU-visible memory. Blocks `0xdc59..0xdc5a` are
TensorRT/pwgen host-side metadata structures (VA pointers into `0x7e64…`, the
module region mapped by GMMU AS `0x00de811000`), not a file-image copy.

The real `[0x1980..0x1e30)` bytes live in the **TensorRT engine plan blob** in
pinned host memory — SMMU-readable via FECS, but never captured by any sweep
(which is why no third ELF magic exists in the 1,652 captured blocks).

## Fresh-boot confirmation (2026-12-25 22:55 batch, 1,788 blocks) — hunt closed

The console rebooted after the campaign (all 180 overlapping blocks differ). The
fresh D20C batch (~40 runs) re-found the same structure shifted: cubin #2's staged
copy now at `0xdb7a+0xe800` (cubin #1's at `0xdbd0+0xb800`, complete as before),
tail block `0xdb7b` again absent, **no plan-blob copy anywhere** (content-window
searches over all 1,788 fresh blocks: zero hits), and the `0xdad4+0xa5e0` "ELF" is
the same `EI_OSABI=0x41` false positive as the old boot.

**Structural conclusion — the GPU copy is header-stripped by design.** The staged
nvmap holds exactly image `[0x0000..0x1800)` and ends at the block boundary; the
`.text` tail lives in a separate code-segment staging buffer; `.nv.global.init`,
the section header table and the program header table are **never staged into
SMMU-visible memory** — the loader parses them CPU-side from the plan blob, which
is not SMMU-mapped. No number of FECS sweeps can ever read them.

**`global.init` inference is solid:** cubin #1's symtab has no user-defined
symbols bound to `.nv.global.init` (only the section symbol; all other symbols
are `.text`/`.nv.constant4` section symbols) — the 15 bytes
(`08 00 00 00 04 00 00 00 80 00 00 00 80 ff 7f`) are toolchain boilerplate,
constant across same-generator pwgen kernels.

**Final state:** `decoded/cubin-0xdc5a-stitched.cubin` (real `[0x0000..0x1980)`,
derived header tables, nvdisasm-clean) is the ceiling, now for a structural
reason, not a data-coverage reason. The only path to the literal 0x4b0 bytes is a
CPU-side read of the owning process's plan blob (a new kaihen process-memory
feature) — optional, near-zero payoff: the derived tables' offsets/sizes are real
captured values and only flags/align/link fields are templated from cubin #1.

**Earlier staging note (superseded sha):** the first `CUBIN-TAIL` build was
launcher sha `7110e32a…` (fixed target only); the current `2a590c47…` build adds
the `pfn=` state-file override. Donor unchanged (`86774747…`). `stitch_cubin2.py`
consumes the real block when present and the fallback path stays byte-identical
to the pre-existing artifact (verified).

## Side findings

- `decoded/elf-region-sparse.bin` = flat PA image of the two ELF regions only
  (base `0xdc0f0000`; offsets `0x1b800` / `0x4be800` match the artifact names);
  contains no shdr-pattern or additional copies.
- pwgen staging arena lives in blocks `0xdfe0..0xdfff` (code-segment copies of
  several pwgen kernels; four copies of cubin #2's `.text` prologue exist from
  sibling kernels — only `0xdfff+0xc200` carries the full 0xc00 code segment).
- AS `0x00de811000` (small tree) contains the kind-0x06 leaves mapping the pwgen
  .text staging IOVAs; AS `0x00de802000` is a pure big-page (2 MiB) tree with 6
  uncaptured 32-entry tables.
