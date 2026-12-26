# Switch 2 boot chain

Started 2026-12-26. What the fuses say about how this console checks its boot
code, and how to find out the rest. Fuse names come from
https://switchbrew.org/wiki/Switch_2:_Fuses, which was taken from the Tegra234
fskp, so they may not all mean the same on Tegra239. "Shown" means read on the
console; "inferred" means taken from a name and not tested.

The values are in `kai-local/audit/fuse-dump.txt` (private: it also holds the
chip's unique ID at `+0x200..0x218` and OdmId at `+0x408/0x40c`; do not copy
those here). Reading method: `FUSE-DUMP`, see `NVKERNEL-DMA-AND-MMIO-AUDIT.md`.

## What the fuses show

| Offset | Name | Value | Meaning |
|---|---|---|---|
| `+0x100` | ProductionMode | 1 | retail part (shown) |
| `+0x1a0` | SecurityMode | 1 | secure boot on (shown) |
| `+0x164..0x180`, `+0x65c..0x678` | PublicKeyHash | set, 512 bits | hash of boot key 0 (shown) |
| `+0x920..0x95c` | PkcPubkeyHash1 | set, 512 bits | hash of boot key 1 (shown) |
| `+0x960..0x99c` | PkcPubkeyHash2 | set, 512 bits | hash of boot key 2 (shown) |
| `+0x9a0` | RevokePkH0 | 1 | key 0 revoked (inferred) |
| `+0x9a4` | RevokePkH1 | 0 | key 1 not revoked (inferred) |
| `+0x520..0x52c` | SysFwRatchet0-3 | 0 | |
| `+0x530` | CcplexUcodeFieldRatchet | 0 | |
| `+0x534` | Mb1FieldRatchet | 0 | |
| `+0xbd4` | PscBlFieldRatchet | `0x7f` | PSC bootloader at level 7 (inferred) |
| `+0x540` | IntegrityCheckEnable | 1 | |
| `+0x1c8` | ReservedOdm0 | `0x12` | Nintendo's use, unknown |
| `+0x298`, `+0x590` | Apb2JtagDisable, Usb2NvJtagDisable | 1, 1 | debug paths off |

The three hashes differ from each other and share no word. Together with the
revoke bits this suggests: key 0 was the first boot key, it is revoked, and the
boot ROM now accepts key 1. Not known: whether key 0 was revoked at the factory
or by an update, and whether other consoles have the same hashes.

## Secret key fuses exist but are read-locked (2026-12-26)

The T234 fskp fuse layout (switchbrew.org/wiki/Switch_2:_Fuses) names explicit
key fuses in the tail of the physical block: `SecureBootKey` (256 bits),
`SecureBootKeyTag`, `Kdk0` (+tag), `OemK1` (+tag), `OemK2` (+tag),
`EndorseKey` (+tag), `EvitaIdk` (+tag), `OemFuseIv` (+tag), `FkddSk`/`FkddAk`
(+tags). None of them has an MMIO address in that table.

This console runs `SecurityMode = 1`, which per the same source "acts as a lock
for all manufacturing fuses, and prevents them from being read". The FUSE-DUMP
walk confirmed the shape: every non-secret word reads fine, and reads crash
starting at `0x9c8` (after readable `OptEmcDisable` `0x9c0` = 0 and zero words
`0x9c0/0x9c4`), again at `0x9d8`. The walk was stopped there — the remaining
groups of `0x9d8..0xbcc` would crash the same way. The earlier keepout
crashes (`0x4d8`, `0x5a4`, `0x9bc`) are the same mechanism.

Consequence: the boot ROM's symmetric key is almost certainly fused, but not
CPU-readable on a retail part. The 7,200-decrypt brute force over every
readable fuse word (AES-128/256, ECB/CBC/CTR, four word orders, against the
BCT body and both payload heads) found no key. Offline decryption of the boot
loaders is closed unless key material surfaces from outside the console
(fskp leak, test-key scenario, or a firmware/Decomp key recovery).

## Boot partitions (dumped 2026-12-26)

`programs/system-dumper` read BIS 0 and BIS 10 through HEN's FS root without an
error. Files: `kai-local/audit/bis0.bin`, `bis10.bin` (private), 32 MiB each.
SHA-256: bis0 `8a4bc75055397c5b1066cc421912a852ce9ff7b4ea24d2de34acd28bc8cbff54`,
bis10 `e71ba6e45ff78f1bdfbb3c2cf18267f945ffa1548429424f4776cbda8569f0e6`.

Full REA + byte-level pass of 2026-12-26 (REA evidence IDs `ev_030c1a66…`/`ev_943f0bdc…`
architecture candidates, `ev_f7697ced…`/`ev_274369f6…` entropy maps):

| Offset | Marker | Content (observed unless noted; Tegra234 naming inferred) |
|---|---|---|
| `0x00000` | `BCTB` @0, dup @`0x1210` | boot ROM BCT, mixed plaintext/ciphertext. Plaintext as stored: the key slot and signature (`+0x44`, 64 non-zero bytes, then zeros to `0x1c0` — the 384 bytes at `+0x44` hash to `PkcPubkeyHash1`, so this region is readable), and the field-padding zeros. Encrypted: the 3424-byte data block `0x1c0..0xf20` (entropy 7.942, chi² 1.18 — the words at `0x400/0x800` sit inside it). Unlike Switch 1, the BCT body is not readable |
| `0x1e000` | `NVDA` | MB1 blob header |
| `0x1f400` | `MB1B`, dup @`0x1fee0` | words: `0x74b50` (blob size from marker), `0x50000000`, `0x50000000` (candidate load/entry, inferred), `0x70000` (= payload size `0x20000..0x90000`, exact match) |
| `0x20000` | timestamp `20260813131823` (plaintext) | MB1 payload start; ciphertext from `0x20030` |
| `0x9e000` | `NVDA` | PSC bootloader blob header |
| `0x9f400` | `PSCB`, dup @`0x9fee0` | words: `0x14500` (size, `0x9f400+0x14500 = 0xb3900` ≈ payload end `0xb4600`), `0x120000`, `0x120400` (candidate addresses, inferred), `0x80000` (= `0xa0000..0x120000`) |
| `0xa0000` | timestamp `20260813131751` (plaintext) | PSC-BL payload start; ciphertext after |
| `0xc0000` | `NVDA`, `MBCT` @`0xc1400`, dup @`0xc1ee0` | MBCT blob (not identified in BOOT-CHAIN before): words `0x46d3`, `0x40040000` (candidate address, inferred); payload `0xc2000..0xc6700` ciphertext |
| `0x103000` | 0x40-byte nonzero footer | last identical region |
| `0x104000` | first differing page | later-stage package header: word `0x43ec48` (size, `0x104000+0x43ec48 = 0x542c48` = last nonzero byte in bis0, exact match) |
| `0x110000` | `55 aa 82 82…` (not ASCII) | package payload `0x110000..0x540000` |
| `0x180d70` | `MB2E` — **bis0 only** | embedded marker inside the package; absent from bis10 |

Every payload region is AES-uniform ciphertext: 64 KiB samples have entropy
7.994–7.998 and reduced chi-square 0.86–1.09 (uniform); no LZ4/zstd/xz/gzip/LZMA
magic anywhere; zero ARM64 `ret` and `paciasp` encodings in the full 32 MiB of
either file; no strings beyond the two timestamps and ciphertext noise. The
boot ROM decrypts these blobs with its own key; static disassembly of the raw
partitions is impossible without them.

The first 1 MiB is identical in BOOT0 and BOOT1 (identical up to `0x104000`).
`0x104000..0x540000` differs wholesale: 1084 of 1088 4 KiB pages differ, both
copies uniformly high-entropy. bis0's package ends `0x542c47`, bis10's
`0x536c47`, and only bis0's carries the `MB2E` marker at `0x180d70` — two
different package builds, not a patch pair (the diff is not sparse). Which of
the two the boot ROM selects (and whether `MB2E` marks the selected MB2) is open.

## Which key the boot ROM uses (shown)

**SHA-512 of the 384 bytes at BCT `+0x44` equals PkcPubkeyHash1** (fuse words in
order, little-endian). The same 384 bytes are at `0x9eba0` in the PSC bootloader
header. Neither PublicKeyHash (key 0) nor PkcPubkeyHash2 (key 2) matches any
256/384/512/132/96-byte block in either partition. This agrees with key 0 being
revoked and key 2 being a spare, but does not prove it.

The 384-byte slot holds 64 non-zero bytes followed by zeros. It is not an
RSA-3072 modulus and not a P-256 or secp256k1 point in either byte order. What
the 64 bytes are (another curve, a hash of a key list, or something else) is
open.

Search method: SHA-512, SHA3-512, SHA-256 and SHA3-256 of every 4-byte-aligned
block of 16..1024 bytes in the first 8 KiB and of common key sizes up to
`0xd0000`, against the three hashes in 16 word and byte orders.

## Which processes may open the boot partitions

Atmosphere 13.4 FS rules (`fssrv_access_control_bits.hpp`): BootPartition1Root
needs one of SystemUpdate, BisAllRaw or BootModeControl; BootPartition2Root one
of SystemUpdate or BisAllRaw. FullPermission covers all.

Checked all 90 NPDMs in `Documentation/SysDUmp/*/exefs/main.npdm` (the other 61
folders there are data archives). ACI flags & ACID flags:

- Only `ns` (`040000000000001f`) has one of these bits: SystemUpdate. As a donor
  it would have `fsp-srv` and `srepo:u`, and SVCs 0x01..0x29, 0x34/0x35,
  0x40..0x45, 0x51/0x52.
- No module has BisAllRaw or BootModeControl. `settings` has Calibration only.
- The KIPs (fs, loader, pm, sm, spl, ncm, boot) have no NPDM here.

HEN's FS root is used first because it needs no donor. If FS refuses it, an
`ns` donor is the fallback; Switch 2 FS may also check differently from
Atmosphere's version.

## Runtime remnant read: checked, denied (2026-12-26)

The header fields suggest MB1 runs at `0x50000000` and MBCT at `0x40040000`
(Tegra234 puts `0x40000000` on-chip SRAM; `0x120000` is probably inside the
security processor's own address space) — all below the DRAM base, which WPR1
pins at `0x80000000..0x380000000`. Reading a decrypted copy out of memory would
not need the boot ROM keys, but no route reaches it:

- `svcQueryMemoryMapping` (the FUSE-DUMP route) only maps a range that some
  module's KAC grants. The 111-range list (`MMIO-REACHABILITY.md`, all 90
  NPDMs, every range checked 2026-12-26) grants nothing at `0x120000`, nothing
  at all in `0x40000000..0x565fffff` (the only grant inside
  `0x40000000..0x5fffffff` is pcie `0x56600000..0x56e00000`, which touches no
  candidate), and not WPR1; the only entry near the candidates is the GPU
  carveout `0x82000000` (`nvkernel`, not a boot-stage address).
- FECS reads outside the SMMU's GPU windows return all-`f` and writes are
  dropped (`FECS-D11`/`D13`); the GPU route maps only own pages behind the SMMU
  (GPU-UNMAP/GPU-RACE ended in GPU faults, not leftover access).

A boot-scan donor probe was skipped on this result: every CPU attempt would be
denied and the GPU part depends on a capability that does not exist yet.

Kernel read/write would not reopen this either: KAC is only a software rule,
so a kernel bug could map any physical address, but the hardware protections
remain — the MC carveout/WPR configuration is locked by MB1/MB2 until reset
(holding the MC page does not make it writable), PSC and secure-firmware code
sits in carveouts EL1 cannot read, and MB1's on-chip SRAM is probably reused
after boot. Kernel R/W would reach only unprotected leftovers, a much smaller
prize. Reprogramming the firewalls from the MC page would also break the
standing rule never to write MC, PMC or fuse registers.
