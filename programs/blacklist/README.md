# blacklist — deploy a custom `pl:s` policy into the BCAT delivery cache

`blacklist.nro` (hbmenu, needs kaiHEN running) writes a policy JSON into the
delivery cache that `sdb` reads, then proves it by reading the cache back.

## Why a save and not the NCA

`sdb` consumes `/blacklist.json`. There are two copies:

| Copy | Location | Mutable |
|---|---|---|
| bundled | signed SystemData content `0400000000000828` (`plFuncAuth`) | no — NCA section hashes + header signature |
| delivered | BCAT cache for resource `040000000000102e` → **system save `8000000000010005`**, owner `bcat` (`040000000000000c`) | yes, this app |

`bcat` maps the seven delivery caches in a built-in table (`bcat.elf` `.rodata`
`0x1d3af0`, stride `0x80`); row 2 is `040000000000102e → 8000000000010005`.
That save is a normal journaled container (`data 1441792`, `journal 327680`), and
its layout is:

```
/                       list.msgpack 415, directories.meta 68, etag.bin 34, passphrase.bin 64
/directories            blacklist/
/directories/blacklist/files.meta                 132
/directories/blacklist/files/blacklist.json       13172  (the policy)
```

`directories.meta` is `u32 count` + `name[32]` + a 16-byte digest at `0x24`;
`etag.bin` is the quoted ASCII etag `"1136d801528509c5294d535f7f5ca775"`.

Integrity is **MD5, not a signature**: `files.meta` holds `u32 count` then one
`0x80` record (`name[32] @+0x04`, `data_id u64 @+0x24`, `size u64 @+0x2c`,
`digest[16] @+0x34`), and the digest is the MD5 with each 8-byte half byte
reversed. `list.msgpack` repeats the digest as plain lowercase hex and the size
as a msgpack `uint16` (`0xCD` + big endian).

## Controls

| Button | Action |
|---|---|
| D-pad up/down | select Verify / Apply / Restore / Probe lrdb / Dump lrdb |
| A | run the selected action |
| B / + | exit |

**Every action is appended to `sdmc:/switch/blacklist-actions.log`** as one
line — `verify rc=0x0 ...` — so a result survives closing the app. An NRO has no
host channel, so this file is the only durable record; read it over FTP or by
pulling the SD card.

**Dump lrdb**: read-only mount of `8000000000000045`, then copies every
root file to `sdmc:/switch/lrdb/` in 64 KiB chunks (the save is 1.7 MB). This is
the backup we never had, and it only works once `sdb` has released the save —
until then it reports `0xe02` and writes nothing. Subdirectories are counted in
the report but not recursed into; add that only if the dump shows them.

**Probe lrdb**: mounts system save `8000000000000045` (the `pl:s` policy
   database `sdb` reads) read-only through the same promoted root and prints the
   result code. `0` = the promoted root reaches it, so the database is readable
   from homebrew and the remaining problem is writing it. Anything else —
   expected `0xe02 TargetLocked` — means the block is fs's mount mutual exclusion,
   which is `sdb` holding the save for its lifetime: no caller and no privilege
   level bypasses it, and the only remaining route is code that runs before `sdb`
   mounts it. Writes nothing, commits nothing.

**Verify** (default): mounts read-only, reads the policy + both indexes, prints
policy version, record count, MD5, whether `files.meta` agrees, and what is
waiting on SD. It writes nothing.

**Apply**: reads `sdmc:/kaihen/blacklist/blacklist.json`, refuses anything that
is not a policy, backs up all six cache files to
`sdmc:/kaihen/blacklist/backup/`, then mounts the save read-write and rewrites
`blacklist.json`, `files.meta` (size + digest) and `list.msgpack` (digest + size
in place), commits, and reads back to confirm the served bytes and both stored
digests match.

**Restore**: writes the six backup files back and commits.

## Editing stays on the host

This app only deploys and verifies. Authoring and validation live in
`/home/miella/Documents/ns2/blacklist/`:

```sh
./tool.py validate                       # schema, duplicates, type-specific fields
./tool.py set blacklist.json <appid> allow|update|system|prohibit [version]
./tool.py show --group
```

Copy the result to `sdmc:/kaihen/blacklist/blacklist.json`, then Apply.

## Cautions

* This **writes NAND** (space 0, system save). That needs an explicit order
  under `AGENTS.md` RULE 1; the app itself only ever touches
  `8000000000010005` and never the signed content.
* Policy `sdb` actually honours may still be the bundled copy: precedence is
  unproven because on this console both copies are identical (v10). One Apply +
  reboot is the experiment.
* `list.msgpack`'s patched size must stay ≤ 65535 bytes (msgpack `uint16`); the
  app refuses larger policies.
* The directory-level digest is left untouched on purpose. It appears twice —
  `list.msgpack` `directories[0].digest = d6431a87f63167c893f7a0d9670e0a04` and
  `directories.meta` field at `0x24` (`c86731f6871a43d6040a0e67d9a0f793`, the same
  value in the index's word order) — so the two stay consistent with each other.
  Its formula is **not** a local MD5: 88 740 candidate compositions of
  name/mode/filename/size/data_id/digest/url were searched with no match, so it
  is server-side. If Apply is ignored, a stale directory digest is suspect #2.

## Proof

```sh
python3 test/policy_test.py
```

lifts the pure logic out of `source/main.c` (same source text, no
reimplementation) and runs it against the bytes captured from the console:
RFC 1321 MD5 vector, `md5(blacklist.json)`, the index word order and its
involution, `files.meta` parsing, the policy summary, and the in-place msgpack
patch (exactly four bytes changed, stale input refused). 15/15 checks pass.
