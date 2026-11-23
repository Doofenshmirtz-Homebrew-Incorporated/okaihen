#!/usr/bin/env python3
"""Pack a dumped title's ExeFS as the PFS0 image HEN serves as CodeFS.

Usage: pack_redirect.py DUMP_ROOT OUT.nsp [--update ID] [--base]

DUMP_ROOT is a game dump with base/program/0/exefs and optionally
updates/<id>/program/0/exefs. The newest update ExeFS is preferred when
present, because an installed title launches its update code; --base or
--update ID picks explicitly. The image contains main, main.npdm, rtld and
sdk from the chosen ExeFS: the NPDM is the title's own genuine signed
policy, so the launched process keeps the installed title's entitlement.

Copy OUT.nsp to the SD card as /kaihen/redirects/<title id>/exefs.nsp and
enable the entry with the redirect-manager homebrew (or a line in
/kaihen/redirects.cfg). The dump's RomFS is NOT served in this milestone:
the game still reads RomFS from its installed content, so the dump should
match the installed version.
"""
import argparse
import os
import struct
import sys

NAMES = ["main", "main.npdm", "rtld", "sdk"]
ALIGN = 0x20


def pick_exefs(root, update_id, use_base):
    if not use_base:
        updates = os.path.join(root, "updates")
        ids = []
        if os.path.isdir(updates):
            for name in os.listdir(updates):
                if name.isdigit():
                    ids.append((int(name), name))
        for _, name in sorted(ids, reverse=True):
            if update_id is not None and name != str(update_id):
                continue
            candidate = os.path.join(updates, name, "program", "0", "exefs")
            if os.path.isfile(os.path.join(candidate, "main")):
                return candidate
    base = os.path.join(root, "base", "program", "0", "exefs")
    if os.path.isfile(os.path.join(base, "main")):
        return base
    return None


def pack(exefs, out):
    files = []
    for name in NAMES:
        path = os.path.join(exefs, name)
        if os.path.isfile(path):
            files.append((name, path))
    if "main" not in [name for name, _ in files] or \
       "main.npdm" not in [name for name, _ in files]:
        raise SystemExit(f"error: {exefs} has no main + main.npdm")

    names = b"".join(name.encode() + b"\0" for name, _ in files)
    header_size = 16 + 24 * len(files)
    data_base = header_size + len(names)
    offset = ((data_base + ALIGN - 1) & ~(ALIGN - 1)) - data_base

    header = bytearray(header_size)
    header[0:4] = b"PFS0"
    struct.pack_into("<I", header, 4, len(files))
    struct.pack_into("<I", header, 8, len(names))
    # reserved word at 12 stays zero
    for index, (name, path) in enumerate(files):
        entry = 16 + 24 * index
        size = os.path.getsize(path)
        struct.pack_into("<QQII", header, entry, offset, size,
                         sum(len(n) + 1 for n, _ in files[:index]), 0)
        offset += (size + ALIGN - 1) & ~(ALIGN - 1)

    with open(out, "wb") as image:
        image.write(header)
        image.write(names)
        image.write(b"\0" * (((data_base + ALIGN - 1) & ~(ALIGN - 1)) - data_base))
        for _, path in files:
            with open(path, "rb") as source:
                while True:
                    chunk = source.read(0x100000)
                    if not chunk:
                        break
                    image.write(chunk)
            pad = (-os.path.getsize(path)) % ALIGN
            image.write(b"\0" * pad)


def verify(out):
    with open(out, "rb") as image:
        header = image.read(16)
        if header[:4] != b"PFS0":
            raise SystemExit("verify: bad magic")
        count, names_size = struct.unpack_from("<II", header, 4)
        entries = [struct.unpack("<QQII", image.read(24)) for _ in range(count)]
        image.read(names_size)
        data_base = 16 + 24 * count + names_size
        for offset, size, name_offset, _ in entries:
            image.seek(data_base + offset)
            if len(image.read(size)) != size:
                raise SystemExit("verify: short read")
        return [(offset, size) for offset, size, _, _ in entries]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dump_root")
    parser.add_argument("out")
    parser.add_argument("--update", help="use this update id instead of the newest")
    parser.add_argument("--base", action="store_true", help="use the base ExeFS")
    args = parser.parse_args()

    exefs = pick_exefs(os.path.abspath(args.dump_root), args.update, args.base)
    if not exefs:
        raise SystemExit("error: no ExeFS with main found in the dump")
    pack(exefs, args.out)
    entries = verify(args.out)
    print(f"ExeFS: {exefs}")
    print(f"Wrote {args.out} ({os.path.getsize(args.out)} bytes, "
          f"{len(entries)} files, verified)")


if __name__ == "__main__":
    main()
