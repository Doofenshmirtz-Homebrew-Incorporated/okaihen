#!/usr/bin/env python3
"""Pack a dumped title's ExeFS (or .nup archive) as the PFS0 image HEN serves as CodeFS.

Usage: pack_redirect.py DUMP_OR_NUP OUT.nsp [--update ID] [--base]

DUMP_OR_NUP is either:
- a .nup archive (NUP\x01 / TOC\x01), from which all exefs/* files are packed, or
- a game dump directory with base/program/0/exefs (and optionally
  updates/<id>/program/0/exefs), or a direct ExeFS directory containing main
  and main.npdm.

All ExeFS files (rtld, main, subsdk*, sdk, main.npdm, etc.) are included in
canonical Loader order. The NPDM is the title's own genuine signed policy, so
the launched process keeps the installed title's entitlement.

Copy OUT.nsp to the SD card as /kaihen/bin/s1/<program ID>.nsp for a
Switch 1 donor, or use it as /kaihen/bin/game/exefs.nsp for the native
hbmenu loader. For a Switch 1 donor, put hbloader in the rtld slot and keep
the title's own main, main.npdm, sdk and subsdk files. The dump's RomFS is
NOT served by HEN's CodeFS swap: the game still reads RomFS from its
installed content, so the dump should match the installed version.
"""
import argparse
import os
import struct
import sys

ALIGN = 0x20


def exefs_sort_key(name):
    if name == "rtld":
        return (0, 0, name)
    if name == "main":
        return (1, 0, name)
    if name.startswith("subsdk") and name[6:].isdigit():
        return (2, int(name[6:]), name)
    if name == "sdk":
        return (3, 0, name)
    if name == "main.npdm":
        return (5, 0, name)
    return (4, 0, name)


def pick_exefs(root, update_id, use_base):
    if os.path.isfile(os.path.join(root, "main")) and os.path.isfile(os.path.join(root, "main.npdm")):
        return root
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
            for rel in (("program", "0", "exefs"), ("exefs",)):
                candidate = os.path.join(updates, name, *rel)
                if os.path.isfile(os.path.join(candidate, "main")):
                    return candidate
    for rel in (("game", "exefs"), ("base", "program", "0", "exefs"), ("base", "exefs"), ("exefs",)):
        candidate = os.path.join(root, *rel)
        if os.path.isfile(os.path.join(candidate, "main")):
            return candidate
    return None


def _find_nup_exefs_rec(f, dir_base, dir_count, child_base, str_base, str_size, cur_dir, depth=0):
    if depth > 3:
        return None
    _, _, first_child, child_count, _, _ = cur_dir
    scan = min(child_count, 64)
    for i in range(scan):
        f.seek(child_base + (first_child + i) * 4)
        node_idx = struct.unpack("<I", f.read(4))[0]
        if node_idx >= dir_count:
            continue
        f.seek(dir_base + node_idx * 24)
        d = struct.unpack("<6I", f.read(24))
        if d[1] == 5 and d[0] + 5 <= str_size:
            f.seek(str_base + d[0])
            if f.read(5) == b"exefs":
                return d
    if depth < 3:
        for i in range(scan):
            f.seek(child_base + (first_child + i) * 4)
            node_idx = struct.unpack("<I", f.read(4))[0]
            if node_idx >= dir_count:
                continue
            f.seek(dir_base + node_idx * 24)
            d = struct.unpack("<6I", f.read(24))
            found = _find_nup_exefs_rec(f, dir_base, dir_count, child_base, str_base, str_size, d, depth + 1)
            if found is not None:
                return found
    return None


def read_nup_exefs(nup_path):
    """Return list of (name, size, data_offset) for all files in a NUP's exefs/."""
    with open(nup_path, "rb") as f:
        hdr = f.read(0x80)
        if len(hdr) < 0x80 or hdr[:4] != b"NUP\x01":
            raise SystemExit(f"error: {nup_path} is not a NUP\\x01 archive")
        toc_off, toc_size = struct.unpack_from("<QQ", hdr, 0x08)
        f.seek(toc_off)
        toc_hdr = f.read(0x30)
        if len(toc_hdr) < 0x30 or toc_hdr[:4] != b"TOC\x01":
            raise SystemExit(f"error: {nup_path} has invalid TOC\\x01 header")
        part_count = struct.unpack_from("<I", toc_hdr, 0x04)[0]
        dir_count, file_count, str_off, str_size = struct.unpack_from("<QQQQ", toc_hdr, 0x08)
        part_base = toc_off + 0x30
        dir_base = part_base + part_count * 0x40
        file_base = dir_base + dir_count * 0x18
        child_base = file_base + file_count * 0x50
        str_base = toc_off + str_off
        if child_base > str_base or str_off + str_size > toc_size:
            raise SystemExit(f"error: {nup_path} has malformed TOC\\x01 offsets")

        exefs_idx = None
        for pi in range(part_count):
            f.seek(part_base + pi * 0x40)
            pe = struct.unpack("<QIIIIQQQ", f.read(0x30))
            _, _, pe_exefs_idx, _, _, pe_kind, _, _ = pe
            if pe_kind == 0 and pe_exefs_idx < dir_count:
                exefs_idx = pe_exefs_idx
                break
        if exefs_idx is None:
            for pi in range(part_count):
                f.seek(part_base + pi * 0x40)
                pe = struct.unpack("<QIIII", f.read(0x18))
                if pe[2] < dir_count:
                    exefs_idx = pe[2]
                    break

        if exefs_idx is not None:
            f.seek(dir_base + exefs_idx * 0x18)
            exefs_dir = struct.unpack("<6I", f.read(0x18))
        else:
            f.seek(dir_base)
            root = struct.unpack("<6I", f.read(0x18))
            exefs_dir = _find_nup_exefs_rec(f, dir_base, dir_count, child_base, str_base, str_size, root)
        if exefs_dir is None:
            raise SystemExit(f"error: {nup_path} has no exefs directory")

        files = []
        first_child, child_count = exefs_dir[2], exefs_dir[3]
        for i in range(child_count):
            f.seek(child_base + (first_child + i) * 4)
            node_idx = struct.unpack("<I", f.read(4))[0]
            if node_idx < dir_count or node_idx >= dir_count + file_count:
                continue
            fidx = node_idx - dir_count
            f.seek(file_base + fidx * 0x50)
            name_off, name_len, size, data_off = struct.unpack("<IIQQ", f.read(24))
            f.seek(str_base + name_off)
            name = f.read(name_len).decode("utf-8")
            files.append((name, size, data_off))

    files.sort(key=lambda item: exefs_sort_key(item[0]))
    names = {n for n, _, _ in files}
    if "main" not in names or "main.npdm" not in names:
        raise SystemExit(f"error: {nup_path} exefs has no main + main.npdm")
    return files


def write_pfs0(entries, out, reader_fn):
    """Write a PFS0 from entries=[(name, size, ctx), ...] using reader_fn(ctx, size, dst_file)."""
    names = b"".join(name.encode() + b"\0" for name, _, _ in entries)
    header_size = 16 + 24 * len(entries)
    data_base = header_size + len(names)
    first_pad = ((data_base + ALIGN - 1) & ~(ALIGN - 1)) - data_base
    offset = first_pad

    header = bytearray(header_size)
    header[0:4] = b"PFS0"
    struct.pack_into("<I", header, 4, len(entries))
    struct.pack_into("<I", header, 8, len(names))
    name_offset = 0
    for index, (name, size, _) in enumerate(entries):
        entry = 16 + 24 * index
        struct.pack_into("<QQII", header, entry, offset, size, name_offset, 0)
        name_offset += len(name.encode()) + 1
        offset += (size + ALIGN - 1) & ~(ALIGN - 1)

    with open(out, "wb") as image:
        image.write(header)
        image.write(names)
        if first_pad:
            image.write(b"\0" * first_pad)
        for _, size, ctx in entries:
            reader_fn(ctx, size, image)
            pad = (-size) % ALIGN
            if pad:
                image.write(b"\0" * pad)


def next_subsdk_name(existing_names):
    for i in range(10):
        name = f"subsdk{i}"
        if name not in existing_names:
            return name
    raise SystemExit("error: no free subsdk0..subsdk9 slot")


def apply_overrides(entries, inject_subsdk, override_npdm):
    """entries = [(name, size, (kind, payload)), ...] where kind is 'file' or 'nup'."""
    if override_npdm:
        npdm_size = os.path.getsize(override_npdm)
        entries = [e for e in entries if e[0] != "main.npdm"]
        entries.append(("main.npdm", npdm_size, ("file", override_npdm)))
    if inject_subsdk:
        slot = next_subsdk_name({e[0] for e in entries})
        entries.append((slot, os.path.getsize(inject_subsdk), ("file", inject_subsdk)))
    entries.sort(key=lambda item: exefs_sort_key(item[0]))
    return entries


def copy_entry(ctx, size, dst, nup_fh=None):
    kind, payload = ctx
    if kind == "file":
        with open(payload, "rb") as src:
            remaining = size
            while remaining > 0:
                chunk = src.read(min(0x100000, remaining))
                if not chunk:
                    raise SystemExit(f"error: short read on {payload}")
                dst.write(chunk)
                remaining -= len(chunk)
    else:
        data_off = payload
        nup_fh.seek(data_off)
        remaining = size
        while remaining > 0:
            chunk = nup_fh.read(min(0x100000, remaining))
            if not chunk:
                raise SystemExit(f"error: short read on NUP at {data_off:#x}")
            dst.write(chunk)
            remaining -= len(chunk)


def pack_dir(exefs, out, inject_subsdk=None, override_npdm=None):
    names = sorted(
        (n for n in os.listdir(exefs) if os.path.isfile(os.path.join(exefs, n))),
        key=exefs_sort_key,
    )
    if "main" not in names or "main.npdm" not in names:
        raise SystemExit(f"error: {exefs} has no main + main.npdm")
    entries = [(n, os.path.getsize(os.path.join(exefs, n)), ("file", os.path.join(exefs, n))) for n in names]
    entries = apply_overrides(entries, inject_subsdk, override_npdm)
    write_pfs0(entries, out, lambda ctx, sz, dst: copy_entry(ctx, sz, dst))


def pack_nup(nup_path, out, inject_subsdk=None, override_npdm=None):
    files = read_nup_exefs(nup_path)
    entries = [(name, size, ("nup", data_off)) for name, size, data_off in files]
    entries = apply_overrides(entries, inject_subsdk, override_npdm)
    with open(nup_path, "rb") as src:
        write_pfs0(entries, out, lambda ctx, sz, dst: copy_entry(ctx, sz, dst, src))


def verify(out):
    with open(out, "rb") as image:
        header = image.read(16)
        if header[:4] != b"PFS0":
            raise SystemExit("verify: bad magic")
        count, names_size = struct.unpack_from("<II", header, 4)
        entries = [struct.unpack("<QQII", image.read(24)) for _ in range(count)]
        name_bytes = image.read(names_size)
        data_base = 16 + 24 * count + names_size
        result = []
        for offset, size, name_offset, _ in entries:
            end = name_bytes.index(b"\0", name_offset)
            name = name_bytes[name_offset:end].decode("utf-8")
            image.seek(data_base + offset)
            if len(image.read(size)) != size:
                raise SystemExit(f"verify: short read on {name}")
            result.append((name, offset, size))
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dump_root", help="path to .nup archive, dump root, or ExeFS directory")
    parser.add_argument("out", help="output PFS0 .nsp path")
    parser.add_argument("--update", help="use this update id instead of the newest")
    parser.add_argument("--base", action="store_true", help="use the base ExeFS")
    parser.add_argument("--inject-subsdk", help="inject an extra NSO as the next free subsdkN (e.g. romfs-subsdk.nso)")
    parser.add_argument("--npdm", help="replace main.npdm with a donor title's signed main.npdm")
    args = parser.parse_args()

    src = os.path.abspath(args.dump_root)
    if os.path.isfile(src):
        pack_nup(src, args.out, args.inject_subsdk, args.npdm)
        print(f"NUP: {src}")
    else:
        exefs = pick_exefs(src, args.update, args.base)
        if not exefs:
            raise SystemExit("error: no ExeFS with main found in the dump")
        pack_dir(exefs, args.out, args.inject_subsdk, args.npdm)
        print(f"ExeFS: {exefs}")
    entries = verify(args.out)
    names = ", ".join(f"{n} ({s}B)" for n, _, s in entries)
    print(f"Wrote {args.out} ({os.path.getsize(args.out)} bytes, "
          f"{len(entries)} files: {names}, verified)")


if __name__ == "__main__":
    main()
