#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static Switch 2 build-time invariant checks from kernel/IPC research:

1. TIPC SM registration rule (outlive): Switch 2 sysmodules/plugins/donors must
   use smRegisterServiceInSpace / smUnregisterServiceInSpace, never legacy CMIF
   smRegisterService / smUnregisterService (which fail with 0xf601 on FW 23.x).
2. Applet-pool NSO 64 KiB alignment rule (SVC-SYSREUSE / InfoType 33 == 0x10000):
   any NSO passed via --applet-nso must have its total in-memory image span
   (max(seg.mem_off + seg.decomp_size) + bss_size) aligned to 0x10000 bytes to
   avoid 0xca01 CreateProcess failures on Switch 2 applet pools.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import struct
import sys

LEGACY_SM_RE = re.compile(r"\bsm(?:Un)?[Rr]egisterService\s*\(")
SKIP_DIR_PARTS = {".git", "build", "out", "vendor", "third_party", "tools", "tests"}
SOURCE_EXTS = {".c", ".cc", ".cpp", ".h", ".hpp"}


def check_sm_calls(roots: list[pathlib.Path]) -> list[str]:
    violations: list[str] = []
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix not in SOURCE_EXTS:
                continue
            if any(part in SKIP_DIR_PARTS for part in path.parts):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue
                if LEGACY_SM_RE.search(line):
                    violations.append(
                        f"{path}:{lineno}: legacy CMIF smRegisterService/smUnregisterService "
                        f"(use smRegisterServiceInSpace/smUnregisterServiceInSpace on Switch 2)"
                    )
    return violations


def check_applet_nso(paths: list[pathlib.Path]) -> list[str]:
    violations: list[str] = []
    for path in paths:
        data = path.read_bytes()
        if len(data) < 0x100 or data[:4] != b"NSO0":
            violations.append(f"{path}: not a valid NSO0 binary")
            continue
        text_mem, text_sz = struct.unpack_from("<II", data, 0x14)
        ro_mem, ro_sz = struct.unpack_from("<II", data, 0x24)
        data_mem, data_sz, bss_sz = struct.unpack_from("<III", data, 0x34)
        end = max(text_mem + text_sz, ro_mem + ro_sz, data_mem + data_sz + bss_sz)
        aligned_end = (end + 0xFFF) & ~0xFFF
        if aligned_end % 0x10000 != 0:
            violations.append(
                f"{path}: applet-pool NSO memory span 0x{aligned_end:x} is not a 64 KiB "
                f"(0x10000) multiple (InfoType 33 == 0x10000)"
            )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Check Switch 2 kaiHEN/Load-inator invariants.")
    parser.add_argument(
        "--sm-root",
        action="append",
        type=pathlib.Path,
        default=[],
        help="Source directory to scan for legacy smRegisterService calls.",
    )
    parser.add_argument(
        "--applet-nso",
        action="append",
        type=pathlib.Path,
        default=[],
        help="Applet-pool NSO binary to check for 64 KiB memory-span alignment.",
    )
    args = parser.parse_args()

    roots = args.sm_root
    if not roots and not args.applet_nso:
        kaihen_root = pathlib.Path(__file__).resolve().parent.parent
        roots = [
            kaihen_root / "hen",
            kaihen_root / "ro",
            kaihen_root / "libkaihen",
            kaihen_root / "programs",
        ]

    violations = check_sm_calls(roots) + check_applet_nso(args.applet_nso)
    if violations:
        for v in violations:
            print(f"FAIL: {v}", file=sys.stderr)
        return 1
    print("check_invariants: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
