#!/usr/bin/env bash
# Host-side unit tests + AArch64 .nro build & NRO0 header validation for libkaihen_nro.a.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d /tmp/libkaihen_nro_test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# 1. Host-side ABI, lifecycle, and shim forwarding tests.
cc -std=gnu11 -O2 -Wall -Wextra -Werror \
    -I"$DIR/include" \
    "$DIR/source/nro_runtime.c" \
    "$DIR/source/nro_shim_alloc.c" \
    "$DIR/source/nro_shim_services.c" \
    "$DIR/tests/test_plugin_nro.c" \
    -o "$TMP/test_plugin_nro"
"$TMP/test_plugin_nro"

# The settings helper, against libnx's type headers and tests/host/switch.h.
NX_INCLUDE="${DEVKITPRO:-/opt/devkitpro}/libnx/include"
cc -std=gnu11 -O2 -Wall -Wextra -Werror \
    -I"$DIR/include" -I"$DIR/tests/host" -I"$NX_INCLUDE" \
    "$DIR/source/plugin_settings.c" \
    "$DIR/tests/test_plugin_settings.c" \
    -o "$TMP/test_plugin_settings"
"$TMP/test_plugin_settings"

# The plugin server's worker, against libnx's IPC formats and a scripted kernel.
c++ -std=gnu++20 -O2 -Wall -Wextra -Werror -Wno-missing-field-initializers \
    -fsanitize=address,undefined -fno-sanitize=alignment \
    -D__SWITCH__ -D__SWITCH2__ -DLIBNX_HOST_TEST_TLS \
    -I"$DIR/tests/host_server" -I"${LIBOUNCE:-${DEVKITPRO:-/opt/devkitpro}/libounce}/include" -I"$DIR/include" \
    "$DIR/tests/test_plugin_server.cpp" -o "$TMP/test_plugin_server"
"$TMP/test_plugin_server"

# 2. Build a real AArch64 .nro using kaihen_nro.specs + libkaihen_nro.a + elf2nro,
#    and verify its NRO0 header matches kaiHEN ro's image.cpp constraints.
DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}"
if [ -x "$DEVKITPRO/devkitA64/bin/aarch64-none-elf-gcc" ] && [ -x "$DEVKITPRO/tools/bin/elf2nro" ]; then
    make -C "$DIR" >/dev/null

    cat > "$TMP/dummy_echo.c" <<'EOF'
#include <kaihen/plugin_nro.h>
#include <string.h>

static Result echo_cmd(u32 cmd_id, const void* in, size_t in_sz,
                       void* out, size_t* out_sz,
                       PluginServiceBuffers* bufs, void* ctx) {
    (void)bufs; (void)ctx;
    if (cmd_id == 1 && in && in_sz <= KAIHEN_PLUGIN_MESSAGE_SIZE) {
        memcpy(out, in, in_sz);
        *out_sz = in_sz;
        return 0;
    }
    return MAKERESULT(Module_Libnx, LibnxError_BadInput);
}

KAIHEN_DEFINE_NRO_PLUGIN("echo", NULL, NULL, echo_cmd, NULL)
EOF

    "$DEVKITPRO/devkitA64/bin/aarch64-none-elf-gcc" \
        -O2 -Wall -Wextra -Werror -mcpu=cortex-a78c+crypto -mtp=soft -fPIE \
        -ffunction-sections -fdata-sections -D__SWITCH__ -D__SWITCH2__ \
        -I"$DEVKITPRO/libounce/include" -I"$DIR/include" \
        -specs="$DIR/kaihen_nro.specs" \
        "$TMP/dummy_echo.c" "$DIR/build/libkaihen_nro.a" \
        -Wl,--gc-sections -o "$TMP/dummy_echo.elf"

    "$DEVKITPRO/tools/bin/elf2nro" "$TMP/dummy_echo.elf" "$TMP/dummy_echo.nro"

    python3 - "$TMP/dummy_echo.nro" <<'PY'
import os, struct, sys
path = sys.argv[1]
data = open(path, "rb").read()
assert len(data) >= 0x80 and (len(data) & 0xFFF) == 0, f"bad size {len(data):#x}"
magic, ver, img_sz, flags, t_off, t_sz, r_off, r_sz, d_off, d_sz, bss_sz, resv = struct.unpack_from("<12I", data, 0x10)
mod_id = data[0x40:0x60]
assert magic == 0x304F524E, f"bad magic {magic:#x}"
assert ver == 0, f"bad version {ver}"
assert flags <= 1 and resv == 0, f"bad flags/resv {flags}/{resv}"
assert img_sz == len(data), f"img_sz {img_sz:#x} != file {len(data):#x}"
assert t_off == 0 and t_sz > 0 and r_sz > 0 and d_sz > 0
assert all((x & 0xFFF) == 0 for x in (t_sz, r_sz, d_sz, bss_sz))
assert r_off == t_sz and d_off == r_off + r_sz and img_sz == d_off + d_sz
assert any(b != 0 for b in mod_id), "empty module_id"
print(f"dummy_echo.nro VALID: size={img_sz:#x} (text={t_sz:#x} ro={r_sz:#x} data={d_sz:#x} bss={bss_sz:#x}) mod_id={mod_id[:8].hex()}...")
PY
fi
