// SPDX-License-Identifier: GPL-2.0-only
// Host unit tests for plugin-host: NRO0 header validation, IpcMux routing,
// session teardown, and CrashModuleMap PC-to-module attribution.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

#include "crash_guard.hpp"
#include "ipc_mux.hpp"
#include "nro_format.hpp"

namespace {

using namespace plugin_host;

void writeLe32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, sizeof(v)); }

void testNroFormat() {
    std::vector<uint8_t> buf(0x3000, 0);
    writeLe32(buf.data() + 0x10, NroMagic);
    writeLe32(buf.data() + 0x18, 0x3000); // image_size
    writeLe32(buf.data() + 0x20, 0x0000); // text_off
    writeLe32(buf.data() + 0x24, 0x1000); // text_size
    writeLe32(buf.data() + 0x28, 0x1000); // ro_off
    writeLe32(buf.data() + 0x2C, 0x1000); // ro_size
    writeLe32(buf.data() + 0x30, 0x2000); // data_off
    writeLe32(buf.data() + 0x34, 0x1000); // data_size
    writeLe32(buf.data() + 0x38, 0x2000); // bss_size

    NroHeaderInfo info = {};
    assert(parseNroHeader(buf.data(), buf.size(), &info));
    assert(info.image_size == 0x3000 && info.bss_size == 0x2000);

    // Truncated file rejected
    assert(!parseNroHeader(buf.data(), 0x2000, &info));
    // Bad magic rejected
    writeLe32(buf.data() + 0x10, 0x12345678u);
    assert(!parseNroHeader(buf.data(), buf.size(), &info));
    writeLe32(buf.data() + 0x10, NroMagic);
    // Unaligned BSS rejected
    writeLe32(buf.data() + 0x38, 0x123u);
    assert(!parseNroHeader(buf.data(), buf.size(), &info));
}

struct MockPluginCtx {
    u32 calls = 0;
    u32 closed_sessions = 0;
    u32 last_closed_id = 0;
};

Result mockHandler(u32 cmd_id, const void* input, size_t input_size,
                   void* output, size_t* output_size,
                   PluginServiceBuffers*, void* context) {
    auto* ctx = static_cast<MockPluginCtx*>(context);
    ctx->calls++;
    if (cmd_id == 1 && input && input_size == sizeof(u32)) {
        u32 v = 0;
        std::memcpy(&v, input, sizeof(v));
        v += 41;
        std::memcpy(output, &v, sizeof(v));
        *output_size = sizeof(v);
        return 0;
    }
    return 0x1ba0a;
}

void mockOnClose(u32 sid, void* context) {
    auto* ctx = static_cast<MockPluginCtx*>(context);
    ctx->closed_sessions++;
    ctx->last_closed_id = sid;
}

void testIpcMux() {
    IpcMux mux;
    MockPluginCtx echo_ctx;
    assert(mux.serviceCount() == 0);
    assert(mux.registerService("echo", nullptr, mockHandler, mockOnClose, &echo_ctx) == 0);
    assert(mux.serviceCount() == 1);
    assert(mux.hasService("echo"));

    char name[KAIHEN_NRO_NAME_SIZE] = {};
    assert(mux.serviceNameAt(0, name) && std::strcmp(name, "echo") == 0);
    assert(!mux.serviceNameAt(1, name));

    Handle h1 = INVALID_HANDLE, h2 = INVALID_HANDLE;
    assert(mux.openSession("echo", &h1) == 0 && h1 != INVALID_HANDLE);
    assert(mux.openSession("echo", &h2) == 0 && h2 != INVALID_HANDLE);
    assert(mux.openSession("missing", &h1) != 0);

    u32 in_val = 1, out_val = 0;
    size_t out_sz = 0;
    PluginServiceBuffers bufs = {};
    assert(mux.dispatchScalar("echo", 1, &in_val, sizeof(in_val),
                              &out_val, &out_sz, &bufs) == 0);
    assert(out_sz == sizeof(u32) && out_val == 42 && echo_ctx.calls == 1);

    // Unregistering closes both sessions and notifies on_session_closed.
    mux.unregisterService("echo");
    assert(mux.serviceCount() == 0);
    assert(!mux.hasService("echo"));
    assert(echo_ctx.closed_sessions == 2);
}

void testCrashGuard() {
    CrashModuleMap map;
    assert(map.registerModule("echo", 0x7100000000ull, 0x10000));
    assert(map.registerModule("ftpd", 0x7200000000ull, 0x40000));

    char mod[CrashNameCapacity] = {};
    uint64_t off = 0;
    assert(map.resolve(0x7100001234ull, mod, &off));
    assert(std::strcmp(mod, "echo") == 0 && off == 0x1234);

    assert(map.resolve(0x720003fffcull, mod, &off));
    assert(std::strcmp(mod, "ftpd") == 0 && off == 0x3fffc);

    assert(!map.resolve(0x7100010000ull, mod, &off));
    map.unregisterModule("echo");
    assert(!map.resolve(0x7100001234ull, mod, &off));
}

} // namespace

int main() {
    testNroFormat();
    testIpcMux();
    testCrashGuard();
    std::puts("plugin-host test: PASS");
    return 0;
}
