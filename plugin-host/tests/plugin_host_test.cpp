// SPDX-License-Identifier: GPL-2.0-only
// Host unit tests for plugin-host: NRO0 header validation, IpcMux routing,
// session teardown, and CrashModuleMap PC-to-module attribution.
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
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

struct SlowCtx {
    std::atomic<bool> entered{false};
    std::atomic<bool> release{false};
    std::atomic<bool> finished{false};
    std::atomic<u32> closed_before_finish{0};
    std::atomic<u32> closed_sessions{0};
};

Result slowHandler(u32 cmd_id, const void*, size_t,
                   void* output, size_t* output_size,
                   PluginServiceBuffers*, void* context) {
    auto* ctx = static_cast<SlowCtx*>(context);
    ctx->entered.store(true, std::memory_order_release);
    while (!ctx->release.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ctx->finished.store(true, std::memory_order_release);
    if (output && output_size) {
        std::memcpy(output, &cmd_id, sizeof(cmd_id));
        *output_size = sizeof(cmd_id);
    }
    return 0;
}

void slowOnClose(u32, void* context) {
    auto* ctx = static_cast<SlowCtx*>(context);
    if (!ctx->finished.load(std::memory_order_acquire))
        ctx->closed_before_finish.fetch_add(1, std::memory_order_acq_rel);
    ctx->closed_sessions.fetch_add(1, std::memory_order_acq_rel);
}

void testUnregisterWaitsForInFlightCommand() {
    IpcMux mux;
    SlowCtx ctx;
    assert(mux.registerService("slow", nullptr, slowHandler, slowOnClose, &ctx) == 0);

    Handle h1 = INVALID_HANDLE, h2 = INVALID_HANDLE;
    assert(mux.openSession("slow", &h1) == 0);
    assert(mux.openSession("slow", &h2) == 0);

    std::atomic<Result> cmd_rc{0xFFFFFFFFu};
    std::thread worker([&]() {
        u32 out = 0;
        size_t out_sz = 0;
        PluginServiceBuffers bufs = {};
        cmd_rc.store(mux.dispatchScalar("slow", 7, nullptr, 0, &out, &out_sz, &bufs),
                     std::memory_order_release);
        assert(out == 7 && out_sz == sizeof(u32));
    });

    while (!ctx.entered.load(std::memory_order_acquire))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

    std::atomic<bool> unreg_done{false};
    std::thread unreg([&]() {
        mux.unregisterService("slow");
        unreg_done.store(true, std::memory_order_release);
    });

    // Wait until service is marked retiring; openSession must refuse it, and
    // unregisterService must still be blocked on the in-flight command.
    while (mux.hasService("slow"))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    Handle h3 = INVALID_HANDLE;
    assert(mux.openSession("slow", &h3) != 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    assert(!unreg_done.load(std::memory_order_acquire));
    assert(ctx.closed_sessions.load(std::memory_order_acquire) == 0);

    // Release the command; unregisterService must now finish and close both sessions
    // strictly after the handler completed.
    ctx.release.store(true, std::memory_order_release);
    worker.join();
    unreg.join();

    assert(cmd_rc.load(std::memory_order_acquire) == 0);
    assert(unreg_done.load(std::memory_order_acquire));
    assert(ctx.closed_before_finish.load(std::memory_order_acquire) == 0);
    assert(ctx.closed_sessions.load(std::memory_order_acquire) == 2);
}

void testUnloadPluginAWhilePluginBHandlesCommands() {
    IpcMux mux;
    SlowCtx ctx_a;
    MockPluginCtx ctx_b;
    assert(mux.registerService("modA", nullptr, slowHandler, slowOnClose, &ctx_a) == 0);
    assert(mux.registerService("modB", nullptr, mockHandler, mockOnClose, &ctx_b) == 0);

    Handle ha = INVALID_HANDLE, hb = INVALID_HANDLE;
    assert(mux.openSession("modA", &ha) == 0);
    assert(mux.openSession("modB", &hb) == 0);

    std::atomic<bool> stop_b{false};
    std::atomic<u32> b_ok{0};
    std::atomic<u32> b_err{0};

    // Thread continuously dispatching commands on plugin B while A unloads.
    std::thread runner_b([&]() {
        while (!stop_b.load(std::memory_order_acquire)) {
            u32 in_val = 1, out_val = 0;
            size_t out_sz = 0;
            PluginServiceBuffers bufs = {};
            if (mux.dispatchScalar("modB", 1, &in_val, sizeof(in_val),
                                   &out_val, &out_sz, &bufs) == 0 &&
                out_sz == sizeof(u32) && out_val == 42) {
                b_ok.fetch_add(1, std::memory_order_relaxed);
            } else {
                b_err.fetch_add(1, std::memory_order_relaxed);
            }
        }
    });

    // Thread holding an in-flight command on plugin A while main unloads A.
    std::thread runner_a([&]() {
        u32 out = 0;
        size_t out_sz = 0;
        PluginServiceBuffers bufs = {};
        assert(mux.dispatchScalar("modA", 9, nullptr, 0, &out, &out_sz, &bufs) == 0);
        assert(out == 9);
    });

    while (!ctx_a.entered.load(std::memory_order_acquire))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

    std::thread releaser([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        ctx_a.release.store(true, std::memory_order_release);
    });

    mux.unregisterService("modA");
    runner_a.join();
    releaser.join();

    // Give plugin B additional time after A is gone to confirm B stays healthy.
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    stop_b.store(true, std::memory_order_release);
    runner_b.join();

    assert(!mux.hasService("modA"));
    assert(mux.hasService("modB"));
    assert(ctx_a.closed_before_finish.load(std::memory_order_acquire) == 0);
    assert(ctx_a.closed_sessions.load(std::memory_order_acquire) == 1);
    assert(b_err.load(std::memory_order_acquire) == 0);
    assert(b_ok.load(std::memory_order_acquire) > 0);
    assert(ctx_b.closed_sessions == 0);

    mux.unregisterService("modB");
    assert(ctx_b.closed_sessions == 1);
}

void testCrashGuard() {
    CrashModuleMap map;
    assert(map.registerModule("echo", 0x7100000000ull, 0x10000));
    assert(map.registerModule("ftpd", 0x7200000000ull, 0x40000));

    uint64_t off = 0;
    const CrashModuleEntry* mod = map.findFault(0x7100001234ull, 0x7200000010ull, &off);
    assert(mod && std::strcmp(mod->name, "echo") == 0 && off == 0x1234);

    mod = map.findFault(0x720003fffcull, 0, &off);
    assert(mod && std::strcmp(mod->name, "ftpd") == 0 && off == 0x3fffc);

    // A call through a null pointer, and a fault in a host function.
    mod = map.findFault(0, 0x7100000040ull, &off);
    assert(mod && std::strcmp(mod->name, "echo") == 0 && off == 0x40);
    mod = map.findFault(0x8000000000ull, 0x7200000080ull, &off);
    assert(mod && std::strcmp(mod->name, "ftpd") == 0 && off == 0x80);
    // The host's own fault.
    assert(!map.findFault(0x8000000000ull, 0x8000000100ull, &off));

    assert(!map.find(0x7100010000ull));
    map.unregisterModule("echo");
    assert(!map.find(0x7100001234ull));
}

void testCrashMarker() {
    const std::string crashed(64, 'a');
    const std::string updated(64, 'b');
    CrashModuleMap map;
    assert(map.registerModule("my plugin", 0x1000, 0x1000, crashed.c_str()));
    const std::string marker = std::string(CrashMarkerTag) + " " + map.find(0x1000)->sha256 + "\n";
    assert(crashMarkerApplies(marker.data(), marker.size(), crashed.c_str()));
    assert(!crashMarkerApplies(marker.data(), marker.size(), updated.c_str()));

    // Without a hash, as older builds wrote it, it applies until removed.
    const std::string old = "quarantined by plugin-host crash_guard\n";
    assert(crashMarkerApplies(old.data(), old.size(), updated.c_str()));
    assert(crashMarkerApplies("", 0, updated.c_str()));
}

} // namespace

int main() {
    testNroFormat();
    testIpcMux();
    testUnregisterWaitsForInFlightCommand();
    testUnloadPluginAWhilePluginBHandlesCommands();
    testCrashGuard();
    testCrashMarker();
    std::puts("plugin-host test: PASS");
    return 0;
}
