// SPDX-License-Identifier: GPL-2.0-only
// Native Switch 2 Ultrahand-Overlay + Switch 1 .ovl compat loader host inside kaihen-overlay.
#include "ovl_host.hpp"

#include "../ovlloader/source/ovl_fb.hpp"
#include "../ovlloader/source/ovl_loader.hpp"
#include "../ovlloader/source/ovlloader_ipc.h"
#include "../ovlloader/source/vi_nv_virt.hpp"
#include "../third_party/ultrahand-ounce/include/ultrahand_ounce_backend.h"

#include <kaihen/plugin.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <new>

namespace {

ovlloader::VirtualFramebuffer* g_fb             = nullptr;
ovlloader::SmVirtualizer*      g_sm_virt        = nullptr;
ovlloader::OvlLoader*          g_ovl_loader     = nullptr;
ovlloader::VirtServiceHandles  g_virt_handles{};
bool                           g_compat_started = false;
Mutex                          g_init_lock{};
bool                           g_init_lock_ready   = false;
bool                           g_uh_thread_created = false;
Thread                         g_uh_thread{};
std::atomic<bool>              g_uh_running{false};
std::atomic<bool>              g_should_exit{false};
std::atomic<bool>              g_toggle_pending{false};
std::atomic<bool>              g_first_frame_logged{false};
kaihen::overlay::OvlLogFn      g_log_fn   = nullptr;
void*                          g_log_user = nullptr;
char                           g_next_ovl_path[512]  = {};
char                           g_next_ovl_argv[2048] = {};
char                           g_requested_path[512] = {};

void ovlLog(const char* msg) {
    if (g_log_fn && msg)
        g_log_fn(g_log_user, msg);
}

void copyBounded(char* dst, size_t dst_sz, const char* src) {
    if (!dst || dst_sz == 0) return;
    const size_t n = src ? std::strlen(src) : 0;
    const size_t c = n < dst_sz - 1 ? n : dst_sz - 1;
    if (c > 0) std::memcpy(dst, src, c);
    dst[c] = '\0';
}

bool isOvlMenuPath(const char* path) {
    if (!path || !path[0]) return false;
    const size_t len = std::strlen(path);
    static constexpr const char kSuffix[] = "ovlmenu.ovl";
    constexpr size_t kSufLen = sizeof(kSuffix) - 1;
    if (len < kSufLen) return false;
    if (std::strcmp(path + len - kSufLen, kSuffix) != 0) return false;
    return len == kSufLen || path[len - kSufLen - 1] == '/' || path[len - kSufLen - 1] == ':';
}

bool ensureCompatLoaderStarted() {
    if (g_compat_started)
        return true;
    if (!g_fb)
        return false;
    if (!g_sm_virt)
        g_sm_virt = new (std::nothrow) ovlloader::SmVirtualizer();
    if (!g_ovl_loader)
        g_ovl_loader = new (std::nothrow) ovlloader::OvlLoader();
    if (!g_sm_virt || !g_ovl_loader) {
        ovlLog("[ovlloader] OOM allocating compat loader\n");
        return false;
    }
    const Handle upstream_sm = pluginRuntimeBorrowSmSession();
    const Handle fs_root     = pluginRuntimeBorrowFilesystemRoot();
    const Result rc = g_sm_virt->start(g_fb, upstream_sm, &g_virt_handles);
    if (R_FAILED(rc)) {
        char line[96];
        std::snprintf(line, sizeof(line), "[ovlloader] SmVirtualizer::start failed rc=0x%08x\n", rc);
        ovlLog(line);
        return false;
    }
    g_ovl_loader->initDirect(g_fb, g_sm_virt, g_virt_handles, fs_root, upstream_sm, g_uh_thread.handle);
    g_compat_started = true;
    ovlLog("[ovlloader] Switch 1 .ovl compat runtime initialized\n");
    return true;
}

void ensureInitLock() {
    if (!g_init_lock_ready) {
        mutexInit(&g_init_lock);
        g_init_lock_ready = true;
    }
}

void uhThreadEntry(void*) {
    static char arg0[] = "ultrahand-ounce";
    static char arg1[] = "--skipCombo";
    char* argv[] = { arg0, arg1, nullptr };

    while (!g_should_exit.load(std::memory_order_acquire)) {
        g_next_ovl_path[0] = '\0';
        g_next_ovl_argv[0] = '\0';
        g_first_frame_logged.store(false, std::memory_order_release);

        if (g_requested_path[0] != '\0' && !isOvlMenuPath(g_requested_path)) {
            copyBounded(g_next_ovl_path, sizeof(g_next_ovl_path), g_requested_path);
            g_requested_path[0] = '\0';
        } else {
            g_requested_path[0] = '\0';
            if (g_fb)
                g_fb->setCurrentOverlay("ultrahand-ns2", true);
            const int rc = ultrahandOunceMain(2, argv);
            char line[128];
            std::snprintf(line, sizeof(line), "[ultrahand] exited rc=%d next='%s'\n",
                          rc, g_next_ovl_path);
            ovlLog(line);

            if (g_should_exit.load(std::memory_order_acquire) || g_next_ovl_path[0] == '\0')
                break;

            if (isOvlMenuPath(g_next_ovl_path)) {
                if (std::strstr(g_next_ovl_argv, "--skipCombo") != nullptr)
                    continue;
                break;
            }
        }

        char cur_path[512];
        char cur_argv[2048];
        copyBounded(cur_path, sizeof(cur_path), g_next_ovl_path);
        copyBounded(cur_argv, sizeof(cur_argv), g_next_ovl_argv);
        bool return_to_ultrahand = false;

        while (!g_should_exit.load(std::memory_order_acquire) && cur_path[0] != '\0') {
            if (!ensureCompatLoaderStarted())
                break;
            char next_path[512] = {};
            char next_argv[2048] = {};
            int32_t ovl_ret = 0;
            if (g_fb)
                g_fb->setVisible(true);
            const Result lrc = g_ovl_loader->runOnce(
                cur_path, cur_argv,
                next_path, sizeof(next_path),
                next_argv, sizeof(next_argv),
                &ovl_ret);
            char line[128];
            std::snprintf(line, sizeof(line), "[ovlloader] runOnce rc=0x%08x ret=%d next='%s'\n",
                          lrc, static_cast<int>(ovl_ret), next_path);
            ovlLog(line);
            if (R_FAILED(lrc) || next_path[0] == '\0')
                break;
            if (isOvlMenuPath(next_path)) {
                return_to_ultrahand = true;
                break;
            }
            copyBounded(cur_path, sizeof(cur_path), next_path);
            copyBounded(cur_argv, sizeof(cur_argv), next_argv);
        }

        if (!return_to_ultrahand)
            break;
    }

    if (g_fb) {
        g_fb->setVisible(false);
        g_fb->setCurrentOverlay("", false);
    }
    g_first_frame_logged.store(false, std::memory_order_release);
    g_uh_running.store(false, std::memory_order_release);
}

bool ensureUltrahandStarted(const char* direct_path = nullptr, bool* out_was_running = nullptr) {
    ensureInitLock();
    mutexLock(&g_init_lock);
    const bool already_running = g_uh_running.load(std::memory_order_acquire);
    if (out_was_running)
        *out_was_running = already_running;
    if (!already_running) {
        if (g_uh_thread_created) {
            threadWaitForExit(&g_uh_thread);
            threadClose(&g_uh_thread);
            g_uh_thread_created = false;
        }
        if (!g_fb) {
            g_fb = new (std::nothrow) ovlloader::VirtualFramebuffer();
            if (g_fb)
                g_fb->init();
        }
        copyBounded(g_requested_path, sizeof(g_requested_path), direct_path ? direct_path : "");
        if (g_fb) {
            g_should_exit.store(false, std::memory_order_release);
            g_toggle_pending.store(false, std::memory_order_release);
            g_first_frame_logged.store(false, std::memory_order_release);
            if (R_SUCCEEDED(threadCreate(&g_uh_thread, uhThreadEntry, nullptr, nullptr,
                                         0x40000, 0x2C, -2))) {
                g_uh_thread_created = true;
                g_uh_running.store(true, std::memory_order_release);
                if (R_FAILED(threadStart(&g_uh_thread))) {
                    g_uh_running.store(false, std::memory_order_release);
                    threadClose(&g_uh_thread);
                    g_uh_thread_created = false;
                }
            }
        }
    }
    const bool ready = g_uh_running.load(std::memory_order_acquire);
    mutexUnlock(&g_init_lock);
    return ready;
}

} // namespace

extern "C" {

void uhBackendSubmitFrame(const uint16_t* rgba4444, uint16_t width, uint16_t height) {
    if (!g_fb || !rgba4444 || width == 0 || height == 0)
        return;
    if (!g_first_frame_logged.exchange(true, std::memory_order_acq_rel)) {
        char line[96];
        std::snprintf(line, sizeof(line), "[ultrahand] first frame (%ux%u RGBA4444)\n",
                      static_cast<unsigned>(width), static_cast<unsigned>(height));
        ovlLog(line);
    }
    g_fb->submitSwizzledRgba4444(rgba4444, width, height);
}

void uhBackendSetVisible(bool visible) {
    if (g_fb)
        g_fb->setVisible(visible);
}

void uhBackendSetLayerPos(int16_t x, int16_t y) {
    if (g_fb)
        g_fb->setLayerPos(x, y);
}

void uhBackendGetInput(UltrahandBackendInput* out) {
    if (!out)
        return;
    std::memset(out, 0, sizeof(*out));
    if (g_fb) {
        OvlInputState in{};
        g_fb->getInput(&in);
        out->buttons     = in.buttons;
        out->lstick_x    = in.lstick_x;
        out->lstick_y    = in.lstick_y;
        out->rstick_x    = in.rstick_x;
        out->rstick_y    = in.rstick_y;
        out->swapchain_w = in.swapchain_w;
        out->swapchain_h = in.swapchain_h;
        out->visible     = g_fb->isVisible() ? 1u : 0u;
    }
    if (g_toggle_pending.exchange(false, std::memory_order_acq_rel))
        out->toggle_requested = 1u;
}

bool uhBackendShouldExit(void) {
    return g_should_exit.load(std::memory_order_acquire);
}

void uhBackendLog(const char* msg) {
    ovlLog(msg);
}

void uhBackendSetNextOverlay(const char* path, const char* args) {
    copyBounded(g_next_ovl_path, sizeof(g_next_ovl_path), path);
    copyBounded(g_next_ovl_argv, sizeof(g_next_ovl_argv), args);
}

void ovlLogLine(const char* line) {
    ovlLog(line);
}

volatile u64  g_ovl_nro_base         = 0;
volatile u64  g_ovl_nro_size         = 0;
u8            g_ovl_saved_tls[0x100] = {};
volatile bool g_ovl_has_saved_tls    = false;

} // extern "C"

namespace kaihen::overlay {

void ovlHostSetLogger(OvlLogFn fn, void* user) {
    g_log_fn   = fn;
    g_log_user = user;
}

static uint16_t g_ovl_blit_tmp[OVLLOADER_FB_MAX_PIXELS];

bool ovlHostIsVisible() {
    return g_fb && g_fb->isVisible();
}

void ovlHostGetCurrentName(char* out, size_t out_size) {
    if (!out || out_size == 0) return;
    out[0] = '\0';
    if (!g_fb) return;
    OvlDisplayState st{};
    g_fb->getDisplayState(&st);
    copyBounded(out, out_size, st.current_ovl);
}

void ovlHostPollGlobalInput(u64 buttons, s32 lx, s32 ly, s32 rx, s32 ry, bool toggle_pressed) {
    if (toggle_pressed) {
        bool was_running = false;
        if (ensureUltrahandStarted(nullptr, &was_running) && was_running) {
            g_toggle_pending.store(true, std::memory_order_release);
        }
    }
    if (g_fb) {
        OvlInputState in{};
        in.buttons          = buttons;
        in.lstick_x         = lx;
        in.lstick_y         = ly;
        in.rstick_x         = rx;
        in.rstick_y         = ry;
        in.swapchain_w      = 1280;
        in.swapchain_h      = 720;
        in.toggle_requested = toggle_pressed ? 1u : 0u;
        g_fb->updateInput(in);
    }
}

bool ovlHostBlitToRgba8888(uint32_t* dst, uint32_t dst_w, uint32_t dst_h, uint32_t dst_stride_px) {
    if (!dst || !g_fb || !g_fb->isVisible())
        return false;

    OvlFrameReply rep{};
    g_fb->copyFramebuffer(0, g_ovl_blit_tmp, sizeof(g_ovl_blit_tmp), &rep);
    if (rep.width == 0 || rep.height == 0)
        return false;

    OvlDisplayState st{};
    g_fb->getDisplayState(&st);

    const uint32_t src_w = rep.width;
    const uint32_t src_h = rep.height;
    const int32_t  ox    = static_cast<int32_t>(st.layer_x);
    const int32_t  oy    = static_cast<int32_t>(st.layer_y);

    for (uint32_t y = 0; y < src_h; ++y) {
        const int32_t dy = oy + static_cast<int32_t>(y);
        if (dy < 0 || static_cast<uint32_t>(dy) >= dst_h)
            continue;
        const uint16_t* srow = g_ovl_blit_tmp + static_cast<size_t>(y) * src_w;
        uint32_t*       drow = dst + static_cast<size_t>(dy) * dst_stride_px;
        for (uint32_t x = 0; x < src_w; ++x) {
            const int32_t dx = ox + static_cast<int32_t>(x);
            if (dx < 0 || static_cast<uint32_t>(dx) >= dst_w)
                continue;
            const uint16_t p = srow[x];
            if (p == 0)
                continue;
            const uint32_t r = (p & 0x000Fu) * 17u;
            const uint32_t g = ((p >> 4) & 0x000Fu) * 17u;
            const uint32_t b = ((p >> 8) & 0x000Fu) * 17u;
            const uint32_t a = ((p >> 12) & 0x000Fu) * 17u;
            drow[dx] = r | (g << 8) | (b << 16) | (a << 24);
        }
    }
    return true;
}

Result ovlHostHandleCommand(u32 command_id, const void* input, size_t input_size,
                            void* output, size_t* output_size,
                            PluginServiceBuffers* buffers) {
    switch (command_id) {
    case OvlLoaderCmd_GetState: {
        if (input && input_size >= sizeof(OvlInputState)) {
            OvlInputState in{};
            std::memcpy(&in, input, sizeof(in));
            if (g_fb)
                g_fb->updateInput(in);
            if (in.toggle_requested) {
                bool was_running = false;
                if (ensureUltrahandStarted(nullptr, &was_running) && was_running) {
                    g_toggle_pending.store(true, std::memory_order_release);
                }
            }
        }
        OvlDisplayState st{};
        if (g_fb)
            g_fb->getDisplayState(&st);
        std::memcpy(output, &st, sizeof(st));
        *output_size = sizeof(st);
        return 0;
    }
    case OvlLoaderCmd_GetFramebuffer: {
        u32 last_seq = 0;
        if (input && input_size >= sizeof(last_seq))
            std::memcpy(&last_seq, input, sizeof(last_seq));
        OvlFrameReply rep{};
        if (g_fb) {
            g_fb->copyFramebuffer(last_seq,
                                  buffers ? buffers->recv_buf : nullptr,
                                  buffers ? buffers->recv_buf_size : 0,
                                  &rep);
        }
        std::memcpy(output, &rep, sizeof(rep));
        *output_size = sizeof(rep);
        return 0;
    }
    case OvlLoaderCmd_LaunchOverlay: {
        char path[120] = {};
        if (input && input_size > 0) {
            const size_t n = input_size < sizeof(path) - 1 ? input_size : sizeof(path) - 1;
            std::memcpy(path, input, n);
            path[n] = '\0';
        }
        const u32 rc = ensureUltrahandStarted(path[0] ? path : nullptr)
                           ? 0u
                           : static_cast<u32>(MAKERESULT(Module_Libnx, LibnxError_NotInitialized));
        std::memcpy(output, &rc, sizeof(rc));
        *output_size = sizeof(rc);
        return 0;
    }
    case OvlLoaderCmd_SetVisible: {
        u32 mode = 2;
        if (input && input_size >= sizeof(mode))
            std::memcpy(&mode, input, sizeof(mode));
        u32 active = 0;
        bool was_running = false;
        if (mode == 0) {
            if (g_uh_running.load(std::memory_order_acquire) && g_fb) {
                if (g_fb->isVisible())
                    g_toggle_pending.store(true, std::memory_order_release);
                g_fb->setVisible(false);
            }
        } else if (ensureUltrahandStarted(nullptr, &was_running) && g_fb) {
            const bool cur = g_fb->isVisible();
            if (mode == 1) {
                if (was_running && !cur)
                    g_toggle_pending.store(true, std::memory_order_release);
                g_fb->setVisible(true);
            } else {
                if (was_running)
                    g_toggle_pending.store(true, std::memory_order_release);
            }
            active = g_fb->isVisible() ? 1u : 0u;
        }
        std::memcpy(output, &active, sizeof(active));
        *output_size = sizeof(active);
        return 0;
    }
    default:
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }
}

void ovlHostShutdown() {
    if (g_uh_thread_created) {
        g_should_exit.store(true, std::memory_order_release);
        threadWaitForExit(&g_uh_thread);
        threadClose(&g_uh_thread);
        g_uh_thread_created = false;
        g_uh_running.store(false, std::memory_order_release);
    }
    if (g_ovl_loader) {
        g_ovl_loader->stop();
        delete g_ovl_loader;
        g_ovl_loader = nullptr;
    }
    if (g_sm_virt) {
        g_sm_virt->stop();
        delete g_sm_virt;
        g_sm_virt = nullptr;
    }
    g_compat_started = false;
    delete g_fb;
    g_fb = nullptr;
}

} // namespace kaihen::overlay
