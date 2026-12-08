// SPDX-License-Identifier: MIT
#include "ovl_loader.hpp"

#include <kaihen/plugin_payload.h>
#include <switch/nro.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>

extern "C" int32_t ovlCallEntrypoint(u64 entries_ptr, u64 handle, u64 entrypoint);
extern "C" volatile u64  g_ovl_nro_base;
extern "C" volatile u64  g_ovl_nro_size;
extern "C" u8            g_ovl_saved_tls[0x100];
extern "C" volatile bool g_ovl_has_saved_tls;
extern "C" void ovlLogLine(const char* line);
extern "C" char* fake_heap_end;

namespace ovlloader {

namespace {

constexpr size_t kOvlThreadStackSize = 0x20000;  // 128 KiB stack for .ovl main thread
constexpr int    kOvlThreadPriority  = 0x2c;
constexpr size_t kOvlHeapSize        = 0x600000; // 6 MiB dedicated heap (matches stock nx-ovlloader)
constexpr size_t kExpandedHeapSize   = 0xC00000; // 12 MiB process heap once an .ovl is launched

void ovlLog(const char* msg, Result rc = 0) {
    char line[160];
    const int n = std::snprintf(line, sizeof(line), "%s (rc=0x%08x)\n", msg, rc);
    if (n > 0)
        ovlLogLine(line);
}

const char kNoticeText[] =
    "nx-ovlloader-ns2 0.1.0\0"
    "kaiHEN + libinject overlay host for Switch 2.";

inline size_t pageAlign(size_t n) {
    return (n + 0xFFFu) & ~static_cast<size_t>(0xFFFu);
}

void copyStr(char* dst, size_t dst_sz, const char* src) {
    if (!dst || dst_sz == 0) return;
    const size_t n = src ? std::strlen(src) : 0;
    const size_t c = n < dst_sz - 1 ? n : dst_sz - 1;
    if (c > 0) std::memcpy(dst, src, c);
    dst[c] = '\0';
}

/// Normalizes "sdmc:/foo" -> "/foo" for fopen() under libounce fsdev or keeps as-is.
const char* normalizeSdPath(const char* path, char* buf, size_t buf_sz) {
    if (!path) return "";
    if (std::strncmp(path, "sdmc:/", 6) == 0)
        return path;
    if (path[0] == '/') {
        std::snprintf(buf, buf_sz, "sdmc:%s", path);
        return buf;
    }
    return path;
}

} // namespace

Result OvlLoader::start(VirtualFramebuffer* fb, SmVirtualizer* sm_virt,
                        const VirtServiceHandles& virt_handles,
                        Handle fs_override_handle, Handle upstream_sm_handle) {
    m_fb = fb;
    m_sm_virt = sm_virt;
    m_virt = virt_handles;
    m_fs_override = fs_override_handle;
    m_upstream_sm = upstream_sm_handle;
    m_stop.store(false, std::memory_order_release);
    mutexInit(&m_req_lock);

    m_next_path[0] = '\0';
    m_next_argv[0] = '\0';

    Result rc = threadCreate(&m_thread, threadEntry, this, nullptr,
                             kOvlThreadStackSize, kOvlThreadPriority, -2);
    if (R_FAILED(rc))
        return rc;
    rc = threadStart(&m_thread);
    if (R_FAILED(rc)) {
        threadClose(&m_thread);
        return rc;
    }
    m_thread_started = true;
    return 0;
}

void OvlLoader::initDirect(VirtualFramebuffer* fb, SmVirtualizer* sm_virt,
                           const VirtServiceHandles& virt_handles,
                           Handle fs_override_handle, Handle upstream_sm_handle,
                           Handle host_thread_handle) {
    m_fb = fb;
    m_sm_virt = sm_virt;
    m_virt = virt_handles;
    m_fs_override = fs_override_handle;
    m_upstream_sm = upstream_sm_handle;
    m_host_thread = host_thread_handle;
    m_stop.store(false, std::memory_order_release);
    mutexInit(&m_req_lock);
    m_next_path[0] = '\0';
    m_next_argv[0] = '\0';
}

Result OvlLoader::runOnce(const char* path, const char* argv_str,
                          char* out_next_path, size_t next_path_cap,
                          char* out_next_argv, size_t next_argv_cap,
                          int32_t* out_ret) {
    if (out_next_path && next_path_cap > 0) out_next_path[0] = '\0';
    if (out_next_argv && next_argv_cap > 0) out_next_argv[0] = '\0';
    const Result rc = loadAndRunOne(path, argv_str, out_ret);
    if (out_next_path && next_path_cap > 0)
        copyStr(out_next_path, next_path_cap, m_next_path);
    if (out_next_argv && next_argv_cap > 0)
        copyStr(out_next_argv, next_argv_cap, m_next_argv);
    m_next_path[0] = '\0';
    m_next_argv[0] = '\0';
    return rc;
}

void OvlLoader::stop() {
    m_stop.store(true, std::memory_order_release);
    if (m_thread_started) {
        threadWaitForExit(&m_thread);
        threadClose(&m_thread);
        m_thread_started = false;
    }
    if (m_ovl_heap) {
        free(m_ovl_heap);
        m_ovl_heap = nullptr;
        m_ovl_heap_size = 0;
    }
}

Result OvlLoader::requestLaunch(const char* path) {
    if (!path || !path[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&m_req_lock);
    copyStr(m_pending_launch, sizeof(m_pending_launch), path);
    m_has_pending_launch = true;
    mutexUnlock(&m_req_lock);
    return 0;
}

void OvlLoader::threadEntry(void* arg) {
    static_cast<OvlLoader*>(arg)->runLoop();
}

Result OvlLoader::loadAndRunOne(const char* path, const char* argv_str, int32_t* out_ret) {
    if (out_ret) *out_ret = 0;

    // Lazily expand process heap and allocate the dedicated .ovl OverrideHeap
    // only when a Switch 1 .ovl is actually launched, with graceful fallbacks
    // for Switch 2 System memory pool limits.
    if (!m_ovl_heap) {
        struct HeapTier { size_t proc_sz; size_t ovl_sz; };
        static constexpr HeapTier kTiers[] = {
            { kExpandedHeapSize, kOvlHeapSize }, // 12 MiB proc / 6 MiB ovl
            { 0x800000,          0x300000     }, //  8 MiB proc / 3 MiB ovl
            { 0x600000,          0x200000     }, //  6 MiB proc / 2 MiB ovl
        };
        size_t chosen_ovl_sz = 0x180000; // 1.5 MiB fallback inside existing 4 MiB heap
        for (const auto& t : kTiers) {
            void* heap_base = nullptr;
            const Result hrc = svcSetHeapSize(&heap_base, t.proc_sz);
            if (R_SUCCEEDED(hrc) && heap_base) {
                fake_heap_end = static_cast<char*>(heap_base) + t.proc_sz;
                chosen_ovl_sz = t.ovl_sz;
                break;
            }
        }
        m_ovl_heap = memalign(0x1000, chosen_ovl_sz);
        if (!m_ovl_heap) {
            ovlLog("m_ovl_heap alloc failed", MAKERESULT(Module_Libnx, LibnxError_OutOfMemory));
            return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        }
        m_ovl_heap_size = chosen_ovl_sz;
    }

    Result rc = kaihenPayloadRoInitialize();
    if (R_FAILED(rc)) {
        ovlLog("ldrRoInitialize failed", rc);
        return rc;
    }

    char norm_buf[512];
    const char* open_path = normalizeSdPath(path, norm_buf, sizeof(norm_buf));

    // Read NRO file from SD card via fsFsOpenFile (avoids needing fsdev cwd).
    FsFileSystem sdmc{};
    rc = fsOpenSdCardFileSystem(&sdmc);
    if (R_FAILED(rc))
        return rc;

    const char* fs_rel = (std::strncmp(open_path, "sdmc:", 5) == 0) ? (open_path + 5) : open_path;
    FsFile fd{};
    rc = fsFsOpenFile(&sdmc, fs_rel, FsOpenMode_Read, &fd);
    if (R_FAILED(rc)) {
        fsFsClose(&sdmc);
        return rc;
    }

    NroStart start_hdr{};
    NroHeader hdr{};
    u64 bytes_read = 0;
    rc = fsFileRead(&fd, 0, &start_hdr, sizeof(start_hdr), FsReadOption_None, &bytes_read);
    if (R_SUCCEEDED(rc) && bytes_read == sizeof(start_hdr)) {
        rc = fsFileRead(&fd, sizeof(start_hdr), &hdr, sizeof(hdr), FsReadOption_None, &bytes_read);
    }
    if (R_FAILED(rc) || bytes_read != sizeof(hdr) || hdr.magic != NROHEADER_MAGIC || hdr.size < sizeof(start_hdr) + sizeof(hdr)) {
        fsFileClose(&fd);
        fsFsClose(&sdmc);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    const size_t nro_alloc = pageAlign(hdr.size);
    const size_t bss_alloc = pageAlign(hdr.bss_size ? hdr.bss_size : 0x1000);
    void* nro_buf = memalign(0x1000, nro_alloc);
    void* bss_buf = memalign(0x1000, bss_alloc);
    if (!nro_buf || !bss_buf) {
        free(nro_buf);
        free(bss_buf);
        fsFileClose(&fd);
        fsFsClose(&sdmc);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    std::memset(nro_buf, 0, nro_alloc);
    std::memset(bss_buf, 0, bss_alloc);
    rc = fsFileRead(&fd, 0, nro_buf, hdr.size, FsReadOption_None, &bytes_read);
    fsFileClose(&fd);
    fsFsClose(&sdmc);
    if (R_FAILED(rc) || bytes_read != hdr.size) {
        free(nro_buf);
        free(bss_buf);
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    }

    // Patch Switch 1 libnx's hardcoded SHAREDMEMFONT_SIZE (0x1100000) in .text
    // to match Switch 2's actual pl:u SharedMemory size (from pl:u cmd 2000),
    // preventing kernel 2001-0101 (InvalidSize) in svcMapSharedMemory!
    if (m_sm_virt) {
        const u32 pl_sz = m_sm_virt->queryRealPlShmemSize();
        int patched = 0;
        if (pl_sz != 0 && pl_sz != 0x1100000u && (pl_sz & 0xFFFFu) == 0u) {
            const u32 imm16     = pl_sz >> 16;
            const u32 inv_imm16 = (~(pl_sz - 1u)) >> 16;
            const size_t t_off = hdr.segments[0].file_off;
            const size_t t_sz  = hdr.segments[0].size;
            if (t_off + t_sz <= hdr.size) {
                auto* code = static_cast<u8*>(nro_buf) + t_off;
                for (size_t off = 0; off + 4 <= t_sz; off += 4) {
                    u32 ins = 0;
                    std::memcpy(&ins, code + off, 4);
                    // MOVZ <Xd|Wd>, #0x110, LSL #16 -> 0x52a02200 / 0xd2a02200 (#0x1100000)
                    if ((ins & 0x7FFFFFE0u) == 0x52A02200u) {
                        const u32 new_ins = (ins & 0xFFE0001Fu) | ((imm16 & 0xFFFFu) << 5);
                        std::memcpy(code + off, &new_ins, 4);
                        ++patched;
                    }
                    // MOVN Wd, #0xfef0, LSL #16 -> 0x12bfde00 (#0x10fffff = 0x1100000 - 1)
                    else if ((ins & 0xFFFFFFE0u) == 0x12BFDE00u) {
                        const u32 new_ins = 0x12A00000u | ((inv_imm16 & 0xFFFFu) << 5) | (ins & 0x1Fu);
                        std::memcpy(code + off, &new_ins, 4);
                        ++patched;
                    }
                }
            }
        }
        char pmsg[96];
        std::snprintf(pmsg, sizeof(pmsg), "pl_shmem=0x%x patched=%d", pl_sz, patched);
        ovlLog(pmsg, 0);
    }

    u64 base = 0;
    rc = ldrRoLoadNro(&base,
                      static_cast<u64>(reinterpret_cast<uintptr_t>(nro_buf)), nro_alloc,
                      static_cast<u64>(reinterpret_cast<uintptr_t>(bss_buf)), bss_alloc);
    if (R_FAILED(rc)) {
        ovlLog("ldrRoLoadNro failed", rc);
        free(nro_buf);
        free(bss_buf);
        return rc;
    }
    g_ovl_nro_base = base;
    g_ovl_nro_size = nro_alloc;
    ovlLog("ldrRoLoadNro OK", 0);

    // Prepare clean per-run argv & next-load slots.
    char argv_buf[2048] = {};
    copyStr(argv_buf, sizeof(argv_buf), argv_str && argv_str[0] ? argv_str : open_path);
    m_next_path[0] = '\0';
    m_next_argv[0] = '\0';

    // Save TLS user area [0x100..0x200) across NRO execution just like nx-ovlloader,
    // and publish it for __libnx_exception_handler so crash logging has valid host _REENT.
    u8 saved_tls[0x100];
    std::memcpy(saved_tls, static_cast<const u8*>(armGetTls()) + 0x100, sizeof(saved_tls));
    std::memcpy(g_ovl_saved_tls, saved_tls, sizeof(saved_tls));
    g_ovl_has_saved_tls = true;

    // Build hbloader ConfigEntry table.
    // IMPORTANT: Switch 1 libnx _smInitialize() does NOT check "sm:" override;
    // it checks per-service EntryType_OverrideService entries in smGetServiceWrapper
    // (MAX_OVERRIDES = 32). Supply our virtualized services (vi/nvdrv/hid:sys)
    // plus HEN-proxied system services individually so .ovl binaries never hit
    // 2021-0008 (0x1015 Module_Sm NotAllowed) under mig policy!
    ConfigEntry entries[48] = {};
    int idx = 0;
    int override_count = 0;

    auto addServiceOverride = [&](const char* name, Handle h) {
        if (h == INVALID_HANDLE || override_count >= 28 || idx >= 36)
            return;
        const SmServiceName sn = smEncodeName(name);
        u64 name_u64 = 0;
        std::memcpy(&name_u64, sn.name, sizeof(name_u64));
        entries[idx++] = { EntryType_OverrideService, 0, { name_u64, static_cast<u64>(h) } };
        ++override_count;
    };

    // Keep HEN-proxied real service handles alive across this .ovl run.
    Handle proxied_handles[20];
    int proxied_count = 0;
    for (int i = 0; i < 20; ++i) proxied_handles[i] = INVALID_HANDLE;

    auto addProxiedService = [&](const char* name) {
        if (m_upstream_sm == INVALID_HANDLE || proxied_count >= 20 || override_count >= 28)
            return;
        Service up{};
        serviceCreate(&up, m_upstream_sm);
        up.own_handle = false;
        const SmServiceName sn = smEncodeName(name);
        Handle h = INVALID_HANDLE;
        const Result s_rc = serviceDispatchIn(&up, 1, sn,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &h,
        );
        if (R_SUCCEEDED(s_rc) && h != INVALID_HANDLE) {
            proxied_handles[proxied_count++] = h;
            addServiceOverride(name, h);
        }
    };

    const Handle main_thr = m_thread_started ? m_thread.handle : m_host_thread;
    entries[idx++] = { EntryType_MainThreadHandle, 0, { static_cast<u64>(main_thr), 0 } };
    entries[idx++] = { EntryType_ProcessHandle,    0, { static_cast<u64>(CUR_PROCESS_HANDLE), 0 } };
    entries[idx++] = { EntryType_AppletType,       0, { AppletType_LibraryApplet, 0 } };
    entries[idx++] = { EntryType_OverrideHeap,     EntryFlag_IsMandatory,
                       { static_cast<u64>(reinterpret_cast<uintptr_t>(m_ovl_heap)), m_ovl_heap_size } };

    // 1. Virtualized display, nvmap, hidsys, and pl:u translator (plus sm: for libounce .ovls)
    addServiceOverride("sm:",     m_virt.sm_proxy);
    // Give the .ovl its own fresh fsp-srv session via upstream SM so it doesn't
    // collide with libinject-plugin's already-converted domain fsp-srv handle.
    const int before_fs = proxied_count;
    addProxiedService("fsp-srv");
    if (proxied_count == before_fs)
        addServiceOverride("fsp-srv", m_fs_override);
    addServiceOverride("vi:m",    m_virt.vi_mgr);
    addServiceOverride("vi:s",    m_virt.vi_mgr);
    addServiceOverride("nvdrv",   m_virt.nvdrv);
    addServiceOverride("nvdrv:a", m_virt.nvdrv);
    addServiceOverride("nvdrv:s", m_virt.nvdrv);
    addServiceOverride("nvdrv:t", m_virt.nvdrv);
    addServiceOverride("hid",     m_virt.hid);
    addServiceOverride("hid:sys", m_virt.hidsys);
    addServiceOverride("pl:u",    m_virt.pl_user);
    addServiceOverride("pl:s",    m_virt.pl_user);
    addServiceOverride("fatal:u", m_virt.fatal);

    // 2. Real Switch 2 system services acquired via HEN's privileged SM proxy
    static constexpr const char* kProxiedServices[] = {
        "set", "set:sys",
        "pm:dmnt", "pm:info", "clkrst", "ts",
        "tc", "fan", "psm", "spsm",
        "spl:", "time:u", "time:s", "ns:vm",
        "lbl", "audctl",
    };
    for (const char* svc_name : kProxiedServices)
        addProxiedService(svc_name);

    {
        char msg[80];
        std::snprintf(msg, sizeof(msg), "ovl overrides=%d (proxied=%d)", override_count, proxied_count);
        ovlLog(msg, 0);
    }

    entries[idx++] = { EntryType_Argv,             0, { 0, static_cast<u64>(reinterpret_cast<uintptr_t>(argv_buf)) } };
    entries[idx++] = { EntryType_NextLoadPath,     0,
                       { static_cast<u64>(reinterpret_cast<uintptr_t>(m_next_path)),
                         static_cast<u64>(reinterpret_cast<uintptr_t>(m_next_argv)) } };
    entries[idx++] = { EntryType_LastLoadResult,   0, { static_cast<u64>(m_last_ret), 0 } };
    entries[idx++] = { EntryType_SyscallAvailableHint, 0, { 0xffffffffffffffffULL, 0x9fc1fff0007ffffULL } };
    entries[idx++] = { EntryType_RandomSeed,       0, { randomGet64(), randomGet64() } };
    entries[idx++] = { EntryType_UserIdStorage,    0, { static_cast<u64>(reinterpret_cast<uintptr_t>(&m_user_id_storage)), 0 } };
    entries[idx++] = { EntryType_HosVersion,       0, { static_cast<u64>(hosversionGet()), 0 } };
    entries[idx++] = { EntryType_EndOfList,        0, { static_cast<u64>(reinterpret_cast<uintptr_t>(kNoticeText)), sizeof(kNoticeText) } };

    if (m_fb)
        m_fb->setCurrentOverlay(open_path, true);

    {
        char emsg[144];
        std::snprintf(emsg, sizeof(emsg), "enter ovl=%.48s base=0x%llx heap=0x%llx hos=0x%x",
                      open_path,
                      static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(m_ovl_heap)),
                      hosversionGet());
        ovlLog(emsg, 0);
    }

    const int32_t ret = ovlCallEntrypoint(
        static_cast<u64>(reinterpret_cast<uintptr_t>(entries)),
        static_cast<u64>(-1LL),
        base);

    ovlLog("ovl returned", static_cast<Result>(ret));

    g_ovl_has_saved_tls = false;
    std::memcpy(static_cast<u8*>(armGetTls()) + 0x100, saved_tls, sizeof(saved_tls));

    for (int i = 0; i < proxied_count; ++i) {
        if (proxied_handles[i] != INVALID_HANDLE)
            svcCloseHandle(proxied_handles[i]);
    }

    if (m_fb)
        m_fb->setCurrentOverlay("", false);

    m_last_ret = static_cast<Result>(ret);
    if (out_ret) *out_ret = ret;

    const Result unload_rc = ldrRoUnloadNro(base);
    if (R_SUCCEEDED(unload_rc)) {
        free(nro_buf);
        free(bss_buf);
    }
    return 0;
}

void OvlLoader::runLoop() {
    while (!m_stop.load(std::memory_order_acquire)) {
        char path[512] = {};
        char argv[2048] = {};

        mutexLock(&m_req_lock);
        if (m_has_pending_launch) {
            copyStr(path, sizeof(path), m_pending_launch);
            copyStr(argv, sizeof(argv), m_pending_launch);
            m_has_pending_launch = false;
        }
        mutexUnlock(&m_req_lock);

        if (path[0] == '\0') {
            if (m_next_path[0] != '\0') {
                copyStr(path, sizeof(path), m_next_path);
                copyStr(argv, sizeof(argv), m_next_argv[0] ? m_next_argv : m_next_path);
                m_next_path[0] = '\0';
                m_next_argv[0] = '\0';
            } else {
                // Stay idle until libinject requests an overlay launch (via
                // Base Hub button or L+D-Down+RS combo), so kaiHEN bootstrap
                // never contends on fsp-srv or crashes during boot!
                svcSleepThread(50000000ULL);
                continue;
            }
        }

        int32_t ret = 0;
        const Result rc = loadAndRunOne(path, argv, &ret);
        if (R_FAILED(rc)) {
            // .ovl missing or ldr:ro not ready yet — sleep 1 s and retry rather
            // than fatal-throwing the whole plugin process.
            svcSleepThread(1000000000ULL);
        } else {
            // Brief yield before chainloading the next .ovl.
            svcSleepThread(50000000ULL);
        }
    }
}

} // namespace ovlloader
