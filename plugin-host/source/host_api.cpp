// SPDX-License-Identifier: GPL-2.0-only
#include "host_api.hpp"
#include "../../hen/source/config.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <kaihen/plugin.h>

extern "C" {
extern char* fake_heap_start;
extern char* fake_heap_end;
}

namespace plugin_host {

namespace {

constexpr size_t InitialHeapSize = 0x200000;   // 2 MiB at boot (low pool pressure)
constexpr size_t HeapStepSize    = 0x200000;   // 2 MiB lazy growth step
constexpr size_t MaxHeapSize     = 0x1000000;  // 16 MiB cap
constexpr size_t MaxTrackedThreads = 32;
constexpr char HostLogPath[] = "/kaihen/logs/plugin-host.log";
/// A log larger than this is started afresh.
constexpr s64 MaxHostLogSize = 0x100000;

struct TrackedThread {
    bool active;
    char plugin_name[KAIHEN_NRO_NAME_SIZE];
    Thread thread;
    void (*entry)(void*);
    void* arg;
};

struct HostState {
    IpcMux* mux = nullptr;
    FsFileSystem sd = {};
    bool sd_open = false;
    /// [log] sd or debug, read once at start.
    bool log_events = false;
    bool bsd_ready = false;
    size_t current_heap_size = InitialHeapSize;
    Mutex heap_lock = {};
    Mutex sd_lock = {};
    Mutex bsd_lock = {};
    Mutex thread_lock = {};
    TrackedThread threads[MaxTrackedThreads] = {};
    KaihenHostApi api = {};
};

HostState g_state;

void* apiAlloc(size_t size) { return std::malloc(size); }
void* apiCalloc(size_t n, size_t size) { return std::calloc(n, size); }
void* apiRealloc(void* ptr, size_t size) { return std::realloc(ptr, size); }
void* apiAlignedAlloc(size_t alignment, size_t size) { return memalign(alignment, size); }
void  apiFree(void* ptr) { std::free(ptr); }

Result apiHeapEnsureFree(size_t min_free_bytes) {
    return hostApiEnsureHeapFree(min_free_bytes);
}

void ensureParentDirLocked(const char* path) {
    char tmp[FS_MAX_PATH] = {};
    size_t len = std::strlen(path);
    if (len >= sizeof(tmp)) return;
    std::memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)fsFsCreateDirectory(&g_state.sd, tmp);
            tmp[i] = '/';
        }
    }
}

void writeLogLine(const char* plugin_name, const char* message) {
    if (!g_state.sd_open || !message) return;
    mutexLock(&g_state.sd_lock);
    ensureParentDirLocked(HostLogPath);
    char line[320] = {};
    const int n = std::snprintf(line, sizeof(line), "[%s] %s\n",
                                (plugin_name && plugin_name[0]) ? plugin_name : "host",
                                message);
    if (n > 0) {
        const size_t bytes = static_cast<size_t>(n) < sizeof(line)
                                 ? static_cast<size_t>(n)
                                 : sizeof(line) - 1;
        FsFile f = {};
        if (R_FAILED(fsFsOpenFile(&g_state.sd, HostLogPath,
                                  FsOpenMode_Write | FsOpenMode_Append, &f))) {
            if (R_SUCCEEDED(fsFsCreateFile(&g_state.sd, HostLogPath, 0, 0))) {
                (void)fsFsOpenFile(&g_state.sd, HostLogPath,
                                   FsOpenMode_Write | FsOpenMode_Append, &f);
            }
        }
        if (serviceIsActive(&f.s)) {
            s64 sz = 0;
            if (R_SUCCEEDED(fsFileGetSize(&f, &sz)) && sz >= 0) {
                if (sz > MaxHostLogSize && R_SUCCEEDED(fsFileSetSize(&f, 0))) sz = 0;
                (void)fsFileWrite(&f, sz, line, bytes, FsWriteOption_Flush);
            }
            fsFileClose(&f);
        }
    }
    mutexUnlock(&g_state.sd_lock);
}

void apiLog(const char* plugin_name, const char* message) {
    if (g_state.log_events) writeLogLine(plugin_name, message);
}

Handle apiBorrowSm() { return pluginRuntimeBorrowSmSession(); }
Handle apiBorrowFsRoot() { return pluginRuntimeBorrowFilesystemRoot(); }
Handle apiBorrowFsProcess() { return pluginRuntimeBorrowFilesystemProcess(); }

Result apiSmGetService(Handle* out_handle, const char* name) {
    if (!out_handle || !name || !name[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const Handle sm_h = pluginRuntimeBorrowSmSession();
    if (sm_h == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service sm = {};
    serviceCreate(&sm, sm_h);
    sm.own_handle = false;
    const SmServiceName enc = smEncodeName(name);
    return serviceDispatchIn(&sm, 1 /* GetServiceHandle */, enc,
        .out_handle_attrs = {SfOutHandleAttr_HipcMove},
        .out_handles = out_handle);
}

bool validSdPath(const char* path) {
    return path && path[0] == '/' && std::strlen(path) < FS_MAX_PATH;
}

Result apiFsOpenFile(const char* path, u32 mode, void** out_file) {
    if (!g_state.sd_open || !validSdPath(path) || !out_file)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_file = nullptr;
    auto* f = static_cast<FsFile*>(std::calloc(1, sizeof(FsFile)));
    if (!f) return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsOpenFile(&g_state.sd, path, mode, f);
    mutexUnlock(&g_state.sd_lock);
    if (R_FAILED(rc)) {
        std::free(f);
        return rc;
    }
    *out_file = f;
    return 0;
}

Result apiFsReadFile(void* file, u64 offset, void* buf, size_t size, size_t* out_read) {
    if (!file || (!buf && size > 0))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    u64 bytes_read = 0;
    const Result rc = fsFileRead(static_cast<FsFile*>(file), static_cast<s64>(offset),
                                 buf, size, FsReadOption_None, &bytes_read);
    if (out_read) *out_read = static_cast<size_t>(bytes_read);
    return rc;
}

Result apiFsWriteFile(void* file, u64 offset, const void* buf, size_t size) {
    if (!file || (!buf && size > 0))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return fsFileWrite(static_cast<FsFile*>(file), static_cast<s64>(offset),
                       buf, size, FsWriteOption_None);
}

Result apiFsGetFileSize(void* file, u64* out_size) {
    if (!file || !out_size)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 sz = 0;
    const Result rc = fsFileGetSize(static_cast<FsFile*>(file), &sz);
    if (R_SUCCEEDED(rc)) *out_size = sz > 0 ? static_cast<u64>(sz) : 0;
    return rc;
}

Result apiFsFlushFile(void* file) {
    if (!file) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return fsFileFlush(static_cast<FsFile*>(file));
}

void apiFsCloseFile(void* file) {
    if (!file) return;
    fsFileClose(static_cast<FsFile*>(file));
    std::free(file);
}

Result apiFsCreateFile(const char* path, u64 size) {
    if (!g_state.sd_open || !validSdPath(path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsCreateFile(&g_state.sd, path, static_cast<s64>(size), 0);
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiFsDeleteFile(const char* path) {
    if (!g_state.sd_open || !validSdPath(path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsDeleteFile(&g_state.sd, path);
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiFsCreateDir(const char* path) {
    if (!g_state.sd_open || !validSdPath(path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsCreateDirectory(&g_state.sd, path);
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiFsDeleteDirRecursively(const char* path) {
    if (!g_state.sd_open || !validSdPath(path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsDeleteDirectoryRecursively(&g_state.sd, path);
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiFsRenameFile(const char* old_path, const char* new_path) {
    if (!g_state.sd_open || !validSdPath(old_path) || !validSdPath(new_path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsRenameFile(&g_state.sd, old_path, new_path);
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiFsGetEntryType(const char* path, u32* out_type) {
    if (!g_state.sd_open || !validSdPath(path) || !out_type)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    FsDirEntryType t = FsDirEntryType_Dir;
    mutexLock(&g_state.sd_lock);
    const Result rc = fsFsGetEntryType(&g_state.sd, path, &t);
    mutexUnlock(&g_state.sd_lock);
    if (R_SUCCEEDED(rc)) *out_type = static_cast<u32>(t);
    return rc;
}

Result apiBsdEnsureInit() {
    mutexLock(&g_state.bsd_lock);
    Result rc = 0;
    if (!g_state.bsd_ready) {
        rc = socketInitializeDefault();
        if (R_SUCCEEDED(rc))
            g_state.bsd_ready = true;
    }
    mutexUnlock(&g_state.bsd_lock);
    return rc;
}

int apiBsdSocket(int d, int t, int p) { return R_SUCCEEDED(apiBsdEnsureInit()) ? socket(d, t, p) : -1; }
int apiBsdClose(int fd) { return close(fd); }
int apiBsdBind(int fd, const void* a, u32 l) { return bind(fd, static_cast<const struct sockaddr*>(a), l); }
int apiBsdListen(int fd, int b) { return listen(fd, b); }
int apiBsdAccept(int fd, void* a, u32* l) {
    socklen_t sl = l ? static_cast<socklen_t>(*l) : 0;
    int r = accept(fd, static_cast<struct sockaddr*>(a), l ? &sl : nullptr);
    if (l) *l = static_cast<u32>(sl);
    return r;
}
int apiBsdConnect(int fd, const void* a, u32 l) { return connect(fd, static_cast<const struct sockaddr*>(a), l); }
int64_t apiBsdSend(int fd, const void* b, size_t l, int f) { return send(fd, b, l, f); }
int64_t apiBsdRecv(int fd, void* b, size_t l, int f) { return recv(fd, b, l, f); }
int apiBsdSetsockopt(int fd, int lvl, int opt, const void* val, u32 len) { return setsockopt(fd, lvl, opt, val, len); }
int apiBsdGetsockopt(int fd, int lvl, int opt, void* val, u32* len) {
    socklen_t sl = len ? static_cast<socklen_t>(*len) : 0;
    int r = getsockopt(fd, lvl, opt, val, len ? &sl : nullptr);
    if (len) *len = static_cast<u32>(sl);
    return r;
}
int apiBsdShutdown(int fd, int how) { return shutdown(fd, how); }
int apiBsdPoll(void* fds, u32 nfds, int timeout_ms) { return poll(static_cast<struct pollfd*>(fds), nfds, timeout_ms); }
int apiBsdFcntl(int fd, int cmd, int arg) { return fcntl(fd, cmd, arg); }
int apiBsdGetErrno() { return errno; }

Result apiServiceRegister(const char* name, PluginServiceHandler h,
                          PluginServiceHandlerEx hex, void* ctx) {
    if (!g_state.mux) return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    return g_state.mux->registerService(name, h, hex, nullptr, ctx);
}

void apiServiceUnregister(const char* name) {
    if (g_state.mux) g_state.mux->unregisterService(name);
}

Result apiSettingsRead(const char* plugin_name, void* buf, size_t capacity, size_t* out_size) {
    if (!g_state.sd_open || !plugin_name || !plugin_name[0] || !buf || !out_size)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_size = 0;
    char path[128] = {};
    std::snprintf(path, sizeof(path), "/kaihen/config/%s.cfg", plugin_name);
    FsFile f = {};
    mutexLock(&g_state.sd_lock);
    Result rc = fsFsOpenFile(&g_state.sd, path, FsOpenMode_Read, &f);
    if (R_SUCCEEDED(rc)) {
        s64 sz = 0;
        rc = fsFileGetSize(&f, &sz);
        if (R_SUCCEEDED(rc) && sz > 0) {
            const size_t want = static_cast<size_t>(sz) < capacity ? static_cast<size_t>(sz) : capacity;
            u64 rd = 0;
            rc = fsFileRead(&f, 0, buf, want, FsReadOption_None, &rd);
            if (R_SUCCEEDED(rc)) *out_size = static_cast<size_t>(rd);
        }
        fsFileClose(&f);
    }
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

Result apiSettingsWrite(const char* plugin_name, const void* buf, size_t size) {
    if (!g_state.sd_open || !plugin_name || !plugin_name[0] || (!buf && size > 0))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    char path[128] = {};
    std::snprintf(path, sizeof(path), "/kaihen/config/%s.cfg", plugin_name);
    mutexLock(&g_state.sd_lock);
    ensureParentDirLocked(path);
    (void)fsFsDeleteFile(&g_state.sd, path);
    Result rc = fsFsCreateFile(&g_state.sd, path, static_cast<s64>(size), 0);
    if (R_SUCCEEDED(rc)) {
        FsFile f = {};
        rc = fsFsOpenFile(&g_state.sd, path, FsOpenMode_Write, &f);
        if (R_SUCCEEDED(rc)) {
            if (size > 0)
                rc = fsFileWrite(&f, 0, buf, size, FsWriteOption_Flush);
            fsFileClose(&f);
        }
    }
    mutexUnlock(&g_state.sd_lock);
    return rc;
}

void trackedThreadTrampoline(void* arg) {
    auto* slot = static_cast<TrackedThread*>(arg);
    if (slot && slot->entry)
        slot->entry(slot->arg);
}

Result apiThreadCreate(const char* plugin_name, void (*entry)(void*), void* arg,
                       size_t stack_size, int prio, void** out_thread) {
    if (!plugin_name || !plugin_name[0] || !entry || !out_thread)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_thread = nullptr;
    const size_t stack = stack_size ? stack_size : 0x8000;
    const int priority = prio ? prio : 0x2C;

    mutexLock(&g_state.thread_lock);
    TrackedThread* slot = nullptr;
    for (auto& t : g_state.threads) {
        if (!t.active) {
            slot = &t;
            break;
        }
    }
    if (!slot) {
        mutexUnlock(&g_state.thread_lock);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    std::memset(slot, 0, sizeof(*slot));
    slot->active = true;
    std::snprintf(slot->plugin_name, sizeof(slot->plugin_name), "%s", plugin_name);
    slot->entry = entry;
    slot->arg = arg;
    Result rc = threadCreate(&slot->thread, trackedThreadTrampoline, slot, nullptr,
                             stack, priority, -2);
    if (R_SUCCEEDED(rc)) {
        rc = threadStart(&slot->thread);
        if (R_FAILED(rc)) threadClose(&slot->thread);
    }
    if (R_FAILED(rc)) {
        std::memset(slot, 0, sizeof(*slot));
        mutexUnlock(&g_state.thread_lock);
        return rc;
    }
    *out_thread = slot;
    mutexUnlock(&g_state.thread_lock);
    return 0;
}

Result apiThreadJoin(void* handle) {
    if (!handle) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    auto* slot = static_cast<TrackedThread*>(handle);
    if (!slot->active) return 0;
    const Result rc = threadWaitForExit(&slot->thread);
    mutexLock(&g_state.thread_lock);
    if (slot->active) {
        threadClose(&slot->thread);
        std::memset(slot, 0, sizeof(*slot));
    }
    mutexUnlock(&g_state.thread_lock);
    return rc;
}

} // namespace

Result hostApiInitialize(IpcMux* mux) {
    g_state.mux = mux;
    mutexInit(&g_state.heap_lock);
    mutexInit(&g_state.sd_lock);
    mutexInit(&g_state.bsd_lock);
    mutexInit(&g_state.thread_lock);

    const Handle fs_root_h = pluginRuntimeBorrowFilesystemRoot();
    if (fs_root_h == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service root = {};
    serviceCreate(&root, fs_root_h);
    root.own_handle = false;
    Result rc = serviceDispatch(&root, 18 /* OpenSdCardFileSystem */,
        .out_num_objects = 1,
        .out_objects = &g_state.sd.s);
    if (R_FAILED(rc))
        return rc;
    g_state.sd_open = true;

    static KaihenConfig config;
    KaihenConfigProblems problems;
    if (R_SUCCEEDED(loadKaihenConfig(fs_root_h, &config, &problems)))
        g_state.log_events = config.log_sd || config.log_debug;

    KaihenHostApi& a = g_state.api;
    a.abi_version               = KAIHEN_NRO_ABI_VERSION;
    a.struct_size               = sizeof(KaihenHostApi);
    a.alloc                     = apiAlloc;
    a.calloc                    = apiCalloc;
    a.realloc                   = apiRealloc;
    a.aligned_alloc             = apiAlignedAlloc;
    a.free                      = apiFree;
    a.heap_ensure_free          = apiHeapEnsureFree;
    a.log                       = apiLog;
    a.borrow_sm_session         = apiBorrowSm;
    a.borrow_fs_root            = apiBorrowFsRoot;
    a.borrow_fs_process         = apiBorrowFsProcess;
    a.sm_get_service            = apiSmGetService;
    a.fs_open_file              = apiFsOpenFile;
    a.fs_read_file              = apiFsReadFile;
    a.fs_write_file             = apiFsWriteFile;
    a.fs_get_file_size          = apiFsGetFileSize;
    a.fs_flush_file             = apiFsFlushFile;
    a.fs_close_file             = apiFsCloseFile;
    a.fs_create_file            = apiFsCreateFile;
    a.fs_delete_file            = apiFsDeleteFile;
    a.fs_create_dir             = apiFsCreateDir;
    a.fs_delete_dir_recursively = apiFsDeleteDirRecursively;
    a.fs_rename_file            = apiFsRenameFile;
    a.fs_get_entry_type         = apiFsGetEntryType;
    a.bsd_ensure_init           = apiBsdEnsureInit;
    a.bsd_socket                = apiBsdSocket;
    a.bsd_close                 = apiBsdClose;
    a.bsd_bind                  = apiBsdBind;
    a.bsd_listen                = apiBsdListen;
    a.bsd_accept                = apiBsdAccept;
    a.bsd_connect               = apiBsdConnect;
    a.bsd_send                  = apiBsdSend;
    a.bsd_recv                  = apiBsdRecv;
    a.bsd_setsockopt            = apiBsdSetsockopt;
    a.bsd_getsockopt            = apiBsdGetsockopt;
    a.bsd_shutdown              = apiBsdShutdown;
    a.bsd_poll                  = apiBsdPoll;
    a.bsd_fcntl                 = apiBsdFcntl;
    a.bsd_get_errno             = apiBsdGetErrno;
    a.service_register          = apiServiceRegister;
    a.service_unregister        = apiServiceUnregister;
    a.settings_read             = apiSettingsRead;
    a.settings_write            = apiSettingsWrite;
    a.thread_create             = apiThreadCreate;
    a.thread_join               = apiThreadJoin;
    return 0;
}

void hostApiExit() {
    mutexLock(&g_state.bsd_lock);
    if (g_state.bsd_ready) {
        socketExit();
        g_state.bsd_ready = false;
    }
    mutexUnlock(&g_state.bsd_lock);

    mutexLock(&g_state.sd_lock);
    if (g_state.sd_open) {
        fsFsClose(&g_state.sd);
        g_state.sd_open = false;
    }
    mutexUnlock(&g_state.sd_lock);
}

const KaihenHostApi* hostApiTable() {
    return &g_state.api;
}

FsFileSystem* hostApiSdCard() {
    return g_state.sd_open ? &g_state.sd : nullptr;
}

void hostApiJoinPluginThreads(const char* plugin_name) {
    if (!plugin_name || !plugin_name[0]) return;
    for (auto& slot : g_state.threads) {
        if (slot.active && std::strcmp(slot.plugin_name, plugin_name) == 0) {
            (void)apiThreadJoin(&slot);
        }
    }
}

void hostApiLog(const char* tag, const char* message) {
    apiLog(tag, message);
}

void hostApiLogProblem(const char* tag, const char* message) {
    writeLogLine(tag, message);
}

Result hostApiEnsureHeapFree(size_t min_free_bytes) {
    if (min_free_bytes == 0) return 0;
    mutexLock(&g_state.heap_lock);
    Result rc = 0;

    // Probe with memalign for an actual contiguous page-aligned block so
    // heap fragmentation never fools us, while reused space causes zero growth.
    void* probe = memalign(0x1000, min_free_bytes);
    if (probe) {
        std::free(probe);
        mutexUnlock(&g_state.heap_lock);
        return 0;
    }

    while (g_state.current_heap_size < MaxHeapSize) {
        size_t next = g_state.current_heap_size + HeapStepSize;
        if (next > MaxHeapSize) next = MaxHeapSize;
        void* addr = nullptr;
        rc = svcSetHeapSize(&addr, next);
        if (R_FAILED(rc)) break;
        g_state.current_heap_size = next;
        fake_heap_end = static_cast<char*>(addr) + next;
        probe = memalign(0x1000, min_free_bytes);
        if (probe) {
            std::free(probe);
            rc = 0;
            break;
        }
    }
    mutexUnlock(&g_state.heap_lock);
    return rc;
}

} // namespace plugin_host
