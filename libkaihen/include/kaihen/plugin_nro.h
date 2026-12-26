/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Versioned C ABI for dynamically loaded kaiHEN .nro plugins hosted inside
 * plugin-host.nso.
 *
 * A .nro plugin links against libkaihen_nro.a and exports its descriptor via
 * KAIHEN_DEFINE_NRO_PLUGIN(...) (or implements kaihen_plugin_init directly).
 * plugin-host loads the .nro through kaiHEN's patched ldr:ro, enters it with
 * a KaihenHostApi table, and multiplexes client IPC sessions and lifecycle
 * actions (Load / Unload / Reload) without spawning extra HOS processes.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __SWITCH__
#include <switch.h>
#include "plugin.h"
#else
/* Host-side unit-test compatibility definitions. */
#ifndef KAIHEN_HOST_TEST_TYPES
#define KAIHEN_HOST_TEST_TYPES
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
typedef int64_t  s64;
typedef uint32_t Result;
typedef uint32_t Handle;
#ifndef INVALID_HANDLE
#define INVALID_HANDLE ((Handle)0)
#endif
#ifndef R_SUCCEEDED
#define R_SUCCEEDED(res) ((res) == 0)
#endif
#ifndef R_FAILED
#define R_FAILED(res) ((res) != 0)
#endif
#ifndef KAIHEN_PLUGIN_MESSAGE_SIZE
#define KAIHEN_PLUGIN_MESSAGE_SIZE 128
#endif
#ifndef HEN_PLUGIN_NAME_SIZE
#define HEN_PLUGIN_NAME_SIZE 32
#endif
typedef Result (*PluginServiceHandler)(u32 command_id, const void* input,
                                       size_t input_size, void* output,
                                       size_t* output_size, void* context);
typedef struct {
    const void* send_buf;
    size_t      send_buf_size;
    void*       recv_buf;
    size_t      recv_buf_size;
    Handle      out_copy_handle;
} PluginServiceBuffers;
typedef Result (*PluginServiceHandlerEx)(u32 command_id, const void* input,
                                         size_t input_size, void* output,
                                         size_t* output_size,
                                         PluginServiceBuffers* buffers,
                                         void* context);
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/// Current .nro plugin ABI version.
#define KAIHEN_NRO_ABI_VERSION 1u

/// Maximum plugin name length including NUL terminator (matches HEN_PLUGIN_NAME_SIZE).
#define KAIHEN_NRO_NAME_SIZE 32u

/// Open mode bits for KaihenHostApi::fs_open_file (matches FsOpenMode).
#define KAIHEN_FS_OPEN_READ   (1u << 0)
#define KAIHEN_FS_OPEN_WRITE  (1u << 1)
#define KAIHEN_FS_OPEN_APPEND (1u << 2)

/// Entry types for KaihenHostApi::fs_get_entry_type (matches FsDirEntryType).
#define KAIHEN_FS_ENTRY_DIR  0u
#define KAIHEN_FS_ENTRY_FILE 1u

/**
 * @brief Host services provided by plugin-host.nso to every loaded .nro plugin.
 *
 * The host owns the single shared heap (lazily expanded via svcSetHeapSize),
 * SM proxy session, FS root, and BSD socket client. Plugins must not close
 * borrowed handles or initialize duplicate global service sessions.
 */
typedef struct KaihenHostApi {
    u32 abi_version;   ///< Must equal KAIHEN_NRO_ABI_VERSION.
    u32 struct_size;   ///< sizeof(KaihenHostApi) as built by plugin-host.

    /* Shared heap allocator (backed by host's lazily-expanded heap). */
    void* (*alloc)(size_t size);
    void* (*calloc)(size_t nmemb, size_t size);
    void* (*realloc)(void* ptr, size_t size);
    void* (*aligned_alloc)(size_t alignment, size_t size);
    void  (*free)(void* ptr);
    Result (*heap_ensure_free)(size_t min_free_bytes);

    /* Host log output (/kaihen/logs/plugin-host.log). Dropped unless [log] sd or
       debug is on in /kaihen/config/kaihen.ini. */
    void (*log)(const char* plugin_name, const char* message);

    /* Borrowed system handles and SM lookup (do not close borrowed handles). */
    Handle (*borrow_sm_session)(void);
    Handle (*borrow_fs_root)(void);
    Handle (*borrow_fs_process)(void);
    Result (*sm_get_service)(Handle* out_handle, const char* name);

    /* SD card filesystem helpers (paths relative to SD root, e.g. "/kaihen/..."). */
    Result (*fs_open_file)(const char* path, u32 mode, void** out_file);
    Result (*fs_read_file)(void* file, u64 offset, void* buf, size_t size, size_t* out_read);
    Result (*fs_write_file)(void* file, u64 offset, const void* buf, size_t size);
    Result (*fs_get_file_size)(void* file, u64* out_size);
    Result (*fs_flush_file)(void* file);
    void   (*fs_close_file)(void* file);
    Result (*fs_create_file)(const char* path, u64 size);
    Result (*fs_delete_file)(const char* path);
    Result (*fs_create_dir)(const char* path);
    Result (*fs_delete_dir_recursively)(const char* path);
    Result (*fs_rename_file)(const char* old_path, const char* new_path);
    Result (*fs_get_entry_type)(const char* path, u32* out_type);

    /* Shared BSD socket API (initialized lazily by host on first use). */
    Result  (*bsd_ensure_init)(void);
    int     (*bsd_socket)(int domain, int type, int protocol);
    int     (*bsd_close)(int fd);
    int     (*bsd_bind)(int fd, const void* addr, u32 addrlen);
    int     (*bsd_listen)(int fd, int backlog);
    int     (*bsd_accept)(int fd, void* addr, u32* addrlen);
    int     (*bsd_connect)(int fd, const void* addr, u32 addrlen);
    int64_t (*bsd_send)(int fd, const void* buf, size_t len, int flags);
    int64_t (*bsd_recv)(int fd, void* buf, size_t len, int flags);
    int     (*bsd_setsockopt)(int fd, int level, int optname, const void* optval, u32 optlen);
    int     (*bsd_getsockopt)(int fd, int level, int optname, void* optval, u32* optlen);
    int     (*bsd_shutdown)(int fd, int how);
    int     (*bsd_poll)(void* fds, u32 nfds, int timeout_ms);
    int     (*bsd_fcntl)(int fd, int cmd, int arg);
    int     (*bsd_get_errno)(void);

    /* IPC service registration into plugin-host's session multiplexer. */
    Result (*service_register)(const char* plugin_name,
                               PluginServiceHandler handler,
                               PluginServiceHandlerEx handler_ex,
                               void* context);
    void   (*service_unregister)(const char* plugin_name);

    /* Per-plugin settings blob helpers (/kaihen/config/<plugin_name>.cfg). */
    Result (*settings_read)(const char* plugin_name, void* buf, size_t capacity, size_t* out_size);
    Result (*settings_write)(const char* plugin_name, const void* buf, size_t size);

    /* Host-tracked thread helpers (host verifies exit before ldrRoUnloadNro). */
    Result (*thread_create)(const char* plugin_name, void (*entry)(void*), void* arg,
                            size_t stack_size, int prio, void** out_thread);
    Result (*thread_join)(void* thread);
} KaihenHostApi;

/**
 * @brief Descriptor populated by a .nro plugin's kaihen_plugin_init().
 */
typedef struct KaihenPluginDesc {
    u32  abi_version;                  ///< Must equal KAIHEN_NRO_ABI_VERSION.
    u32  struct_size;                  ///< Must equal sizeof(KaihenPluginDesc).
    char name[KAIHEN_NRO_NAME_SIZE];   ///< NUL-terminated plugin name.

    /// Optional deferred init callback (called if non-NULL after descriptor validation).
    Result (*init)(const KaihenHostApi* host, void** out_context);
    /// Called before ldrRoUnloadNro; must stop all plugin threads and free state.
    void   (*shutdown)(void* context);
    /// Optional CMIF command handler (if NULL, plugin may register via service_register).
    PluginServiceHandlerEx handle_command;
    /// Optional notification when a client IPC session closes.
    void   (*on_session_closed)(u32 session_id, void* context);
    /// Plugin-owned opaque context passed to all callbacks.
    void*  context;
} KaihenPluginDesc;

/// Signature of the NRO entrypoint at image base + 0x0 (provided by libkaihen_nro.a).
typedef Result (*KaihenNroEntryFn)(const KaihenHostApi* host, KaihenPluginDesc* out);

/**
 * @brief Plugin-implemented initialization entrypoint called by libkaihen_nro.a
 *        after self-relocation, BSS zeroing, and C++ global constructors.
 */
Result kaihen_plugin_init(const KaihenHostApi* host, KaihenPluginDesc* out);

/// Returns the active KaihenHostApi pointer inside a loaded .nro plugin, or NULL.
const KaihenHostApi* kaihenNroHostApi(void);

/// Sets the active plugin name used by libkaihen_nro.a shims (e.g. pluginServiceStart).
void kaihenNroSetPluginName(const char* name);

/// Returns the active plugin name inside a loaded .nro plugin, or "".
const char* kaihenNroPluginName(void);

/**
 * @brief Helper macro to define kaihen_plugin_init() for a .nro plugin.
 *
 * @param plugin_name_str  String literal plugin name (max 31 chars).
 * @param init_fn          Optional Result (*)(const KaihenHostApi*, void**) or NULL.
 * @param shutdown_fn      Optional void (*)(void*) or NULL.
 * @param handle_cmd_fn    Optional PluginServiceHandlerEx or NULL.
 * @param on_close_fn      Optional void (*)(u32, void*) or NULL.
 */
#define KAIHEN_DEFINE_NRO_PLUGIN(plugin_name_str, init_fn, shutdown_fn, handle_cmd_fn, on_close_fn) \
    Result kaihen_plugin_init(const KaihenHostApi* host, KaihenPluginDesc* out) {                   \
        if (!host || !out || host->abi_version != KAIHEN_NRO_ABI_VERSION)                           \
            return 0x00000201u; /* LibnxError_BadInput */                                           \
        out->abi_version = KAIHEN_NRO_ABI_VERSION;                                                  \
        out->struct_size = (u32)sizeof(KaihenPluginDesc);                                           \
        {                                                                                           \
            const char* _src = (plugin_name_str);                                                   \
            size_t _i = 0;                                                                          \
            for (; _i + 1 < KAIHEN_NRO_NAME_SIZE && _src[_i] != '\0'; ++_i)                         \
                out->name[_i] = _src[_i];                                                           \
            out->name[_i] = '\0';                                                                   \
        }                                                                                           \
        kaihenNroSetPluginName(out->name);                                                          \
        out->init = NULL;                                                                           \
        out->shutdown = (shutdown_fn);                                                              \
        out->handle_command = (handle_cmd_fn);                                                      \
        out->on_session_closed = (on_close_fn);                                                     \
        out->context = NULL;                                                                        \
        Result (*_init_cb)(const KaihenHostApi*, void**) = (init_fn);                               \
        if (_init_cb)                                                                               \
            return _init_cb(host, &out->context);                                                   \
        return 0;                                                                                   \
    }

#ifdef __cplusplus
}
#endif
