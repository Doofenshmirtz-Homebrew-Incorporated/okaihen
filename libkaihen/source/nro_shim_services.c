/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Service, pluginRuntime, PluginService, and BSD socket forwarding shim
 * for kaiHEN .nro plugins.
 */
#include <kaihen/plugin_nro.h>
#include <string.h>

#ifdef __SWITCH__
#include <errno.h>
#include <sys/socket.h>
#include <poll.h>
#include <fcntl.h>
#include <stdarg.h>

/* ------------------------------------------------------------------------- */
/* Borrowed runtime handles                                                  */
/* ------------------------------------------------------------------------- */

Handle pluginRuntimeBorrowSmSession(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->borrow_sm_session) ? api->borrow_sm_session() : INVALID_HANDLE;
}

Handle pluginRuntimeBorrowFilesystemRoot(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->borrow_fs_root) ? api->borrow_fs_root() : INVALID_HANDLE;
}

Handle pluginRuntimeBorrowFilesystemProcess(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->borrow_fs_process) ? api->borrow_fs_process() : INVALID_HANDLE;
}

/* ------------------------------------------------------------------------- */
/* SM forwarding                                                             */
/* ------------------------------------------------------------------------- */

Result smInitialize(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->sm_get_service) ? 0 : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
}

void smExit(void) {}

Result smGetServiceOriginal(Handle* handle_out, SmServiceName name) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->sm_get_service || !handle_out)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    char str[9];
    memcpy(str, name.name, 8);
    str[8] = '\0';
    return api->sm_get_service(handle_out, str);
}

Result smGetServiceWrapper(Service* service_out, SmServiceName name) {
    if (!service_out)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    Handle handle = INVALID_HANDLE;
    Result rc = smGetServiceOriginal(&handle, name);
    if (R_SUCCEEDED(rc))
        serviceCreate(service_out, handle);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* PluginService forwarding into plugin-host's ipc_mux                       */
/* ------------------------------------------------------------------------- */

Result pluginServiceStart(PluginService* service, Handle control_session,
                          PluginServiceHandler handler, void* context) {
    (void)control_session;
    const KaihenHostApi* api = kaihenNroHostApi();
    const char* name = kaihenNroPluginName();
    if (!api || !api->service_register || !service || !handler || !name[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(service, 0, sizeof(*service));
    service->handler = handler;
    service->context = context;
    Result rc = api->service_register(name, handler, NULL, context);
    if (R_SUCCEEDED(rc))
        service->started = true;
    return rc;
}

Result pluginServiceStartEx(PluginService* service, Handle control_session,
                            PluginServiceHandlerEx handler_ex, void* context) {
    (void)control_session;
    const KaihenHostApi* api = kaihenNroHostApi();
    const char* name = kaihenNroPluginName();
    if (!api || !api->service_register || !service || !handler_ex || !name[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(service, 0, sizeof(*service));
    service->handler_ex = handler_ex;
    service->context = context;
    Result rc = api->service_register(name, NULL, handler_ex, context);
    if (R_SUCCEEDED(rc))
        service->started = true;
    return rc;
}

Result pluginServiceStop(PluginService* service) {
    if (!service || !service->started)
        return 0;
    const KaihenHostApi* api = kaihenNroHostApi();
    const char* name = kaihenNroPluginName();
    if (api && api->service_unregister && name[0])
        api->service_unregister(name);
    service->started = false;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* BSD socket forwarding                                                     */
/* ------------------------------------------------------------------------- */

static int set_bsd_errno(const KaihenHostApi* api, int rc) {
    if (rc < 0 && api && api->bsd_get_errno)
        errno = api->bsd_get_errno();
    return rc;
}

int socket(int domain, int type, int protocol) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_socket) {
        errno = ENOSYS;
        return -1;
    }
    if (api->bsd_ensure_init && R_FAILED(api->bsd_ensure_init())) {
        errno = ENETDOWN;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_socket(domain, type, protocol));
}

int bind(int fd, const struct sockaddr* addr, socklen_t addrlen) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_bind) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_bind(fd, addr, (u32)addrlen));
}

int listen(int fd, int backlog) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_listen) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_listen(fd, backlog));
}

int accept(int fd, struct sockaddr* addr, socklen_t* addrlen) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_accept) {
        errno = ENOSYS;
        return -1;
    }
    u32 len = addrlen ? (u32)*addrlen : 0;
    int rc = set_bsd_errno(api, api->bsd_accept(fd, addr, addrlen ? &len : NULL));
    if (rc >= 0 && addrlen)
        *addrlen = (socklen_t)len;
    return rc;
}

int connect(int fd, const struct sockaddr* addr, socklen_t addrlen) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_connect) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_connect(fd, addr, (u32)addrlen));
}

ssize_t send(int fd, const void* buf, size_t len, int flags) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_send) {
        errno = ENOSYS;
        return -1;
    }
    int64_t rc = api->bsd_send(fd, buf, len, flags);
    if (rc < 0 && api->bsd_get_errno)
        errno = api->bsd_get_errno();
    return (ssize_t)rc;
}

ssize_t recv(int fd, void* buf, size_t len, int flags) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_recv) {
        errno = ENOSYS;
        return -1;
    }
    int64_t rc = api->bsd_recv(fd, buf, len, flags);
    if (rc < 0 && api->bsd_get_errno)
        errno = api->bsd_get_errno();
    return (ssize_t)rc;
}

int setsockopt(int fd, int level, int optname, const void* optval, socklen_t optlen) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_setsockopt) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_setsockopt(fd, level, optname, optval, (u32)optlen));
}

int getsockopt(int fd, int level, int optname, void* optval, socklen_t* optlen) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_getsockopt) {
        errno = ENOSYS;
        return -1;
    }
    u32 len = optlen ? (u32)*optlen : 0;
    int rc = set_bsd_errno(api, api->bsd_getsockopt(fd, level, optname, optval, optlen ? &len : NULL));
    if (rc >= 0 && optlen)
        *optlen = (socklen_t)len;
    return rc;
}

int shutdown(int fd, int how) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_shutdown) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_shutdown(fd, how));
}

int close(int fd) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_close) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_close(fd));
}

int poll(struct pollfd* fds, nfds_t nfds, int timeout) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_poll) {
        errno = ENOSYS;
        return -1;
    }
    return set_bsd_errno(api, api->bsd_poll(fds, (u32)nfds, timeout));
}

int fcntl(int fd, int cmd, ...) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->bsd_fcntl) {
        errno = ENOSYS;
        return -1;
    }
    va_list ap;
    va_start(ap, cmd);
    int arg = va_arg(ap, int);
    va_end(ap);
    return set_bsd_errno(api, api->bsd_fcntl(fd, cmd, arg));
}

#else

/* Host-testable service/socket shim helpers. */
Handle kaihenNroShimBorrowSm(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->borrow_sm_session) ? api->borrow_sm_session() : INVALID_HANDLE;
}

Handle kaihenNroShimBorrowFsRoot(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->borrow_fs_root) ? api->borrow_fs_root() : INVALID_HANDLE;
}

Result kaihenNroShimSmGetService(Handle* out_handle, const char* name) {
    const KaihenHostApi* api = kaihenNroHostApi();
    if (!api || !api->sm_get_service || !out_handle || !name)
        return 0x00000201u;
    return api->sm_get_service(out_handle, name);
}

Result kaihenNroShimRegisterService(PluginServiceHandler handler,
                                    PluginServiceHandlerEx handler_ex,
                                    void* context) {
    const KaihenHostApi* api = kaihenNroHostApi();
    const char* name = kaihenNroPluginName();
    if (!api || !api->service_register || !name[0])
        return 0x00000201u;
    return api->service_register(name, handler, handler_ex, context);
}

void kaihenNroShimUnregisterService(void) {
    const KaihenHostApi* api = kaihenNroHostApi();
    const char* name = kaihenNroPluginName();
    if (api && api->service_unregister && name[0])
        api->service_unregister(name);
}

#endif
