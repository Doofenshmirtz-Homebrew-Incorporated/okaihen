/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 */
#include <kaihen/plugin_nro_support.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reent.h>

/* ------------------------------------------------------------------------- */
/* What libounce_core expects from the startup code an NRO does not have      */
/* ------------------------------------------------------------------------- */

/* Links the host's allocator even if only libounce_core allocates. The linker
 * is past libkaihen_nro.a by then and would take newlib's malloc, which has no
 * heap here. */
__attribute__((used)) static void* (*const g_link_host_malloc)(size_t) = malloc;

/* Without this, fs.o pulls in sm.o, a second copy of what the shims define. */
Handle smGetServiceOverride(SmServiceName name) {
    (void)name;
    return INVALID_HANDLE;
}

/* Without these two, random.o (for virtmem) pulls in env.o, which describes the
 * homebrew loader's environment and brings sm.o and switch_crt0.o. With no
 * loader seed, random.o asks the kernel for one. */
bool envHasRandomSeed(void) {
    return false;
}

void envGetRandomSeed(u64 out[2]) {
    out[0] = out[1] = 0;
}

/* Without this, hid.o pulls in applet.o and then env.o. 0 is what a plugin
 * process, whose applet type is None, gets too. */
u64 appletGetAppletResourceUserId(void) {
    return 0;
}

/* Thread-local variables: the thread's TLS block is laid out for the host's
 * variables, not the plugin's. Give the plugin one zeroed block for all its
 * threads. That fits g_fsPriority, the only one libounce_core brings along;
 * plugins must not use __thread themselves. Callers expect every register but
 * x0 to be kept, hence the assembly. */
__attribute__((used, aligned(16))) u8 g_kaihen_nro_tls[0x100];
__asm__(
    ".section .text.__aarch64_read_tp,\"ax\",%progbits\n"
    ".global __aarch64_read_tp\n"
    ".type __aarch64_read_tp, %function\n"
    "__aarch64_read_tp:\n"
    "    adrp x0, g_kaihen_nro_tls\n"
    "    add  x0, x0, :lo12:g_kaihen_nro_tls\n"
    "    ret\n"
    ".size __aarch64_read_tp, . - __aarch64_read_tp\n"
    ".previous\n");

/* newlib's per-thread state (errno, printf's number buffers). Host threads
 * carry it in libounce's ThreadVars, at the end of the TLS region; without this
 * hook all threads of the plugin would share one. */
struct _reent* __syscall_getreent(void);
struct _reent* __syscall_getreent(void) {
    const u8* vars = (const u8*)armGetTls() + 0x1E0;
    u32 magic;
    struct _reent* reent;
    memcpy(&magic, vars, sizeof(magic));
    memcpy(&reent, vars + 0x10, sizeof(reent));
    return magic == 0x21545624 && reent ? reent : _impure_ptr;
}

/* ------------------------------------------------------------------------- */
/* SD card, main thread and command gate                                     */
/* ------------------------------------------------------------------------- */

Result kaihenNroOpenSdCard(FsFileSystem* out) {
    Service root;
    serviceCreate(&root, pluginRuntimeBorrowFilesystemRoot());
    root.own_handle = 0; /* the host's */
    if (!serviceIsActive(&root))
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    return serviceDispatch(&root, 18, /* OpenSdCardFileSystem */
        .out_num_objects = 1,
        .out_objects = &out->s,
    );
}

static void closeEvents(KaihenNroWorker* w) {
    svcCloseHandle(w->exit_write);
    svcCloseHandle(w->exit_read);
    w->exit_write = w->exit_read = INVALID_HANDLE;
}

static void workerEntry(void* arg) {
    KaihenNroWorker* w = (KaihenNroWorker*)arg;
    w->run(w->exit_read);
}

Result kaihenNroWorkerStart(KaihenNroWorker* w, void (*run)(Handle exit_event),
                            size_t stack_size, size_t heap) {
    const KaihenHostApi* host = kaihenNroHostApi();
    memset(w, 0, sizeof(*w));
    w->run = run;
    if (heap)
        host->heap_ensure_free(heap); /* best effort: malloc reports a shortage */
    Result rc = svcCreateEvent(&w->exit_write, &w->exit_read);
    if (R_FAILED(rc))
        return rc;
    rc = host->thread_create(kaihenNroPluginName(), workerEntry, w, stack_size, 0x2C,
                             &w->thread);
    if (R_FAILED(rc))
        closeEvents(w);
    return rc;
}

void kaihenNroWorkerAccept(KaihenNroWorker* w) {
    mutexLock(&w->command_lock);
    w->accepting = true;
    mutexUnlock(&w->command_lock);
}

bool kaihenNroWorkerEnter(KaihenNroWorker* w) {
    mutexLock(&w->command_lock);
    if (w->accepting)
        return true;
    mutexUnlock(&w->command_lock);
    return false;
}

void kaihenNroWorkerLeave(KaihenNroWorker* w) {
    mutexUnlock(&w->command_lock);
}

void kaihenNroWorkerStop(KaihenNroWorker* w) {
    svcSignalEvent(w->exit_write);
    kaihenNroHostApi()->thread_join(w->thread);
    mutexLock(&w->command_lock);
    w->accepting = false;
    mutexUnlock(&w->command_lock);
    closeEvents(w);
}
