/* SPDX-License-Identifier: ISC
 * Host-side unit tests for kaihen/plugin_nro.h ABI, lifecycle, and shim forwarding.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kaihen/plugin_nro.h>

/* Declared in nro_runtime.c / nro_shim_*.c (host build). */
Result _kaihen_nro_entry(const KaihenHostApi* host, KaihenPluginDesc* out);
void*  kaihenNroShimMalloc(size_t size);
void*  kaihenNroShimCalloc(size_t nmemb, size_t size);
void*  kaihenNroShimRealloc(void* ptr, size_t size);
void   kaihenNroShimFree(void* ptr);
void*  kaihenNroShimAlignedAlloc(size_t alignment, size_t size);
Handle kaihenNroShimBorrowSm(void);
Handle kaihenNroShimBorrowFsRoot(void);
Result kaihenNroShimSmGetService(Handle* out_handle, const char* name);
Result kaihenNroShimRegisterService(PluginServiceHandler handler,
                                    PluginServiceHandlerEx handler_ex,
                                    void* context);
void   kaihenNroShimUnregisterService(void);

/* ------------------------------------------------------------------------- */
/* Mock host implementation                                                  */
/* ------------------------------------------------------------------------- */

static int g_alloc_calls = 0;
static int g_calloc_calls = 0;
static int g_realloc_calls = 0;
static int g_aligned_calls = 0;
static int g_free_calls = 0;
static int g_sm_calls = 0;
static char g_last_sm_name[16] = {0};
static int g_reg_calls = 0;
static int g_unreg_calls = 0;
static char g_last_reg_name[32] = {0};
static PluginServiceHandlerEx g_registered_ex = NULL;
static void* g_registered_ctx = NULL;

static void* mock_alloc(size_t sz) { g_alloc_calls++; return malloc(sz); }
static void* mock_calloc(size_t n, size_t sz) { g_calloc_calls++; return calloc(n, sz); }
static void* mock_realloc(void* p, size_t sz) { g_realloc_calls++; return realloc(p, sz); }
static void* mock_aligned(size_t a, size_t sz) {
    g_aligned_calls++;
    void* p = NULL;
    if (posix_memalign(&p, a < sizeof(void*) ? sizeof(void*) : a, sz) != 0)
        return NULL;
    return p;
}
static void mock_free(void* p) { g_free_calls++; free(p); }
static Handle mock_borrow_sm(void) { return 0x1111u; }
static Handle mock_borrow_fs(void) { return 0x2222u; }
static Result mock_sm_get(Handle* out, const char* name) {
    g_sm_calls++;
    strncpy(g_last_sm_name, name, sizeof(g_last_sm_name) - 1);
    *out = 0x3333u;
    return 0;
}
static Result mock_svc_reg(const char* name, PluginServiceHandler h,
                           PluginServiceHandlerEx hex, void* ctx) {
    (void)h;
    g_reg_calls++;
    strncpy(g_last_reg_name, name, sizeof(g_last_reg_name) - 1);
    g_registered_ex = hex;
    g_registered_ctx = ctx;
    return 0;
}
static void mock_svc_unreg(const char* name) {
    (void)name;
    g_unreg_calls++;
    g_registered_ex = NULL;
    g_registered_ctx = NULL;
}

static KaihenHostApi make_mock_host(void) {
    KaihenHostApi api;
    memset(&api, 0, sizeof(api));
    api.abi_version = KAIHEN_NRO_ABI_VERSION;
    api.struct_size = (u32)sizeof(KaihenHostApi);
    api.alloc = mock_alloc;
    api.calloc = mock_calloc;
    api.realloc = mock_realloc;
    api.aligned_alloc = mock_aligned;
    api.free = mock_free;
    api.borrow_sm_session = mock_borrow_sm;
    api.borrow_fs_root = mock_borrow_fs;
    api.sm_get_service = mock_sm_get;
    api.service_register = mock_svc_reg;
    api.service_unregister = mock_svc_unreg;
    return api;
}

/* ------------------------------------------------------------------------- */
/* Sample plugin defined with KAIHEN_DEFINE_NRO_PLUGIN                       */
/* ------------------------------------------------------------------------- */

static int g_plugin_inits = 0;
static int g_plugin_shutdowns = 0;
static int g_plugin_closes = 0;
static int g_dummy_ctx = 42;

static Result sample_init(const KaihenHostApi* host, void** out_ctx) {
    (void)host;
    g_plugin_inits++;
    *out_ctx = &g_dummy_ctx;
    return 0;
}

static void sample_shutdown(void* ctx) {
    assert(ctx == &g_dummy_ctx);
    g_plugin_shutdowns++;
}

static Result sample_cmd(u32 cmd_id, const void* in, size_t in_sz,
                         void* out, size_t* out_sz,
                         PluginServiceBuffers* bufs, void* ctx) {
    (void)bufs;
    assert(ctx == &g_dummy_ctx);
    if (cmd_id == 1 && in && in_sz <= KAIHEN_PLUGIN_MESSAGE_SIZE) {
        memcpy(out, in, in_sz);
        *out_sz = in_sz;
        return 0;
    }
    return 0xdeadbeefu;
}

static void sample_on_close(u32 session_id, void* ctx) {
    (void)session_id;
    assert(ctx == &g_dummy_ctx);
    g_plugin_closes++;
}

KAIHEN_DEFINE_NRO_PLUGIN("echo", sample_init, sample_shutdown, sample_cmd, sample_on_close)

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_abi_invariants(void) {
    assert(KAIHEN_NRO_ABI_VERSION == 1u);
    assert(KAIHEN_NRO_NAME_SIZE == 32u);
    assert(sizeof(KaihenPluginDesc) >= 32u + 5u * sizeof(void*));
    assert(sizeof(KaihenHostApi) >= 30u * sizeof(void*));
}

static void test_entry_validation_and_lifecycle(void) {
    KaihenHostApi host = make_mock_host();
    KaihenPluginDesc desc;

    /* Bad ABI version rejected. */
    KaihenHostApi bad_host = host;
    bad_host.abi_version = 99u;
    assert(R_FAILED(_kaihen_nro_entry(&bad_host, &desc)));
    assert(kaihenNroHostApi() == NULL);

    /* Truncated struct_size rejected. */
    bad_host = host;
    bad_host.struct_size = 8u;
    assert(R_FAILED(_kaihen_nro_entry(&bad_host, &desc)));

    /* Valid init succeeds. */
    assert(R_SUCCEEDED(_kaihen_nro_entry(&host, &desc)));
    assert(g_plugin_inits == 1);
    assert(desc.abi_version == KAIHEN_NRO_ABI_VERSION);
    assert(desc.struct_size == sizeof(KaihenPluginDesc));
    assert(strcmp(desc.name, "echo") == 0);
    assert(strcmp(kaihenNroPluginName(), "echo") == 0);
    assert(desc.context == &g_dummy_ctx);
    assert(desc.handle_command == sample_cmd);
    assert(desc.on_session_closed == sample_on_close);

    /* Double init rejected while loaded. */
    assert(R_FAILED(_kaihen_nro_entry(&host, &desc)));

    /* Dispatch echo command through descriptor. */
    u8 req[4] = {1, 2, 3, 4};
    u8 rep[KAIHEN_PLUGIN_MESSAGE_SIZE] = {0};
    size_t rep_sz = 0;
    PluginServiceBuffers bufs = {0};
    assert(R_SUCCEEDED(desc.handle_command(1, req, sizeof(req), rep, &rep_sz, &bufs, desc.context)));
    assert(rep_sz == 4 && memcmp(req, rep, 4) == 0);
    assert(R_FAILED(desc.handle_command(99, NULL, 0, rep, &rep_sz, &bufs, desc.context)));

    desc.on_session_closed(7, desc.context);
    assert(g_plugin_closes == 1);

    /* Shutdown cleans up and allows re-init (reload simulation). */
    desc.shutdown(desc.context);
    assert(g_plugin_shutdowns == 1);
    assert(kaihenNroHostApi() == NULL);
    assert(kaihenNroPluginName()[0] == '\0');

    assert(R_SUCCEEDED(_kaihen_nro_entry(&host, &desc)));
    assert(g_plugin_inits == 2);
    desc.shutdown(desc.context);
    assert(g_plugin_shutdowns == 2);
}

static void test_shim_forwarding(void) {
    KaihenHostApi host = make_mock_host();
    KaihenPluginDesc desc;
    assert(R_SUCCEEDED(_kaihen_nro_entry(&host, &desc)));

    void* p = kaihenNroShimMalloc(64);
    assert(p != NULL && g_alloc_calls == 1);
    p = kaihenNroShimRealloc(p, 128);
    assert(p != NULL && g_realloc_calls == 1);
    kaihenNroShimFree(p);
    assert(g_free_calls == 1);

    void* c = kaihenNroShimCalloc(4, 16);
    assert(c != NULL && g_calloc_calls == 1);
    kaihenNroShimFree(c);
    assert(g_free_calls == 2);

    void* a = kaihenNroShimAlignedAlloc(4096, 4096);
    assert(a != NULL && (((uintptr_t)a) & 4095u) == 0 && g_aligned_calls == 1);
    kaihenNroShimFree(a);
    assert(g_free_calls == 3);

    assert(kaihenNroShimBorrowSm() == 0x1111u);
    assert(kaihenNroShimBorrowFsRoot() == 0x2222u);

    Handle h = INVALID_HANDLE;
    assert(R_SUCCEEDED(kaihenNroShimSmGetService(&h, "fsp-srv")));
    assert(h == 0x3333u && g_sm_calls == 1 && strcmp(g_last_sm_name, "fsp-srv") == 0);

    assert(R_SUCCEEDED(kaihenNroShimRegisterService(NULL, sample_cmd, &g_dummy_ctx)));
    assert(g_reg_calls == 1 && strcmp(g_last_reg_name, "echo") == 0);
    assert(g_registered_ex == sample_cmd && g_registered_ctx == &g_dummy_ctx);

    kaihenNroShimUnregisterService();
    assert(g_unreg_calls == 1 && g_registered_ex == NULL);

    desc.shutdown(desc.context);
}

int main(void) {
    test_abi_invariants();
    test_entry_validation_and_lifecycle();
    test_shim_forwarding();
    printf("test_plugin_nro: ALL PASS\n");
    return 0;
}
