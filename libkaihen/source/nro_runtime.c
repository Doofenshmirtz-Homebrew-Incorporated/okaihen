/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Runtime lifecycle and self-relocation for kaiHEN .nro plugins.
 */
#include <kaihen/plugin_nro.h>
#include <string.h>

static const KaihenHostApi* g_host_api = NULL;
static char g_plugin_name[KAIHEN_NRO_NAME_SIZE] = {0};
static void (*g_user_shutdown)(void* context) = NULL;
static bool g_initialized = false;

#ifdef __SWITCH__
typedef struct {
    int64_t  d_tag;
    uint64_t d_val;
} Elf64Dyn;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} Elf64Rela;

#define DT_NULL_TAG     0
#define DT_RELA_TAG     7
#define DT_RELASZ_TAG   8
#define DT_RELAENT_TAG  9
#define DT_RELR_TAG     36
#define DT_RELRSZ_TAG   35
#define R_AARCH64_REL   1027u

typedef void (*InitFn)(void);
extern InitFn __preinit_array_start[];
extern InitFn __preinit_array_end[];
extern InitFn __init_array_start[];
extern InitFn __init_array_end[];
extern InitFn __fini_array_start[];
extern InitFn __fini_array_end[];

void _kaihen_nro_relocate(uintptr_t base, const void* dynamic) {
    const Elf64Dyn* dyn = (const Elf64Dyn*)dynamic;
    uintptr_t rela_off = 0;
    size_t rela_sz = 0;
    size_t rela_ent = sizeof(Elf64Rela);
    uintptr_t relr_off = 0;
    size_t relr_sz = 0;

    for (; dyn->d_tag != DT_NULL_TAG; ++dyn) {
        switch (dyn->d_tag) {
        case DT_RELA_TAG:    rela_off = (uintptr_t)dyn->d_val; break;
        case DT_RELASZ_TAG:  rela_sz  = (size_t)dyn->d_val; break;
        case DT_RELAENT_TAG: rela_ent = (size_t)dyn->d_val; break;
        case DT_RELR_TAG:    relr_off = (uintptr_t)dyn->d_val; break;
        case DT_RELRSZ_TAG:  relr_sz  = (size_t)dyn->d_val; break;
        default: break;
        }
    }

    if (rela_off && rela_sz && rela_ent >= sizeof(Elf64Rela)) {
        const uint8_t* p = (const uint8_t*)(base + rela_off);
        const uint8_t* end = p + rela_sz;
        for (; p < end; p += rela_ent) {
            const Elf64Rela* r = (const Elf64Rela*)p;
            if ((uint32_t)(r->r_info & 0xFFFFFFFFu) == R_AARCH64_REL) {
                *(uint64_t*)(base + r->r_offset) = (uint64_t)(base + (uintptr_t)r->r_addend);
            }
        }
    }

    if (relr_off && relr_sz) {
        const uint64_t* relr = (const uint64_t*)(base + relr_off);
        const size_t count = relr_sz / sizeof(uint64_t);
        uint64_t* where = NULL;
        for (size_t i = 0; i < count; ++i) {
            uint64_t entry = relr[i];
            if ((entry & 1u) == 0) {
                where = (uint64_t*)(base + (uintptr_t)entry);
                *where++ += (uint64_t)base;
            } else {
                for (unsigned bit = 1; bit < 64; ++bit) {
                    if (entry & (1ull << bit)) {
                        where[bit - 1] += (uint64_t)base;
                    }
                }
                where += 63;
            }
        }
    }
}

static void run_init_arrays(void) {
    for (InitFn* fn = __preinit_array_start; fn < __preinit_array_end; ++fn) {
        if (*fn) (*fn)();
    }
    for (InitFn* fn = __init_array_start; fn < __init_array_end; ++fn) {
        if (*fn) (*fn)();
    }
}

static void run_fini_arrays(void) {
    for (InitFn* fn = __fini_array_end; fn > __fini_array_start; ) {
        --fn;
        if (*fn) (*fn)();
    }
}
#endif

static void wrapped_shutdown(void* context) {
    if (g_user_shutdown) {
        g_user_shutdown(context);
        g_user_shutdown = NULL;
    }
#ifdef __SWITCH__
    run_fini_arrays();
#endif
    g_host_api = NULL;
    g_plugin_name[0] = '\0';
    g_initialized = false;
}

const KaihenHostApi* kaihenNroHostApi(void) {
    return g_host_api;
}

void kaihenNroSetPluginName(const char* name) {
    if (!name) {
        g_plugin_name[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; i + 1 < KAIHEN_NRO_NAME_SIZE && name[i] != '\0'; ++i)
        g_plugin_name[i] = name[i];
    g_plugin_name[i] = '\0';
}

const char* kaihenNroPluginName(void) {
    return g_plugin_name;
}

Result _kaihen_nro_entry(const KaihenHostApi* host, KaihenPluginDesc* out) {
    if (!host || !out ||
        host->abi_version != KAIHEN_NRO_ABI_VERSION ||
        host->struct_size < sizeof(KaihenHostApi)) {
        return 0x00000201u; /* LibnxError_BadInput */
    }
    if (g_initialized) {
        return 0x00000206u; /* LibnxError_AlreadyInitialized */
    }

    g_host_api = host;
    g_plugin_name[0] = '\0';
    g_user_shutdown = NULL;
    memset(out, 0, sizeof(*out));

#ifdef __SWITCH__
    run_init_arrays();
#endif

    Result rc = kaihen_plugin_init(host, out);
    if (R_FAILED(rc)) {
#ifdef __SWITCH__
        run_fini_arrays();
#endif
        g_host_api = NULL;
        g_plugin_name[0] = '\0';
        return rc;
    }

    if (out->abi_version != KAIHEN_NRO_ABI_VERSION ||
        out->struct_size != sizeof(KaihenPluginDesc) ||
        out->name[0] == '\0') {
        if (out->shutdown)
            out->shutdown(out->context);
#ifdef __SWITCH__
        run_fini_arrays();
#endif
        g_host_api = NULL;
        g_plugin_name[0] = '\0';
        return 0x00000201u; /* LibnxError_BadInput */
    }

    if (g_plugin_name[0] == '\0')
        kaihenNroSetPluginName(out->name);

    g_user_shutdown = out->shutdown;
    out->shutdown = wrapped_shutdown;
    g_initialized = true;
    return 0;
}
