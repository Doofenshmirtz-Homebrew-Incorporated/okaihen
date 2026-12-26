// SPDX-License-Identifier: MIT
// CUDA cubin parser and QMD v3.0 (compute class 0xC7C0) launch setup for the
// launcher (cubin_run.c, probe_sass_poc.c).
// Needs only fixed-width integer types, so it is also tested on a PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CUBIN_MAX_PARAMS   32u
#define CUBIN_CBANK_SIZE   0x200u     // kaihen_test helper below
#define CUBIN_CBANK_MAX    0x1200u    // 0x160 + CUDA's 4 KiB parameter limit
#define CUBIN_CONST3_MAX   0x10000u   // hardware constant buffer limit
#define CUBIN_SHARED_MAX   (100u * 1024u)
#define CUBIN_SHARED_WINDOW 0xfe000000u  // SET_SHADER_SHARED_MEMORY_WINDOW
#define CUBIN_LOCAL_WINDOW  0xff000000u

typedef struct {
    char name[128];
    const uint8_t* text;      // points into the cubin image
    uint32_t text_size;       // multiple of 16 (one SM 8.x instruction)
    uint32_t reg_count;       // EIATTR_REGCOUNT
    uint32_t barriers;        // EIATTR_NUM_BARRIERS
    uint32_t shared_size;     // static __shared__ bytes
    const uint8_t* const0;    // initial c[0x0] contents
    uint32_t const0_size;
    const uint8_t* const3;    // __constant__ data, c[0x3]
    uint32_t const3_size;
    uint32_t param_base;      // c[0x0] offset of the first parameter
    uint32_t param_size;      // total parameter bytes
    uint32_t param_count;
    struct {
        uint16_t offset;      // relative to param_base
        uint16_t size;
    } params[CUBIN_MAX_PARAMS]; // indexed by ordinal
    char error[160];          // why cubin_parse() failed
} CubinInfo;

static inline uint16_t cubin_rd16(const uint8_t* p) {
    uint16_t v; memcpy(&v, p, sizeof(v)); return v;
}
static inline uint32_t cubin_rd32(const uint8_t* p) {
    uint32_t v; memcpy(&v, p, sizeof(v)); return v;
}
static inline uint64_t cubin_rd64(const uint8_t* p) {
    uint64_t v; memcpy(&v, p, sizeof(v)); return v;
}
static inline bool cubin_range_ok(uint64_t off, uint64_t len, uint64_t size) {
    return off <= size && len <= size - off;
}

#define CUBIN_FAIL(...) \
    do { snprintf(out->error, sizeof(out->error), __VA_ARGS__); return false; } while (0)

// .nv.info item: u8 format, u8 attribute, u16 value-or-size. Only format 4
// (EIFMT_SVAL) is followed by a payload. In the global .nv.info, items name
// their kernel by symbol index; pass sym = 0 for a per-kernel section.
static inline bool cubin_parse_info(const uint8_t* info, size_t size, uint32_t sym,
                                    CubinInfo* out) {
    size_t p = 0;
    while (size - p >= 4u) {
        const uint8_t fmt = info[p], attr = info[p + 1u];
        const uint16_t len = cubin_rd16(info + p + 2u);
        p += 4u;
        if (fmt != 4u) {
            if (sym == 0u && attr == 0x4cu)          // NUM_BARRIERS (byte value)
                out->barriers = len & 0xffu;
            continue;
        }
        if (len > size - p)
            CUBIN_FAIL("damaged .nv.info");
        const uint8_t* v = info + p;
        p += len;
        if (sym != 0u) {
            if (len < 8u || cubin_rd32(v) != sym)
                continue;
            const uint32_t val = cubin_rd32(v + 4);
            if (attr == 0x2fu)                       // REGCOUNT
                out->reg_count = val;
            else if ((attr == 0x11u || attr == 0x12u) && val != 0u) // FRAME/MIN_STACK
                CUBIN_FAIL("kernel needs %u bytes of stack (local memory not supported)", val);
        } else if (attr == 0x0au && len >= 8u) {     // PARAM_CBANK {sym, off, size}
            out->param_base = cubin_rd16(v + 4);
            out->param_size = cubin_rd16(v + 6);
        } else if (attr == 0x17u && len >= 12u) {    // KPARAM_INFO {idx, ord, off, flags}
            const uint16_t ord = cubin_rd16(v + 4);
            if (ord >= CUBIN_MAX_PARAMS)
                CUBIN_FAIL("more than %u kernel arguments", CUBIN_MAX_PARAMS);
            out->params[ord].offset = cubin_rd16(v + 6);
            out->params[ord].size = (uint16_t)(cubin_rd32(v + 8) >> 18);
            if (out->param_count < ord + 1u)
                out->param_count = ord + 1u;
        }
    }
    return true;
}

typedef struct { const char* name; uint32_t type, info; uint64_t off, size; } CubinSection;

static inline bool cubin_section(const uint8_t* data, size_t size, uint16_t i, CubinSection* s) {
    const uint64_t shoff = cubin_rd64(data + 40);
    const uint8_t* sh = data + shoff + (size_t)i * 64u;
    const uint8_t* str = data + shoff + (size_t)cubin_rd16(data + 62) * 64u;
    const uint32_t name = cubin_rd32(sh);
    if (name >= cubin_rd64(str + 32))
        return false;
    s->name = (const char*)(data + cubin_rd64(str + 24) + name);
    s->type = cubin_rd32(sh + 4);
    s->info = cubin_rd32(sh + 44);
    s->off = cubin_rd64(sh + 24);
    s->size = cubin_rd64(sh + 32);
    return s->type == 8u /* NOBITS */ || cubin_range_ok(s->off, s->size, size);
}

// "<prefix><kernel>" test.
static inline bool cubin_is(const char* name, const char* prefix, const char* kernel) {
    const size_t n = strlen(prefix);
    return strncmp(name, prefix, n) == 0 && strcmp(name + n, kernel) == 0;
}

// Select one kernel. kernel == NULL needs a cubin with exactly one. Anything
// this launcher cannot set up is refused, with the reason in out->error.
static inline bool cubin_parse(const uint8_t* data, size_t size, const char* kernel,
                               size_t max_text, CubinInfo* out) {
    memset(out, 0, sizeof(*out));
    if (size < 64u || memcmp(data, "\x7f" "ELF\x02", 5) != 0 || cubin_rd16(data + 18) != 190u)
        CUBIN_FAIL("not a cubin");
    const uint64_t shoff = cubin_rd64(data + 40);
    const uint16_t shnum = cubin_rd16(data + 60), shstrndx = cubin_rd16(data + 62);
    if (cubin_rd16(data + 58) != 64u || shstrndx >= shnum ||
        !cubin_range_ok(shoff, (uint64_t)shnum * 64u, size))
        CUBIN_FAIL("damaged section table");
    const uint8_t* str_sh = data + shoff + (size_t)shstrndx * 64u;
    const uint64_t str_off = cubin_rd64(str_sh + 24), str_size = cubin_rd64(str_sh + 32);
    if (!cubin_range_ok(str_off, str_size, size) || str_size == 0u ||
        data[str_off + str_size - 1u] != 0u)
        CUBIN_FAIL("damaged section names");

    CubinSection s;
    uint32_t sym = 0;
    for (uint16_t i = 1; i < shnum; i++) {
        if (!cubin_section(data, size, i, &s))
            CUBIN_FAIL("damaged section %u", i);
        if (strncmp(s.name, ".text.", 6) != 0 || (kernel && strcmp(s.name + 6, kernel) != 0))
            continue;
        if (out->text)
            CUBIN_FAIL("several kernels in this cubin; name one");
        if (strlen(s.name + 6) >= sizeof(out->name))
            CUBIN_FAIL("kernel name too long");
        if (s.type != 1u || s.size == 0u || (s.size & 15u) != 0u)
            CUBIN_FAIL("damaged code section");
        if (s.size > max_text)
            CUBIN_FAIL("code is %llu bytes, limit %zu", (unsigned long long)s.size, max_text);
        strcpy(out->name, s.name + 6);
        out->text = data + s.off;
        out->text_size = (uint32_t)s.size;
        sym = s.info & 0xffffffu;
    }
    if (!out->text)
        CUBIN_FAIL("kernel '%s' not found", kernel ? kernel : "(any)");

    for (uint16_t i = 1; i < shnum; i++) {
        cubin_section(data, size, i, &s);
        if (s.size == 0u)
            continue;
        const bool rel = s.type == 4u || s.type == 9u;
        const char* target = !rel ? "" : s.name + (s.type == 4u ? 5 : 4);
        if (strcmp(s.name, ".nv.info") == 0 || cubin_is(s.name, ".nv.info.", out->name)) {
            if (!cubin_parse_info(data + s.off, (size_t)s.size, s.name[8] ? 0u : sym, out))
                return false;
        } else if (cubin_is(s.name, ".nv.constant0.", out->name)) {
            out->const0 = data + s.off;
            out->const0_size = (uint32_t)s.size;
            if (s.size > CUBIN_CBANK_MAX)
                CUBIN_FAIL("argument bank too large");
        } else if (strcmp(s.name, ".nv.constant3") == 0) {
            out->const3 = data + s.off;
            out->const3_size = (uint32_t)s.size;
            if (s.size > CUBIN_CONST3_MAX)
                CUBIN_FAIL("__constant__ data over 64 KiB");
        } else if (cubin_is(s.name, ".nv.shared.", out->name)) {
            if (s.size > CUBIN_SHARED_MAX)
                CUBIN_FAIL("shared memory over 100 KiB");
            out->shared_size = (uint32_t)s.size;
        } else if ((rel && (cubin_is(target, ".text.", out->name) ||
                            strncmp(target, ".nv.constant", 12) == 0)) ||
                   strncmp(s.name, ".nv.global", 10) == 0 ||
                   (!rel && strncmp(s.name, ".nv.constant", 12) == 0 &&
                    strncmp(s.name, ".nv.constant0.", 14) != 0)) {
            CUBIN_FAIL("needs '%s' (global variables and calls are not supported)", s.name);
        }
    }
    if (out->reg_count == 0u || out->reg_count > 255u)
        CUBIN_FAIL("no register count");
    if (out->param_count != 0u &&
        (out->param_base < 0x160u ||
         !cubin_range_ok(out->param_base, out->param_size, CUBIN_CBANK_MAX)))
        CUBIN_FAIL("unknown argument layout");
    for (uint32_t i = 0; i < out->param_count; i++)
        if (!cubin_range_ok(out->params[i].offset, out->params[i].size, out->param_size))
            CUBIN_FAIL("damaged argument table");
    return true;
}
#undef CUBIN_FAIL

// Bytes of c[0x0] to bind.
static inline uint32_t cubin_bank_size(const CubinInfo* cub) {
    uint32_t n = cub->param_base + cub->param_size;
    if (n < cub->const0_size) n = cub->const0_size;
    if (n < 0x160u) n = 0x160u;
    return (n + 0xffu) & ~0xffu;
}

// Everything in c[0x0] except the arguments (CUDA ABI): block size at 0x0,
// grid size at 0xc, shared-window address at 0x18. The rest stays zero.
static inline void cubin_init_bank(const CubinInfo* cub, uint8_t* bank,
                                   const uint32_t grid[3], const uint32_t block[3]) {
    const uint64_t window = CUBIN_SHARED_WINDOW;
    memset(bank, 0, cubin_bank_size(cub));
    if (cub->const0)
        memcpy(bank, cub->const0, cub->const0_size);
    memcpy(bank, block, 12);
    memcpy(bank + 0xc, grid, 12);
    memcpy(bank + 0x18, &window, 8);
}

static inline void cubin_qmd_bits(uint32_t qmd[64], uint32_t lo, uint32_t n, uint64_t val) {
    for (uint32_t i = 0; i < n; i++) {
        const uint32_t m = 1u << ((lo + i) & 31u);
        if ((val >> i) & 1u) qmd[(lo + i) >> 5] |= m; else qmd[(lo + i) >> 5] &= ~m;
    }
}

// Bind constant buffer i (NVC6C0_QMDV03_00_CONSTANT_BUFFER_*(i)).
static inline void cubin_qmd_bind_cb(uint32_t qmd[64], uint32_t i, uint64_t va, uint32_t size) {
    cubin_qmd_bits(qmd, 640u + i, 1, 1);
    cubin_qmd_bits(qmd, 1024u + i * 64u, 49, va);
    cubin_qmd_bits(qmd, 1075u + i * 64u, 13, (size + 15u) >> 4);
}
static inline void cubin_qmd_bind_cb0(uint32_t qmd[64], uint64_t va, uint32_t size) {
    cubin_qmd_bind_cb(qmd, 0, va, size);
}

// Smallest per-SM shared memory partition that holds `bytes`, as the QMD
// encodes it (KiB / 4 + 1).
static inline uint32_t cubin_smem_config(uint32_t bytes) {
    static const uint8_t kib[] = { 0, 8, 16, 32, 64, 100 };
    uint32_t i = 0;
    while (i < sizeof(kib) - 1u && bytes > kib[i] * 1024u) i++;
    return kib[i] / 4u + 1u;
}

// Same fields and values as nak_fill_qmd() in the console's Vulkan driver.
static inline void cubin_fill_qmd(uint32_t qmd[64], const CubinInfo* cub, uint64_t code_va,
                                  const uint32_t grid[3], const uint32_t block[3]) {
    memset(qmd, 0, 64u * sizeof(uint32_t));
    cubin_qmd_bits(qmd, 134, 1, 1);
    cubin_qmd_bits(qmd, 378, 1, 1);             // API_VISIBLE_CALL_LIMIT = NO_CHECK
    cubin_qmd_bits(qmd, 384, 32, grid[0]);
    cubin_qmd_bits(qmd, 416, 16, grid[1]);
    cubin_qmd_bits(qmd, 448, 16, grid[2]);
    const uint32_t smem = (cub->shared_size + 0xffu) & ~0xffu;
    cubin_qmd_bits(qmd, 544, 18, smem);         // SHARED_MEMORY_SIZE
    cubin_qmd_bits(qmd, 562, 6, cubin_smem_config(smem));
    cubin_qmd_bits(qmd, 569, 6, 0x1a);          // MAX_SM_CONFIG = 100 KiB
    cubin_qmd_bits(qmd, 657, 6,                 // TARGET: as many groups as fit
                   smem ? cubin_smem_config(CUBIN_SHARED_MAX / smem * smem) : 1u);
    cubin_qmd_bits(qmd, 580, 4, 3);             // QMD_MAJOR_VERSION
    cubin_qmd_bits(qmd, 592, 16, block[0]);
    cubin_qmd_bits(qmd, 608, 16, block[1]);
    cubin_qmd_bits(qmd, 624, 16, block[2]);
    cubin_qmd_bits(qmd, 648, 9, cub->reg_count);
    cubin_qmd_bits(qmd, 763, 5, cub->barriers);
    cubin_qmd_bits(qmd, 1536, 49, code_va);
}

// Fill constant bank 0 for kaihen_test(in, out, magic, n)
// (tools/cuda13.5/kaihen_test.cu). Returns false for any other signature.
static inline bool cubin_fill_params(const CubinInfo* cub, uint8_t* bank,
                                     uint64_t in_va, uint64_t out_va,
                                     uint32_t magic, uint32_t n) {
    const void* args[4] = { &in_va, &out_va, &magic, &n };
    static const uint16_t sizes[4] = { 8, 8, 4, 4 };
    const uint32_t grid[3] = { 1, 1, 1 }, block[3] = { n, 1, 1 };
    if (cub->param_count != 4u || cubin_bank_size(cub) > CUBIN_CBANK_SIZE)
        return false;
    for (uint32_t i = 0; i < 4u; i++)
        if (cub->params[i].size != sizes[i])
            return false;
    cubin_init_bank(cub, bank, grid, block);
    for (uint32_t i = 0; i < 4u; i++)
        memcpy(bank + cub->param_base + cub->params[i].offset, args[i], sizes[i]);
    return true;
}
