// SPDX-License-Identifier: MIT
// Service stand-in fallback (for non-core services denied with 0x1015).
// Uses upper half of the 0x4E55xxxx virtual handle space so start.S fast-path
// automatically traps all IPC/event/close SVCs on stand-in handles.
// Included by both source/main.c and tests/standin_test.c so host tests exercise
// the exact production code.
#pragma once

#define STOOD_HANDLE_BASE 0x4E558000u
#define STOOD_HANDLE_MASK 0xFFFF8000u
#define STOOD_MAX         64u

static struct {
    char name[9];
    u8   calls[256];
} g_stood[STOOD_MAX] = {};
static u32 g_stood_count = 0;
static u32 g_stood_objects = 0;
static u32 g_stood_handles = 0;
static struct {
    u8 kind;
    u8 index;
} g_stood_of[1024] = {};

static bool is_stood_handle(Handle h) {
    return (h & STOOD_HANDLE_MASK) == STOOD_HANDLE_BASE;
}

static Handle stood_alloc_handle(void) {
    __atomic_store_n(&g_subsdk_has_vhandles, 1u, __ATOMIC_RELEASE);
    const u32 seq = 1u + (__atomic_fetch_add(&g_stood_handles, 1u, __ATOMIC_RELAXED) % 0x7FFEu);
    return STOOD_HANDLE_BASE | seq;
}

static void stood_set_handle(Handle h, char kind, u32 index) {
    g_stood_of[h & 1023u].kind = (u8)kind;
    g_stood_of[h & 1023u].index = (u8)index;
}

static bool standin_never_stood(const char* name) {
    static const char* const core[] = {
        "nv", "vi:", "vi2:", "dispdrv", "gsv", "hid", "fsp", "applet", "aud",
        "ldr", "sm:", "lm", "apm", "set", "time", "pl:", "ro:", "pm:"
    };
    for (size_t i = 0; i < sizeof(core) / sizeof(core[0]); i++) {
        if (s_strncmp(name, core[i], s_strlen(core[i])) == 0)
            return true;
    }
    return false;
}

// Allow SDK probe fallbacks (e.g. bsd:s / bsd:a -> bsd:u, nsd:a -> nsd:u,
// mii:e -> mii:u) to see the real 0x1015 instead of immediately handing out a dummy handle.
static bool standin_other_form_likely(const char* name) {
    size_t stem = 0;
    while (stem < 8 && name[stem] && name[stem] != ':') stem++;
    for (u32 i = 0; i < g_extra_sac_count; i++) {
        const char* e = g_extra_sac[i];
        size_t estem = 0;
        while (estem < 8 && e[estem] && e[estem] != ':' && e[estem] != '*') estem++;
        if (estem == stem && stem > 0 && s_strncmp(e, name, stem) == 0 && s_strcmp(e, name) != 0)
            return true;
    }
    const char* suffix = name + stem;
    return s_strcmp(suffix, ":a") == 0 || s_strcmp(suffix, ":s") == 0 ||
           s_strcmp(suffix, ":sys") == 0 || s_strcmp(suffix, ":m") == 0 ||
           s_strcmp(suffix, ":r") == 0 || s_strcmp(suffix, ":e") == 0;
}

static const u8* stood_find_magic(const u8* m, const char magic[4]) {
    for (u32 o = 8; o < 0xF0; o += 4) {
        if (m[o] == (u8)magic[0] && m[o + 1] == (u8)magic[1] &&
            m[o + 2] == (u8)magic[2] && m[o + 3] == (u8)magic[3])
            return m + o;
    }
    return NULL;
}

static u32 stood_result(const char* service, bool first, u32 in_bytes, bool reads) {
    if (s_strncmp(service, "bcat", 4) == 0 && !first && in_bytes >= 0x40u && !reads)
        return 0x147au;
    return 0u;
}

static bool stood_plain_reply(const char* service, u32 cmd, u32* out0, u32* out1) {
    *out0 = 0;
    *out1 = 0;
    if (s_strncmp(service, "bsd", 3) == 0) {
        static u32 bsd_events = 0;
        switch (cmd) {
        case 0u: case 1u: case 28u: case 32u: case 33u: case 36u:
        case 19u: case 20u: case 21u: case 22u: case 23u: case 26u:
            break;
        case 31u: // EventFd
            *out0 = 100u + (__atomic_fetch_add(&bsd_events, 1u, __ATOMIC_RELAXED) & 0xFFFu);
            break;
        case 24u: // DuplicateSocket
            *out0 = 8u;
            break;
        case 25u: // RecvMMsg / non-blocking EAGAIN
            *out0 = 0xFFFFFFFFu;
            *out1 = 35u;
            break;
        case 5u: case 6u: // Select / Poll: pace polling loops cleanly
            rawSvcSleepThread(20000000);
            break;
        default: // ENETDOWN (50)
            *out0 = 0xFFFFFFFFu;
            *out1 = 50u;
            break;
        }
        return true;
    }
    if (s_strncmp(service, "sfdnsres", 8) == 0) {
        *out0 = 1u;
        return true;
    }
    return s_strncmp(service, "nsd", 3) == 0;
}

static Handle standin_create(const char* name) {
    if (!name || !name[0])
        return INVALID_HANDLE;
    char key[9] = {};
    for (u32 k = 0; k < 8 && name[k]; k++) {
        if ((u8)name[k] < 0x20u || (u8)name[k] >= 0x7Fu)
            return INVALID_HANDLE;
        key[k] = name[k];
    }
    if (standin_never_stood(key) || standin_other_form_likely(key))
        return INVALID_HANDLE;

    spin_lock(&g_lock);
    u32 idx = STOOD_MAX;
    for (u32 i = 0; i < g_stood_count; i++) {
        if (s_strcmp(g_stood[i].name, key) == 0) {
            idx = i;
            // Reset per-command burst limiter so reopening the same service gets fresh handles.
            s_memset(g_stood[idx].calls, 0, sizeof(g_stood[idx].calls));
            break;
        }
    }
    if (idx == STOOD_MAX) {
        if (g_stood_count >= STOOD_MAX) {
            spin_unlock(&g_lock);
            return INVALID_HANDLE;
        }
        idx = g_stood_count++;
        s_memset(&g_stood[idx], 0, sizeof(g_stood[idx]));
        for (u32 k = 0; k < 8 && key[k]; k++)
            g_stood[idx].name[k] = key[k];
    }
    const Handle h = stood_alloc_handle();
    stood_set_handle(h, 'n', idx);
    spin_unlock(&g_lock);
    return h;
}

static Result handle_stood_ipc(u8* m, Handle h) {
    const u32 kind = g_stood_of[h & 1023u].kind;
    const u32 idx = g_stood_of[h & 1023u].index % STOOD_MAX;
    const char* service = g_stood[idx].name;
    const u32 w0 = rd32(m);
    const u32 w1 = rd32(m + 4);
    const u32 type = w0 & 0xFFFFu;
    const u8* q = stood_find_magic(m, "SFCI");
    const bool tipc = !q && type >= 16u;
    const bool domain = !tipc && kind == 'd';
    const bool control = !tipc && (type == 5u || type == 7u);
    const u32 cmd = q ? rd32(q + 8) : (tipc ? (type - 16u) : ~0u);
    if (type == 2u || type == 15u)
        return 0xF601u;

    Handle copy = INVALID_HANDLE;
    Handle move = INVALID_HANDLE;
    u32 word = 0, object = 0, result = 0, out0 = 0, out1 = 0;
    const bool plain = !control && stood_plain_reply(service, cmd, &out0, &out1);
    if (control) {
        if (cmd == 0u) {
            word = 0x100u;
            stood_set_handle(h, 'd', idx);
        } else if (cmd == 1u || cmd == 2u || cmd == 4u) {
            move = stood_alloc_handle();
        } else if (cmd == 3u) {
            word = 0xFFFFu;
        }
    } else {
        u8* calls = &g_stood[idx].calls[cmd & 255u];
        const bool reads = (((w0 >> 24) & 15u) != 0u) || (((w0 >> 28) & 15u) != 0u) || (((w1 >> 10) & 15u) != 0u);
        const u8* dom = (domain && q && (size_t)(q - m) >= 16u) ? (q - 16u) : NULL;
        const bool first = dom ? (rd32(dom + 4) == 0x100u) : (kind == 'n');
        const u32 in_bytes = dom ? ((u32)dom[2] | ((u32)dom[3] << 8))
                           : q   ? ((w1 & 0x3FFu) * 4u - (u32)(q - m - 8))
                           : tipc ? ((w1 & 0x3FFu) * 4u) : 0u;
        result = stood_result(service, first, in_bytes, reads);
        if (domain && !reads && !result && !plain)
            object = 0x100u * (2u + (__atomic_fetch_add(&g_stood_objects, 1u, __ATOMIC_RELAXED) & 0x3FFFu));
        if (*calls < 4u && !reads && !result && !plain) {
            (*calls)++;
            copy = stood_alloc_handle();
            if (!domain)
                move = stood_alloc_handle();
        }
    }
    if (copy != INVALID_HANDLE)
        stood_set_handle(copy, 's', idx);
    if (move != INVALID_HANDLE)
        stood_set_handle(move, control ? (domain ? 'd' : 'n') : 's', idx);

    s_memset(m, 0, 0x100);
    u32 o = 8u;
    if (copy != INVALID_HANDLE || move != INVALID_HANDLE) {
        wr32(m + 8, ((copy != INVALID_HANDLE ? 1u : 0u) << 1) | ((move != INVALID_HANDLE ? 1u : 0u) << 5));
        o = 12u;
        if (copy != INVALID_HANDLE) { wr32(m + o, copy); o += 4u; }
        if (move != INVALID_HANDLE) { wr32(m + o, move); o += 4u; }
    }
    if (tipc) {
        wr32(m + o, result);
        if (plain) {
            wr32(m + o + 4u, out0);
            wr32(m + o + 8u, out1);
        }
    } else {
        u8* d = m + ((o + 15u) & ~15u);
        if (domain && !control) {
            wr32(d, object ? 1u : 0u);
            d += 16u;
        }
        wr32(d, CMIF_OUT_MAGIC);
        wr32(d + 8, result);
        wr32(d + 16, control ? word : (plain ? out0 : object));
        if (plain)
            wr32(d + 20, out1);
    }
    wr32(m + 4, ((copy != INVALID_HANDLE || move != INVALID_HANDLE) ? 0x80000000u : 0u) | ((0xF0u - o) / 4u));
    return 0u;
}
