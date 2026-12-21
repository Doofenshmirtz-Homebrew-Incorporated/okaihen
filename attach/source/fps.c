/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// The game's frame rate, for Status Monitor (build/subsdk_fps only).
//
// At the module's initializer (after rtld bound every module), the game's
// modules are read from their dynamic sections. The first module that defines
// the SDK's window present (nn::gs::sdk::PresentNativeWindowBuffer, else
// nn::vi's LayerNativeWindow::PresentBuffer), which the graphics driver calls
// once per picture, has every link to it (a JUMP_SLOT, GLOB_DAT or ABS64
// relocation's slot, in a module's read-write data) pointed at
// windowPresentWatched: it notes the picture and calls the real function.
// Only without such links, two fallbacks: the links to nvnBootstrapLoader,
// whose present functions are handed out watched, and the SDK's own
// function-pointer variables for those functions (kaihenFpsPoll).
// Nothing is called on a guess: a module whose tables don't check out is left
// alone, and only defined symbols are used as the real functions.
//
// The count goes into kaihenFps (fps.h), beside the core sampler's block at
// the start of the module's data; Status Monitor reads it through ro:dmnt.
#include <string.h>
#include <switch/types.h>
#include <switch/result.h>
#include <switch/kernel/svc.h>
#include "fps.h"

#define R_AARCH64_ABS64     257
#define R_AARCH64_GLOB_DAT  1025
#define R_AARCH64_JUMP_SLOT 1026

enum { DT_NULL = 0, DT_PLTRELSZ = 2, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6, DT_RELA = 7,
       DT_RELASZ = 8, DT_STRSZ = 10, DT_JMPREL = 23 };

typedef struct { s64 tag; u64 val; } Dyn;
typedef struct { u32 name; u8 info, other; u16 shndx; u64 value, size; } Sym;
typedef struct { u64 offset, info; s64 addend; } Rela;

typedef void* (*BootstrapFn)(const char* name);
typedef void* (*GetProcFn)(void* device, const char* name);
// The watched functions take their arguments in registers; all eight argument registers are passed
// on as they came, and the watchers use no floating-point or vector register (GENERAL_REGS), so a
// function with more arguments, or with some in vector registers, gets them unchanged.
typedef u64 (*PresentFn)(u64, u64, u64, u64, u64, u64, u64, u64);
#define GENERAL_REGS __attribute__((target("general-regs-only")))

static BootstrapFn s_realBootstrap;
static GetProcFn   s_realGetProc;
static PresentFn   s_realPresent, s_realPresentSync;
static u64         s_secondStart, s_freq;

static inline u64 systemTick(void) {
    u64 tick;
    __asm__ __volatile__("mrs %0, cntpct_el0" : "=r"(tick));
    return tick;
}

static inline u64 tickFrequency(void) {
    u64 f;
    __asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(f));
    return f;
}

/// One picture shown on window key: per window, the pictures of the last second. fps is the
/// window that shows the most (a game with two windows, or one that presents a window twice,
/// is not added up); the frame times are that window's.
enum { kWindows = 4 };
static u64 s_winKey[kWindows], s_winLast[kWindows];
static u32 s_winCount[kWindows], s_wins, s_primary;

GENERAL_REGS static void notePresent(u64 key) {
    const u64 now = systemTick();
    u32 w = 0;
    while (w < s_wins && s_winKey[w] != key) w++;
    if (w == s_wins) {
        if (s_wins < kWindows) s_winKey[s_wins++] = key;
        else w = kWindows - 1;   /* (more windows than tracked: the last slot) */
    }
    __atomic_add_fetch(&kaihenFps.seq, 1, __ATOMIC_RELEASE);   /* odd: writing */
    s_winCount[w]++;
    if (w == s_primary) {
        if (s_winLast[w]) {
            const u64 d = now - s_winLast[w];
            const u32 at = kaihenFps.ticks_pos % KAIHEN_FPS_TICKS;
            kaihenFps.ticks[at] = d > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)d;
            kaihenFps.ticks_pos = (at + 1) % KAIHEN_FPS_TICKS;
        }
        kaihenFps.frames++;
    }
    s_winLast[w] = now;
    kaihenFps.last_tick = now;
    if (!s_secondStart) s_secondStart = now;
    if (now - s_secondStart >= s_freq) {
        u32 best = 0;
        for (u32 i = 0; i < kWindows; i++) {
            kaihenFps.window_fps[i] = s_winCount[i];
            if (s_winCount[i] > s_winCount[best]) best = i;
        }
        kaihenFps.fps = s_winCount[best];
        kaihenFps.windows = s_wins;
        s_primary = best;
        for (u32 i = 0; i < kWindows; i++) s_winCount[i] = 0;
        s_secondStart = now;
    }
    kaihenFps.status |= KAIHEN_FPS_PRESENTING;
    __atomic_add_fetch(&kaihenFps.seq, 1, __ATOMIC_RELEASE);   /* even: done */
}

GENERAL_REGS static u64 presentWatched(u64 queue, u64 window, u64 index, u64 x3, u64 x4, u64 x5, u64 x6, u64 x7) {
    if (!(kaihenFps.status & KAIHEN_FPS_WINDOW)) notePresent(window);   /* (counted once: the window's present if watched) */
    return s_realPresent(queue, window, index, x3, x4, x5, x6, x7);
}

GENERAL_REGS static u64 presentSyncWatched(u64 queue, u64 window, u64 index, u64 x3, u64 x4, u64 x5, u64 x6, u64 x7) {
    if (!(kaihenFps.status & KAIHEN_FPS_WINDOW)) notePresent(window);   /* (counted once: the window's present if watched) */
    return s_realPresentSync(queue, window, index, x3, x4, x5, x6, x7);
}

static void* getProcWatched(void* device, const char* name);

// The SDK's window present: what the graphics driver calls once per picture to hand the window's
// buffer to the display (nn::gs::sdk::PresentNativeWindowBuffer, else nn::vi's
// LayerNativeWindow::PresentBuffer). The SDK exports them and calls them through its own links,
// which are pointed here. Their arguments are a pointer, a number and a reference: passed through.
static PresentFn s_realWindowPresent;
GENERAL_REGS static u64 windowPresentWatched(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h) {
    notePresent(a);   /* (a: the native window) */
    return s_realWindowPresent(a, b, c, d, e, f, g, h);
}

/// What a name resolves to, with the present functions and the getter watched.
static void* watched(const char* name, void* p) {
    if (!p || !name)
        return p;
    if (!strcmp(name, "nvnDeviceGetProcAddress")) {
        if ((GetProcFn)p != getProcWatched) s_realGetProc = (GetProcFn)p;
        return (void*)getProcWatched;
    }
    if (!strcmp(name, "nvnQueuePresentTexture")) {
        if ((PresentFn)p != presentWatched) s_realPresent = (PresentFn)p;
        return (void*)presentWatched;
    }
    if (!strcmp(name, "nvnQueuePresentTextureSync")) {
        if ((PresentFn)p != presentSyncWatched) s_realPresentSync = (PresentFn)p;
        return (void*)presentSyncWatched;
    }
    return p;
}

static void* getProcWatched(void* device, const char* name) {
    if (!s_realGetProc)
        return NULL;
    return watched(name, s_realGetProc(device, name));
}

static void* bootstrapWatched(const char* name) {
    if (!s_realBootstrap)
        return NULL;
    kaihenFps.status |= KAIHEN_FPS_ASKED;
    return watched(name, s_realBootstrap(name));
}

//-----------------------------------------------------------------------------
// The game's modules, as rtld loaded them: a code region starting with a
// module's header (the word at +4 locates MOD0), then its read-only and
// read-write regions. Every address read is checked against the module's
// extent first.
//-----------------------------------------------------------------------------

typedef struct {
    uintptr_t base, end;
    const Sym* syms;  u64 nsyms;
    const char* strs; u64 strsz;
    const Rela* rela; u64 nrela;
    const Rela* plt;  u64 nplt;
} Module;

static bool inModule(const Module* m, uintptr_t a, u64 len) {
    return a >= m->base && len <= m->end - m->base && a - m->base <= (m->end - m->base) - len;
}

/// The module whose code region starts at base, if its header and tables check out.
static bool readModule(uintptr_t base, Module* m) {
    memset(m, 0, sizeof *m);
    m->base = base;
    // Its extent: the regions after the code that belong to it (code, read-only, read-write)
    uintptr_t at = base;
    for (int i = 0; i < 8; i++) {
        MemoryInfo mi; u32 page;
        if (R_FAILED(svcQueryMemory(&mi, &page, at)) || mi.addr != at)
            break;
        const u32 type = mi.type & 0xFF;
        if (type != MemType_CodeStatic && type != MemType_CodeMutable)
            break;
        if (i > 0 && (mi.perm & Perm_X))
            break;   /* the next module's code */
        at = mi.addr + mi.size;
    }
    m->end = at;
    if (!inModule(m, base, 8))
        return false;
    const u32 mod0Off = *(const u32*)(base + 4);
    const uintptr_t mod0 = base + mod0Off;
    if (!inModule(m, mod0, 8) || memcmp((const void*)mod0, "MOD0", 4))
        return false;
    const uintptr_t dyn = mod0 + (uintptr_t)(s64)*(const s32*)(mod0 + 4);
    u64 symtab = 0, strtab = 0, strsz = 0, rela = 0, relasz = 0, jmprel = 0, pltsz = 0, hash = 0;
    for (int i = 0; i < 128; i++) {
        const uintptr_t e = dyn + (uintptr_t)i * sizeof(Dyn);
        if (!inModule(m, e, sizeof(Dyn)))
            return false;
        const Dyn* d = (const Dyn*)e;
        if (d->tag == DT_NULL) break;
        switch (d->tag) {
            case DT_SYMTAB:   symtab = d->val; break;
            case DT_STRTAB:   strtab = d->val; break;
            case DT_STRSZ:    strsz  = d->val; break;
            case DT_RELA:     rela   = d->val; break;
            case DT_RELASZ:   relasz = d->val; break;
            case DT_JMPREL:   jmprel = d->val; break;
            case DT_PLTRELSZ: pltsz  = d->val; break;
            case DT_HASH:     hash   = d->val; break;
            default: break;
        }
    }
    // (the dynamic section holds offsets from the module's start: rtld adds it)
    if (!symtab || !strtab || !strsz || !inModule(m, base + strtab, strsz))
        return false;
    m->strs = (const char*)(base + strtab);
    m->strsz = strsz;
    m->syms = (const Sym*)(base + symtab);
    if (hash && inModule(m, base + hash, 8))
        m->nsyms = ((const u32*)(base + hash))[1];         /* nchain: one per symbol */
    else if (strtab > symtab)
        m->nsyms = (strtab - symtab) / sizeof(Sym);       /* (the symbols usually end where the names start) */
    if (!m->nsyms || !inModule(m, (uintptr_t)m->syms, m->nsyms * sizeof(Sym)))
        return false;
    if (rela && relasz && inModule(m, base + rela, relasz)) {
        m->rela = (const Rela*)(base + rela);
        m->nrela = relasz / sizeof(Rela);
    }
    if (jmprel && pltsz && inModule(m, base + jmprel, pltsz)) {
        m->plt = (const Rela*)(base + jmprel);
        m->nplt = pltsz / sizeof(Rela);
    }
    return true;
}

static const char* symName(const Module* m, u64 index) {
    if (index >= m->nsyms) return NULL;
    const u32 off = m->syms[index].name;
    if (off >= m->strsz) return NULL;
    const char* s = m->strs + off;
    if (!memchr(s, 0, m->strsz - off)) return NULL;
    return s;
}

/// The module's defined function whose name contains part: its address (and *full, its name), or 0.
static uintptr_t definedLike(const Module* m, const char* part, const char** full) {
    for (u64 i = 1; i < m->nsyms; i++) {
        const Sym* s = &m->syms[i];
        if (!s->shndx || !s->value || (s->info & 0xF) != 2 /* STT_FUNC */) continue;
        const char* n = symName(m, i);
        if (n && strstr(n, part) && inModule(m, m->base + s->value, 4)) {
            *full = n;
            return m->base + s->value;
        }
    }
    return 0;
}

/// The module's own definition of name: its address, or 0.
static uintptr_t definedIn(const Module* m, const char* name) {
    for (u64 i = 1; i < m->nsyms; i++) {
        const Sym* s = &m->syms[i];
        if (!s->shndx || !s->value) continue;
        const char* n = symName(m, i);
        if (n && !strcmp(n, name) && inModule(m, m->base + s->value, 4))
            return m->base + s->value;
    }
    return 0;
}

/// Points the module's links to name at to; their count.
static u32 relink(const Module* m, const char* name, uintptr_t to) {
    u32 n = 0;
    const Rela* lists[2] = { m->rela, m->plt };
    const u64 counts[2] = { m->nrela, m->nplt };
    for (int l = 0; l < 2; l++) {
        for (u64 i = 0; i < counts[l]; i++) {
            const Rela* r = &lists[l][i];
            const u32 type = (u32)r->info;
            if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64)
                continue;
            const char* sn = symName(m, r->info >> 32);
            if (!sn || strcmp(sn, name))
                continue;
            const uintptr_t slot = m->base + r->offset;
            if (!inModule(m, slot, 8) || (slot & 7))
                continue;
            MemoryInfo mi; u32 page;
            if (R_FAILED(svcQueryMemory(&mi, &page, slot)) || (mi.perm & Perm_Rw) != Perm_Rw)
                continue;   /* (not writable: left as it is) */
            __atomic_store_n((uintptr_t*)slot, to, __ATOMIC_RELEASE);
            n++;
        }
    }
    return n;
}

//-----------------------------------------------------------------------------
// The SDK's own function-pointer variables. A game that draws through the SDK's graphics
// library calls NVN through variables the SDK fills when its graphics starts (after this
// module's initializer), not through nvnBootstrapLoader. Each module's defined variable whose
// name ends with nvnQueuePresentTexture(Sync) is watched by kaihenFpsPoll: once it holds a
// function, the function is kept and the variable pointed at the present watcher.
//-----------------------------------------------------------------------------
enum { kMaxVars = 4 };
static volatile uintptr_t* s_presentVar[kMaxVars];
static bool s_presentVarSync[kMaxVars];
static u32 s_presentVars;

static bool endsWith(const char* s, const char* end) {
    const size_t a = strlen(s), b = strlen(end);
    return a >= b && !strcmp(s + a - b, end);
}

static void findPresentVars(const Module* m) {
    for (u64 i = 1; i < m->nsyms && s_presentVars < kMaxVars; i++) {
        const Sym* sy = &m->syms[i];
        if (!sy->shndx || !sy->value || (sy->info & 0xF) != 1 /* STT_OBJECT */ || sy->size != 8) continue;
        const char* n = symName(m, i);
        if (!n) continue;
        const bool sync = endsWith(n, "nvnQueuePresentTextureSync");
        if (!sync && !endsWith(n, "nvnQueuePresentTexture")) continue;
        const uintptr_t at = m->base + sy->value;
        if (!inModule(m, at, 8) || (at & 7)) continue;
        MemoryInfo mi; u32 page;
        if (R_FAILED(svcQueryMemory(&mi, &page, at)) || (mi.perm & Perm_Rw) != Perm_Rw) continue;
        s_presentVar[s_presentVars] = (volatile uintptr_t*)at;
        s_presentVarSync[s_presentVars] = sync;
        s_presentVars++;
    }
}

void kaihenFpsPoll(void) {
    for (u32 i = 0; i < s_presentVars; i++) {
        const uintptr_t cur = __atomic_load_n(s_presentVar[i], __ATOMIC_ACQUIRE);
        const uintptr_t mine = s_presentVarSync[i] ? (uintptr_t)&presentSyncWatched : (uintptr_t)&presentWatched;
        if (!cur || cur == mine) continue;
        if (s_presentVarSync[i]) s_realPresentSync = (PresentFn)cur;
        else                     s_realPresent     = (PresentFn)cur;
        __atomic_store_n(s_presentVar[i], mine, __ATOMIC_RELEASE);
        kaihenFps.status |= KAIHEN_FPS_VARIABLE;
    }
}

void kaihenFpsInit(void) {
    s_freq = tickFrequency();
    if (!s_freq) s_freq = 31250000;
    kaihenFps.version = KAIHEN_FPS_VERSION;
    __atomic_store_n(&kaihenFps.magic, KAIHEN_FPS_MAGIC, __ATOMIC_RELEASE);

    // The game's modules: code regions that start with a module header (not this one)
    enum { kMaxModules = 24 };
    static Module mods[kMaxModules];
    u32 count = 0;
    const uintptr_t self = (uintptr_t)&kaihenFpsInit;
    uintptr_t addr = 0;
    for (int steps = 0; steps < 4096 && count < kMaxModules; steps++) {
        MemoryInfo mi; u32 page;
        if (R_FAILED(svcQueryMemory(&mi, &page, addr)) || !mi.size)
            break;
        const u32 type = mi.type & 0xFF;
        if ((type == MemType_CodeStatic || type == MemType_CodeMutable) && (mi.perm & Perm_Rx) == Perm_Rx &&
            !(self >= mi.addr && self < mi.addr + mi.size)) {
            if (readModule(mi.addr, &mods[count]))
                count++;
        }
        const uintptr_t next = mi.addr + mi.size;
        if (next <= addr) break;
        addr = next;
    }
    kaihenFps.modules = count;

    // The SDK's window present, then every link to it (the first of these that has links)
    static const char* const kWindowPresent[] = { "PresentNativeWindowBuffer", "LayerNativeWindow13PresentBuffer" };
    for (u32 c = 0; c < sizeof kWindowPresent / sizeof kWindowPresent[0] && !(kaihenFps.status & KAIHEN_FPS_WINDOW); c++) {
        for (u32 i = 0; i < count; i++) {
            const char* full = NULL;
            const uintptr_t fn = definedLike(&mods[i], kWindowPresent[c], &full);
            if (!fn) continue;
            s_realWindowPresent = (PresentFn)fn;
            u32 n = 0;
            for (u32 j = 0; j < count; j++)
                n += relink(&mods[j], full, (uintptr_t)&windowPresentWatched);
            kaihenFps.links = n;
            if (n) kaihenFps.status |= KAIHEN_FPS_WINDOW;
            break;
        }
    }

    if (kaihenFps.status & KAIHEN_FPS_WINDOW)
        return;   // (counted there: nothing else of the game is changed)

    // Fallbacks. The SDK's present variables (taken over by kaihenFpsPoll once filled)...
    for (u32 i = 0; i < count; i++)
        findPresentVars(&mods[i]);
    // ...and the SDK's nvnBootstrapLoader, then every link to it
    uintptr_t real = 0;
    for (u32 i = 0; i < count && !real; i++)
        real = definedIn(&mods[i], "nvnBootstrapLoader");
    if (!real) {
        kaihenFps.status |= KAIHEN_FPS_NO_LOADER;
        return;
    }
    s_realBootstrap = (BootstrapFn)real;
    u32 linked = 0;
    for (u32 i = 0; i < count; i++) {
        linked += relink(&mods[i], "nvnBootstrapLoader", (uintptr_t)&bootstrapWatched);
    }
    kaihenFps.links = linked;
    if (linked)
        kaihenFps.status |= KAIHEN_FPS_LINKED;
}
