/* SPDX-License-Identifier: ISC
 * <switch.h> for host tests of the plugin server: libnx's own IPC formats
 * and syscall prototypes, without the headers that need the console's libc.
 */
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

extern "C" {
#include <switch/types.h>
#include <switch/result.h>
#include <switch/kernel/svc.h>
#include <switch/sf/hipc.h>
#include <switch/sf/cmif.h>

typedef struct { void* handle; } Thread;
typedef struct { u32 tag; } Mutex;
typedef struct Service Service;

inline void mutexInit(Mutex* m) { m->tag = 0; }
void mutexLock(Mutex* m);
void mutexUnlock(Mutex* m);
Result threadCreate(Thread* t, ThreadFunc entry, void* arg, void* stack_mem,
                    size_t stack_sz, int prio, int cpuid);
Result threadStart(Thread* t);
Result threadWaitForExit(Thread* t);
Result threadClose(Thread* t);
}

/* The settings client helpers are inline; the host tests never call them. */
#define serviceDispatchIn(s, id, in) ((void)(s), (void)(id), (void)sizeof(in), (Result)0)
#define serviceDispatchOut(s, id, out) ((void)(s), (void)(id), (void)sizeof(out), (Result)0)
#define serviceDispatchInOut(s, id, in, out) \
    ((void)(s), (void)(id), (void)sizeof(in), (void)sizeof(out), (Result)0)
