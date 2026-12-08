/* SPDX-License-Identifier: ISC
 * Host-test stand-in for <switch.h>: libnx's own types and results, and
 * opaque stand-ins for the kernel and IPC types that kaihen/plugin.h names.
 * Code that calls a service does not build against it.
 */
#pragma once
#include <switch/types.h>
#include <switch/result.h>

typedef struct Service Service;
typedef struct { void* handle; } Thread;
typedef struct { u32 tag; } Mutex;

/* The settings client helpers are inline; the host tests never call them. */
#define serviceDispatchIn(s, id, in) ((void)(s), (void)(id), (void)sizeof(in), (Result)0)
#define serviceDispatchOut(s, id, out) ((void)(s), (void)(id), (void)sizeof(out), (Result)0)
#define serviceDispatchInOut(s, id, in, out) \
    ((void)(s), (void)(id), (void)sizeof(in), (void)sizeof(out), (Result)0)
