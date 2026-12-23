// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Shared CMIF command IDs and reply layouts for am-helper
// (0400000000000023), the am-signed KAC donor that registers "appletAE" in
// native service space 2 and exposes a process-activity control port. Used by
// the am-helper NSO (C++) and the gpu-cmpt-probe NRO client (C), so the
// definitions stay C and C++ compatible.
#include <switch/types.h>
#include <switch/result.h>

#define AM_HELPER_MAGIC         0x414D484Cu /* "AMHL" */
#define AM_HELPER_SPACE         2u          /* stock am registers appletAE only in space 1 */
#define AM_HELPER_SERVICE_NAME  "appletAE"

/* PulseProcessActivity clamps its requested pause to this range (ms). */
#define AM_HELPER_PULSE_MIN_MS  1u
#define AM_HELPER_PULSE_MAX_MS  200u

typedef enum AmHelperCmd {
    AmHelperCmd_Ping                 = 0, /* out: AmHelperPingReply */
    AmHelperCmd_SetProcessActivity   = 1, /* in: u32 paused + 1 copy process handle */
    AmHelperCmd_Exit                 = 2, /* unregisters appletAE and exits the donor */
    AmHelperCmd_PulseProcessActivity = 3, /* in: u32 duration_ms + 1 copy process handle;
                                           * out: AmHelperPulseReply. Pauses the target then
                                           * unconditionally resumes it from am-helper's own
                                           * process, so a frozen caller cannot deadlock. */
} AmHelperCmd;

typedef struct AmHelperPingReply {
    u32 magic;      /* AM_HELPER_MAGIC */
    u32 reserved;
    u64 process_id; /* am-helper's own PID */
} AmHelperPingReply;

typedef struct AmHelperPulseReply {
    Result pause_rc;   /* svcSetProcessActivity(target, Paused) */
    Result resume_rc;  /* svcSetProcessActivity(target, Runnable) */
    u64    elapsed_ns; /* measured pause+resume span inside am-helper */
} AmHelperPulseReply;

#if defined(__cplusplus)
#define AM_HELPER_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define AM_HELPER_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

AM_HELPER_STATIC_ASSERT(sizeof(AmHelperPingReply) == 16, "AmHelperPingReply layout");
AM_HELPER_STATIC_ASSERT(sizeof(AmHelperPulseReply) == 16, "AmHelperPulseReply layout");

#undef AM_HELPER_STATIC_ASSERT
