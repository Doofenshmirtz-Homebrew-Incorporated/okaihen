/* SPDX-License-Identifier: MIT */
/* svc-lifetime donor <-> gpu-cmpt-probe. The report and the save-before-run
 * handshake use the KHNC2 control block; this field carries the verdict. */
#pragma once

#include <stdint.h>

#define SVC_LIFETIME_ARG_PREFIX "KHL1 "

/* NvKernelRelayControl.post_fecs_state */
enum SvcLifetimeVerdict {
    SvcLifetimeVerdict_Unknown = 0,
    SvcLifetimeVerdict_Clean = 1,
    SvcLifetimeVerdict_Anomaly = 2,
};
