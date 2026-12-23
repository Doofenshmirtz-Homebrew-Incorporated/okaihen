/* SPDX-License-Identifier: MIT */
/* RAM-only CMIF report channel between bus-probe (Bus KAC donor) and
 * gpu-cmpt-probe. bus-probe registers the unused NPDM-permitted "led" service
 * in native service space 1; the NRO opens it through HEN's FS-backed SM proxy
 * and fetches the text report one inline line at a time. No NAND writes. */
#pragma once

#include <stdint.h>

#define BUS_PROBE_SERVICE_NAME "led"
#define BUS_PROBE_SERVICE_SPACE 1u
#define BUS_PROBE_LINE_MAX 160u
#define BUS_PROBE_MAX_LINES 1024u
#define BUS_PROBE_MAGIC 0x4B425350u /* "KBSP" */
#define BUS_PROBE_VERSION 1u

enum BusProbeCmd {
    BusProbeCmd_Ping = 0,
    BusProbeCmd_GetLine = 1,
    BusProbeCmd_Exit = 2,
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t process_id;
    uint32_t line_count;
    uint32_t reserved;
} BusProbePing;

typedef struct {
    uint32_t index;
    uint32_t total;
    char text[BUS_PROBE_LINE_MAX];
} BusProbeLine;

#if defined(__cplusplus)
static_assert(sizeof(BusProbePing) == 24, "BusProbePing layout");
static_assert(sizeof(BusProbeLine) == 168, "BusProbeLine layout");
#else
_Static_assert(sizeof(BusProbePing) == 24, "BusProbePing layout");
_Static_assert(sizeof(BusProbeLine) == 168, "BusProbeLine layout");
#endif
