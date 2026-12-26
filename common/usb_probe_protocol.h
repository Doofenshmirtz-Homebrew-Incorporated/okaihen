/* SPDX-License-Identifier: MIT */
/* RAM-only CMIF report channel between usb-probe (usb.gen2 0400000000000006
 * KAC donor) and gpu-cmpt-probe. usb-probe registers an unclaimed
 * SAC-permitted service in native service space 1 (gpio first, led fallback);
 * the NRO opens it through HEN's FS-backed SM proxy and fetches the text
 * report one inline line at a time. No NAND writes. */
#pragma once

#include <stdint.h>

#define USB_PROBE_SERVICE_NAME "gpio"
#define USB_PROBE_SERVICE_FALLBACK "led"
#define USB_PROBE_SERVICE_SPACE 1u
#define USB_PROBE_LINE_MAX 160u
#define USB_PROBE_MAX_LINES 2048u
#define USB_PROBE_MAGIC 0x4B555331u /* "KUS1" */
#define USB_PROBE_VERSION 1u

enum UsbProbeCmd {
    UsbProbeCmd_Ping = 0,
    UsbProbeCmd_GetLine = 1,
    UsbProbeCmd_Exit = 2,
    UsbProbeCmd_DumpFuse = 3, // stage 2: clocked fuse dump, run AFTER stage-1 fetch
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t process_id;
    uint32_t line_count;
    uint32_t reserved;
} UsbProbePing;

typedef struct {
    uint32_t index;
    uint32_t total;
    char text[USB_PROBE_LINE_MAX];
} UsbProbeLine;

#if defined(__cplusplus)
static_assert(sizeof(UsbProbePing) == 24, "UsbProbePing layout");
static_assert(sizeof(UsbProbeLine) == 168, "UsbProbeLine layout");
#else
_Static_assert(sizeof(UsbProbePing) == 24, "UsbProbePing layout");
_Static_assert(sizeof(UsbProbeLine) == 168, "UsbProbeLine layout");
#endif
