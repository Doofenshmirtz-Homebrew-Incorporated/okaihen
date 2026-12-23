/* SPDX-License-Identifier: MIT */
/* RAM-only CMIF report channel for pcie-probe (PCIe KAC donor). */
#pragma once

#include <stdint.h>

#define PCIE_PROBE_SERVICE_NAME "pcie:log"
#define PCIE_PROBE_LINE_MAX 160u
#define PCIE_PROBE_MAX_LINES 128u
#define PCIE_PROBE_MAGIC 0x4B504349u /* "KPCI" */
#define PCIE_PROBE_VERSION 1u

enum PcieProbeCmd {
    PcieProbeCmd_Ping = 0,
    PcieProbeCmd_GetLine = 1,
    PcieProbeCmd_Exit = 2,
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t process_id;
    uint32_t line_count;
    uint32_t registered_space;
} PcieProbePing;

typedef struct {
    uint32_t index;
    uint32_t total;
    char text[PCIE_PROBE_LINE_MAX];
} PcieProbeLine;

#if defined(__cplusplus)
static_assert(sizeof(PcieProbePing) == 24, "PcieProbePing layout");
static_assert(sizeof(PcieProbeLine) == 168, "PcieProbeLine layout");
#else
_Static_assert(sizeof(PcieProbePing) == 24, "PcieProbePing layout");
_Static_assert(sizeof(PcieProbeLine) == 168, "PcieProbeLine layout");
#endif
