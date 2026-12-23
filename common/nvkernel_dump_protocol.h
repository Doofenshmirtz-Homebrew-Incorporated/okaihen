/* SPDX-License-Identifier: MIT */
/* RAM-only relay protocol between nvkernel-probe and gpu-cmpt-probe:
 * srepo:u shared-memory pool frames (KHNK1 text report, KHNB2 binary chunks)
 * plus one control block (KHNC2) reserved in the last logger slot for the
 * text-ready / per-chunk acknowledgement handshake. No NAND writes. */
#pragma once

#include <stdint.h>

#define NVKERNEL_RELAY_HEADER_RESERVE 0x10u
#define NVKERNEL_RELAY_CHUNK_META_MAX 64u
#define NVKERNEL_RELAY_CTL_MAGIC "KHNC2"
#define NVKERNEL_RELAY_CTL_MAGIC_LEN 6u
#define NVKERNEL_RELAY_TEXT_MAGIC "KHNK1:"
#define NVKERNEL_RELAY_BIN_MAGIC "KHNB2:"

enum NvKernelRelayPhase {
    NvKernelRelayPhase_Init = 0,
    NvKernelRelayPhase_TextReady = 1,
    NvKernelRelayPhase_BinaryReady = 2,
    NvKernelRelayPhase_Done = 3,
    NvKernelRelayPhase_Error = 4,
};

typedef struct NvKernelRelayControl {
    char magic[8]; /* "KHNC2", NUL-padded */
    uint32_t tag;  /* args tag & 0xffff */
    uint32_t reserved0;
    volatile uint32_t phase;        /* NvKernelRelayPhase */
    volatile uint32_t ack;          /* 1 = text consumed; chunk seq k -> k+1 */
    volatile uint32_t seq;          /* current binary chunk sequence, 1-based */
    volatile uint32_t chunk_offset; /* current binary chunk file/VA offset */
    volatile uint32_t chunk_length; /* current binary chunk byte count */
    volatile uint32_t total_size;   /* clamped dump size */
    volatile uint32_t sent;         /* bytes written to data slots so far */
    volatile uint32_t error;        /* donor error code, 0 when none */
    uint32_t reserved[8];
} NvKernelRelayControl;

#if defined(__cplusplus)
static_assert(sizeof(struct NvKernelRelayControl) == 80, "NvKernelRelayControl layout");
#else
_Static_assert(sizeof(struct NvKernelRelayControl) == 80, "NvKernelRelayControl layout");
#endif
