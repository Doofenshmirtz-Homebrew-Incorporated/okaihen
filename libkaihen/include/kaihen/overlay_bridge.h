/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * In-process bridge between a kaiHEN plugin that hosts the notification
 * service and an overlay NRO that composites the notification layer onto its
 * own VI2 surface. Both run in one address space, so the plugin hands the
 * overlay a pointer to this struct through its argv.
 *
 * Only the plugin writes the pixel layer; the overlay only reads it. Writers
 * bump `seq` to an odd value before touching the pixels and to an even value
 * after, so a reader that saw an even value before and the same value after
 * the copy knows the frame was stable.
 */
#pragma once

#include <stdint.h>

#define KAIHEN_OVERLAY_BRIDGE_MAGIC   0x4B4F5642u /* "KOVB" */
#define KAIHEN_OVERLAY_BRIDGE_VERSION 1u
/* One toast card is 448 px wide; the layer is drawn left or right. */
#define KAIHEN_OVERLAY_BRIDGE_WIDTH   448u
#define KAIHEN_OVERLAY_BRIDGE_HEIGHT  720u

typedef struct {
    uint32_t magic;          ///< KAIHEN_OVERLAY_BRIDGE_MAGIC
    uint32_t version;        ///< KAIHEN_OVERLAY_BRIDGE_VERSION
    volatile uint32_t ready; ///< 1 once the plugin has filled the fields below
    volatile uint32_t seq;   ///< seqlock: odd while the pixel layer is written
    volatile uint32_t wanted;///< 1 while the notification layer should be shown
    volatile uint32_t menu_visible; ///< set by the overlay: its own UI is open
    volatile uint32_t vi2_ready;    ///< set by the overlay: VI2 surface is up
    volatile uint32_t route_active; ///< set by the overlay: VI2 route is on
    volatile uint32_t global_enabled; ///< plugin setting: global VI2 overlay on
    uint32_t x_offset;       ///< where the layer goes on the 1280 px screen
    uint32_t width;          ///< KAIHEN_OVERLAY_BRIDGE_WIDTH
    uint32_t height;         ///< KAIHEN_OVERLAY_BRIDGE_HEIGHT
    uint32_t stride_px;      ///< width
    uint32_t reserved[3];
    /* Premultiplied RGBA8888, as toast_renderer leaves it on a cleared
     * destination. Row-major, stride_px pixels per row. */
    uint32_t pixels[KAIHEN_OVERLAY_BRIDGE_WIDTH * KAIHEN_OVERLAY_BRIDGE_HEIGHT];
} KaihenOverlayBridge;

#ifdef __cplusplus
static_assert(sizeof(KaihenOverlayBridge) ==
              sizeof(uint32_t) * (16 + KAIHEN_OVERLAY_BRIDGE_WIDTH * KAIHEN_OVERLAY_BRIDGE_HEIGHT),
              "KaihenOverlayBridge layout");
#endif
