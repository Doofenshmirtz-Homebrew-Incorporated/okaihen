// SPDX-License-Identifier: MIT
// Shared IPC protocol between the Switch 2 nx-ovlloader kaiHEN plugin
// (/kaihen/plugins/nx-ovlloader.nso) and libinject (subsdk9).
//
// libinject acts as the display compositor (NVN DMA blit) and HID input source
// for Tesla/Ultrahand .ovl overlays hosted by nx-ovlloader.
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OVLLOADER_PLUGIN_NAME "nx-ovlloader"

// Standard Tesla / libtesla overlay surface dimensions.
#define OVLLOADER_FB_MAX_W 448u
#define OVLLOADER_FB_MAX_H 720u
#define OVLLOADER_FB_MAX_PIXELS (OVLLOADER_FB_MAX_W * OVLLOADER_FB_MAX_H)
// RGBA4444 = 2 bytes/pixel = 645,120 bytes (630 KiB).
#define OVLLOADER_FB_MAX_BYTES_4444 (OVLLOADER_FB_MAX_PIXELS * 2u)

// Toast panel served to the in-game hook (OvlLoaderCmd_GetToastFrame), RGBA4444.
#define OVLLOADER_TOAST_MAX_W 384u
#define OVLLOADER_TOAST_MAX_H 512u
#define OVLLOADER_TOAST_MAX_PIXELS (OVLLOADER_TOAST_MAX_W * OVLLOADER_TOAST_MAX_H)

typedef enum OvlFbFormat {
    OvlFbFormat_RGBA4444 = 0, ///< 16-bit RGBA4444 (libtesla default)
    OvlFbFormat_RGBA8888 = 1, ///< 32-bit RGBA8888
} OvlFbFormat;

typedef enum OvlLoaderCmd {
    /// Exchange HID input state and query current overlay display metadata.
    /// In: OvlInputState, Out: OvlDisplayState
    OvlLoaderCmd_GetState       = 30,
    /// Copy the latest dirty framebuffer into caller's HIPC MapAlias recv buffer.
    /// In: u32 last_seq, RecvBuf: pixel data, Out: OvlFrameReply
    OvlLoaderCmd_GetFramebuffer = 31,
    /// Request loading or switching to a specific .ovl file path.
    /// In: char path[120], Out: u32 result_code
    OvlLoaderCmd_LaunchOverlay  = 32,
    /// Explicitly show (1), hide (0), or toggle (2) the overlay visibility.
    /// In: u32 mode, Out: u32 active
    OvlLoaderCmd_SetVisible     = 33,
    /// Copy the current toast panel (opaque RGBA4444, 720p pixels) into the
    /// caller's recv buffer when its frame_seq differs from last_seq.
    /// In: u32 last_seq, RecvBuf: pixel data, Out: OvlFrameReply
    /// (width 0 = no toasts; copied = 1 when pixels were written).
    OvlLoaderCmd_GetToastFrame  = 35,
} OvlLoaderCmd;

/// Input snapshot sent from libinject (subsdk9) to nx-ovlloader each frame.
typedef struct OvlInputState {
    uint64_t buttons;          ///< HidNpadButton bitmask
    int32_t  lstick_x;
    int32_t  lstick_y;
    int32_t  rstick_x;
    int32_t  rstick_y;
    uint16_t swapchain_w;
    uint16_t swapchain_h;
    uint8_t  toggle_requested; ///< 1 when user pressed the overlay combo
    uint8_t  reserved[3];
} OvlInputState;

/// Display & loader status returned from nx-ovlloader to libinject.
typedef struct OvlDisplayState {
    uint32_t frame_seq;        ///< Increments on every QueueBuffer / submit
    uint16_t fb_width;         ///< Active framebuffer width (typically 448)
    uint16_t fb_height;        ///< Active framebuffer height (typically 720)
    int16_t  layer_x;          ///< Screen X position in 720p coordinates
    int16_t  layer_y;          ///< Screen Y position in 720p coordinates
    uint8_t  active;           ///< 1 when overlay is visible and should be blitted
    uint8_t  fb_format;        ///< OvlFbFormat
    uint8_t  ovl_loaded;       ///< 1 when an .ovl NRO is currently running
    uint8_t  reserved;
    char     current_ovl[32];  ///< Basename of currently loaded .ovl (e.g. "ovlmenu.ovl")
} OvlDisplayState;

/// Reply metadata for OvlLoaderCmd_GetFramebuffer.
typedef struct OvlFrameReply {
    uint32_t frame_seq;
    uint32_t byte_size;
    uint16_t width;
    uint16_t height;
    uint8_t  format;           ///< OvlFbFormat
    uint8_t  copied;           ///< 1 if pixels were copied into recv_buf
    uint8_t  reserved[2];
} OvlFrameReply;

#ifdef __cplusplus
}
#endif
