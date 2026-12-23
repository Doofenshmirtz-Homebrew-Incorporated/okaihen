/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// The blocks the attach module publishes for Status Monitor, at the start of
// its data (attach.ld), which Status Monitor reads through ro:dmnt: the core
// sampler's (KaihenCpuLoad, at offset 0) and the frame rate's (KaihenFps, at
// offset 0x100; its magic is set only by build/subsdk_fps).
#pragma once
#include <switch/types.h>
#include <kaihen/attach_mem.h>

#define KAIHEN_CPU_MAGIC   0x31444C5550434B48ull   /* "HKCPULD1" */
#define KAIHEN_CPU_VERSION 1u
#define KAIHEN_CPU_CORES   8

/// Read by Status Monitor (keep the layout: version 1).
typedef struct {
    u64 magic;                       ///< KAIHEN_CPU_MAGIC (set at start, sampler or not)
    u32 version;                     ///< KAIHEN_CPU_VERSION
    u32 core_mask;                   ///< cores sampled (the game's, of 0-7)
    u32 seq;                         ///< odd while a core is being written
    u32 status;                      ///< 0: sampling; else why its thread could not start
    u64 idle[KAIHEN_CPU_CORES];      ///< idle ticks over the core's last window
    u64 window[KAIHEN_CPU_CORES];    ///< that window, in system ticks
    u64 updated[KAIHEN_CPU_CORES];   ///< system tick it was taken (0: never)
} KaihenCpuLoad;

#define KAIHEN_FPS_MAGIC   0x3130305350464B48ull   /* "HKFPS001" */
#define KAIHEN_FPS_VERSION 2u
#define KAIHEN_FPS_TICKS   10

/// status bits
#define KAIHEN_FPS_LINKED     0x1u   ///< links to nvnBootstrapLoader were pointed here
#define KAIHEN_FPS_ASKED      0x2u   ///< the game asked for NVN through them
#define KAIHEN_FPS_PRESENTING 0x4u   ///< a picture was shown through a watched present
#define KAIHEN_FPS_NO_LOADER  0x8u   ///< no module defines nvnBootstrapLoader: nothing changed
#define KAIHEN_FPS_VARIABLE   0x10u  ///< an SDK function-pointer variable now points at the watcher
#define KAIHEN_FPS_WINDOW     0x20u  ///< links to the SDK's window present (nn::gs / nn::vi) point at the watcher

/// Read by Status Monitor (keep the layout: version 2).
typedef struct {
    u64 magic;                       ///< KAIHEN_FPS_MAGIC (build/subsdk_fps only)
    u32 version;                     ///< KAIHEN_FPS_VERSION
    u32 status;                      ///< KAIHEN_FPS_* bits
    u32 seq;                         ///< odd while being written
    u32 modules;                     ///< the game's modules read
    u32 links;                       ///< links pointed at the watcher
    u32 fps;                         ///< pictures shown in the last whole second
    u64 frames;                      ///< pictures shown since the start
    u64 last_tick;                   ///< system tick of the last one
    u32 ticks[KAIHEN_FPS_TICKS];     ///< the last ten frame times, system ticks (a ring)
    u32 ticks_pos;                   ///< the next slot of ticks
    u32 windows;                     ///< windows seen presenting (at most 4 tracked)
    u32 window_fps[4];               ///< each one's pictures in the last whole second (fps: the most)
    u32 reserved;                    ///< 0
} KaihenFps;

typedef struct {
    KaihenCpuLoad cpu;
    u8 pad[0x100 - sizeof(KaihenCpuLoad)];
    KaihenFps fps;
    u8 pad_mem[0x100 - sizeof(KaihenFps)];
    KaihenMemMailbox mem;
} KaihenBlocks;

_Static_assert(sizeof(KaihenCpuLoad) == 0xd8, "KaihenCpuLoad version 1");
_Static_assert(__builtin_offsetof(KaihenBlocks, fps) == 0x100, "KaihenFps at 0x100");
_Static_assert(__builtin_offsetof(KaihenFps, reserved) == 0x70, "KaihenFps version 2");
_Static_assert(__builtin_offsetof(KaihenBlocks, mem) == KAIHEN_MEM_OFFSET, "KaihenMemMailbox at 0x200");

extern volatile KaihenBlocks kaihenBlocks;
#define kaihenCpuLoad (kaihenBlocks.cpu)
#define kaihenFps     (kaihenBlocks.fps)
#define kaihenMemBox  (kaihenBlocks.mem)

/// Points the game's links to the SDK's window present at the frame counter, else the fallbacks (fps.c).
void kaihenFpsInit(void);

/// Called by the core sampler's thread every 100 ms: takes over the SDK's function-pointer
/// variables for the present functions once the game's graphics has filled them (fps.c).
void kaihenFpsPoll(void);
