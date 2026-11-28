// SPDX-License-Identifier: GPL-2.0-only
// The lock types of devkitPro's newlib, which <switch.h> needs, for host tests
// that include it.
#pragma once
#include <stdint.h>

typedef int32_t _LOCK_T;
typedef struct {
    _LOCK_T lock;
    uint32_t thread_tag;
    uint32_t counter;
} _LOCK_RECURSIVE_T;
