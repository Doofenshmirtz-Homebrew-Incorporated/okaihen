// SPDX-License-Identifier: MIT
#pragma once

#include <stdint.h>
#include <switch.h>

#include "nup.h"

void hooksInit(NupArchive* nup, Handle hen_sm_proxy);
u64 hooksResolve(const char* sym_name, u64 real_addr);
