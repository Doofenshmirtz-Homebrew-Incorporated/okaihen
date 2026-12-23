/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include <stdbool.h>
#include <kaihen/attach_mem.h>

typedef Result (*KaihenMemQueryFn)(MemoryInfo* out_info, u32* out_page, u64 addr);

/// Initializes the HKMEM001 mailbox and publishes its magic.
void kaihenMemBridgeInit(volatile KaihenMemMailbox* box);

/// Services one pending mailbox request if req_seq != ack_seq.
/// Returns true if a request was handled (caller may shorten poll sleep).
bool kaihenMemBridgePoll(volatile KaihenMemMailbox* box, KaihenMemQueryFn query_fn);
