// SPDX-License-Identifier: GPL-2.0-only
#include <cassert>
#include <cstdio>
#include <cstring>

#include "../../common/srepo_relay.hpp"

int main() {
    char slot[256] = {};
    const char msg[] = "hello srepo relay";
    const size_t wrote = ounce::srepo::encodeTextChunk(
        0x1a2bu, 0, 2, msg, sizeof(msg) - 1, slot, sizeof(slot));
    assert(wrote > sizeof(msg) - 1);

    ounce::srepo::ChunkHeader hdr = {};
    assert(ounce::srepo::decodeTextChunk(slot, sizeof(slot), &hdr));
    assert(hdr.tag == 0x1a2bu);
    assert(hdr.index == 0 && hdr.total == 2);
    assert(hdr.payload_len == sizeof(msg) - 1);
    assert(std::memcmp(slot + hdr.header_bytes, msg, hdr.payload_len) == 0);

    // Reject truncated/invalid frames.
    assert(!ounce::srepo::decodeTextChunk(slot, hdr.header_bytes + hdr.payload_len - 1, &hdr));
    assert(!ounce::srepo::decodeTextChunk("WRONG:1234:0/1:1\nx", 18, &hdr));

    // Control block init.
    NvKernelRelayControl ctrl = {};
    ounce::srepo::initControlBlock(&ctrl, 0xbeefu, NvKernelRelayPhase_TextReady);
    assert(std::memcmp(ctrl.magic, NVKERNEL_RELAY_CTL_MAGIC, NVKERNEL_RELAY_CTL_MAGIC_LEN) == 0);
    assert(ctrl.tag == 0xbeefu);
    assert(ctrl.phase == static_cast<uint32_t>(NvKernelRelayPhase_TextReady));

    std::puts("srepo_relay tests passed");
    return 0;
}
