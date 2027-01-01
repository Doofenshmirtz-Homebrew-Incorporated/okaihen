// SPDX-License-Identifier: GPL-2.0-only
// Tests for unsigned NPDM META boosting and HenNextPackage min_sysres_2mib decoding.
#include <cassert>
#include <cstdio>
#include <cstring>

#include "../../common/policy_package.hpp"
#include "../../libkaihen/include/kaihen/protocol.h"

namespace {

u32 rd32(const u8* p, size_t off) {
    u32 v = 0;
    std::memcpy(&v, p + off, sizeof(v));
    return v;
}

void wr32(u8* p, size_t off, u32 v) {
    std::memcpy(p + off, &v, sizeof(v));
}

} // namespace

int main() {
    static_assert(sizeof(HenNextPackage) == 132, "HenNextPackage ABI size preserved");

    // 1. decodeMinSysRes2MiB
    assert(ounce::decodeMinSysRes2MiB(0, 0x6000000u) == 0x6000000u);
    assert(ounce::decodeMinSysRes2MiB(0, 0u) == 0u);
    assert(ounce::decodeMinSysRes2MiB(32, 0x6000000u) == 0x4000000u);  // 64 MiB
    assert(ounce::decodeMinSysRes2MiB(64, 0x6000000u) == 0x8000000u);  // 128 MiB
    assert(ounce::decodeMinSysRes2MiB(255, 0x6000000u) == 0x1fe00000u); // 510 MiB clamp

    // 2. boostUnsignedMetaHeader on 64-bit 39-bit AS NPDM preserves tail bytes (ACI0/ACID)
    u8 npdm[0x200];
    std::memset(npdm, 0xA5, sizeof(npdm));
    std::memcpy(npdm, "META", 4);
    npdm[0x0c] = (1u) | (3u << 1); // 64-bit, 39-bit AS
    wr32(npdm, 0x14, 0x1000000u);  // 16 MiB original sysres
    wr32(npdm, 0x1c, 0x40000u);    // 256 KiB original stack

    ounce::boostUnsignedMetaHeader(npdm, sizeof(npdm), 0x8000000u); // 128 MiB
    assert(rd32(npdm, 0x14) == 0x8000000u);
    assert(rd32(npdm, 0x1c) == ounce::MinMainStackSize);
    for (size_t i = 0x80; i < sizeof(npdm); i++)
        assert(npdm[i] == 0xA5);

    // 3. Existing higher sysres is kept (rounded up to 2 MiB) and clamped at 510 MiB
    wr32(npdm, 0x14, 0x20000000u); // 512 MiB -> clamp to 510 MiB
    ounce::boostUnsignedMetaHeader(npdm, sizeof(npdm), 0x6000000u);
    assert(rd32(npdm, 0x14) == ounce::MaxNativeSysResSize);

    // 4. 32-bit NPDM sysres is untouched; stack still raised
    npdm[0x0c] = 0u;
    wr32(npdm, 0x14, 0u);
    wr32(npdm, 0x1c, 0x10000u);
    ounce::boostUnsignedMetaHeader(npdm, sizeof(npdm), 0x6000000u);
    assert(rd32(npdm, 0x14) == 0u);
    assert(rd32(npdm, 0x1c) == ounce::MinMainStackSize);

    std::puts("policy meta tests passed");
    return 0;
}
