// SPDX-License-Identifier: GPL-2.0-only
#include <cassert>
#include <cstdio>
#include <cstring>

#include "../../common/nvgem_cd.h"

int main() {
    char buf[512];

    // 1. Unavailable service
    KaihenNvGemStatus unavail = {};
    unavail.open_rc = 0x00000615u;
    assert(!kaihenNvGemHasDump(&unavail));
    const size_t n1 = kaihenNvGemFormatStatus(&unavail, buf, sizeof(buf));
    assert(n1 > 0 && std::strstr(buf, "unavailable") && std::strstr(buf, "00000615"));

    // 2. No dump pending (status == -22)
    KaihenNvGemStatus none = {};
    none.record_status = -22;
    assert(!kaihenNvGemHasDump(&none));
    const size_t n2 = kaihenNvGemFormatStatus(&none, buf, sizeof(buf));
    assert(n2 > 0 && std::strstr(buf, "no GPU core dump pending"));

    // 3. Active GPU core dump
    KaihenNvGemStatus dump = {};
    dump.record_id = 0x123456789abcdef0ull;
    dump.avail_bytes = 65536u;
    assert(kaihenNvGemHasDump(&dump));
    const size_t n3 = kaihenNvGemFormatStatus(&dump, buf, sizeof(buf));
    assert(n3 > 0 && std::strstr(buf, "123456789abcdef0") && std::strstr(buf, "65536"));

    // 4. Truncated output buffer stays NUL-terminated
    char tiny[16];
    const size_t n4 = kaihenNvGemFormatStatus(&dump, tiny, sizeof(tiny));
    assert(n4 == sizeof(tiny) - 1 && tiny[sizeof(tiny) - 1] == '\0');

    std::puts("nvgem_cd tests passed");
    return 0;
}
