// SPDX-License-Identifier: GPL-2.0-only
// Host test for common/erpt_decode.{h,c} MessagePack crash decoding.
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "../../common/erpt_decode.h"

namespace {

void appendU8(uint8_t* buf, size_t* pos, uint8_t v) { buf[(*pos)++] = v; }
void appendStr(uint8_t* buf, size_t* pos, const char* s) {
    const size_t n = strlen(s);
    assert(n <= 31);
    appendU8(buf, pos, static_cast<uint8_t>(0xa0 | n));
    memcpy(buf + *pos, s, n);
    *pos += n;
}
void appendBe64(uint8_t* buf, size_t* pos, uint64_t v) {
    appendU8(buf, pos, 0xcf);
    for (int i = 7; i >= 0; --i)
        appendU8(buf, pos, static_cast<uint8_t>((v >> (i * 8)) & 0xff));
}

void testDecodeCrashReport() {
    uint8_t payload[512];
    size_t pos = 0;

    // FixMap with 6 entries: ErrorCode, ProgramId, MappedBase, CrashFlag, Regs, Backtrace.
    appendU8(payload, &pos, 0x86);
    // 10 -> "2168-0002"
    appendU8(payload, &pos, 10);
    appendStr(payload, &pos, "2168-0002");
    // 115 -> "0400486024dec000"
    appendU8(payload, &pos, 115);
    appendStr(payload, &pos, "0400486024dec000");
    // 130 (0xcc 130) -> ProgramMappedAddr64 = 0x100000000
    appendU8(payload, &pos, 0xcc);
    appendU8(payload, &pos, 130);
    appendBe64(payload, &pos, 0x100000000ull);
    // 751 (0xcd 0x02 0xef) -> CrashReportFlag = true
    appendU8(payload, &pos, 0xcd);
    appendU8(payload, &pos, 0x02);
    appendU8(payload, &pos, 0xef);
    appendU8(payload, &pos, 0xc3);
    // 124 -> GeneralRegisterAarch64 as bin (38 * 8 bytes)
    appendU8(payload, &pos, 124);
    uint64_t regs[38] = {};
    regs[0] = 0xdeadbeefull;
    regs[30] = 0x100001234ull; // LR = base+0x1234
    regs[31] = 0x200004000ull; // SP
    regs[32] = 0x100005678ull; // PC = base+0x5678
    regs[36] = 0x96000004ull;  // ESR
    regs[37] = 0x0000000000000010ull; // FAR
    appendU8(payload, &pos, 0xc5); // bin16
    const uint16_t regs_bytes = sizeof(regs);
    appendU8(payload, &pos, static_cast<uint8_t>(regs_bytes >> 8));
    appendU8(payload, &pos, static_cast<uint8_t>(regs_bytes & 0xff));
    memcpy(payload + pos, regs, sizeof(regs));
    pos += sizeof(regs);
    // 126 -> StackBacktrace64 as fixarray(2)
    appendU8(payload, &pos, 126);
    appendU8(payload, &pos, 0x92);
    appendBe64(payload, &pos, 0x100005678ull);
    appendBe64(payload, &pos, 0x100001234ull);

    KaihenErptSummary sum = {};
    char fields[2048] = {};
    size_t fields_len = 0;
    assert(kaihenErptDecode(payload, pos, fields, sizeof(fields), &fields_len, &sum));
    assert(strcmp(sum.error_code, "2168-0002") == 0);
    assert(strcmp(sum.program_id, "0400486024dec000") == 0);
    assert(sum.has_mapped_base && sum.mapped_base == 0x100000000ull);
    assert(sum.crash_flag);
    assert(kaihenErptIsCrash(&sum));
    assert(sum.reg_count == 38);
    assert(sum.regs[32] == 0x100005678ull);
    assert(sum.backtrace_count == 2);
    assert(fields_len > 0);

    char formatted[4096] = {};
    const size_t flen = kaihenErptFormatSummary(&sum, "test-report-id", formatted, sizeof(formatted));
    assert(flen > 0);
    assert(strstr(formatted, "2168-0002") != nullptr);
    assert(strstr(formatted, "base+0x5678") != nullptr);
    assert(strstr(formatted, "base+0x1234") != nullptr);
    assert(strstr(formatted, "ESR = 0x0000000096000004") != nullptr);
}

// A failed play log upload, as the system files it: no program ended.
void testErrorIsNotCrash() {
    const uint8_t report[] = {0x82, 10, 0xa9, '2', '1', '5', '5', '-', '8', '0', '0', '7', 116, 0xc2};
    KaihenErptSummary sum = {};
    assert(kaihenErptDecode(report, sizeof(report), nullptr, 0, nullptr, &sum));
    assert(strcmp(sum.error_code, "2155-8007") == 0);
    assert(!kaihenErptIsCrash(&sum));
}

void testTruncatedInputSafe() {
    const uint8_t bad[] = {0x82, 10, 0xa9, '2', '1'};
    KaihenErptSummary sum = {};
    assert(!kaihenErptDecode(bad, sizeof(bad), nullptr, 0, nullptr, &sum));
    assert(!kaihenErptDecode(nullptr, 0, nullptr, 0, nullptr, &sum));
}

} // namespace

int main() {
    testDecodeCrashReport();
    testErrorIsNotCrash();
    testTruncatedInputSafe();
    return 0;
}
