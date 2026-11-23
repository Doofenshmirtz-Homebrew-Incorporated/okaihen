#!/usr/bin/env python3
"""Compile the app's pure logic out of source/main.c and test it on real data.

The risky part of this program is not the IPC: it is the byte surgery on the
delivery cache (MD5 in the index's word order, and the in-place msgpack patch).
Those functions are pure C, so they are lifted out of main.c and exercised on the
bytes actually captured from the console - the same source text that ships, with
no reimplementation.

    ./policy_test.py
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN = os.path.abspath(os.path.join(HERE, '..', 'source', 'main.c'))
DATA = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..', '..', 'blacklist'))
if not os.path.isdir(DATA):
    DATA = '/home/miella/Documents/ns2/blacklist'

SLICES = [
    ('// MD5 (RFC 1321)', 'static Result open_hen(void)'),
    ('// "version": N and a record count', 'typedef struct {\n    const char* label;'),
    ('static Result patch_msgpack(', '// Deploy sdmc:/kaihen/blacklist/blacklist.json'),
]

HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned short u16;
typedef u32 Result;
#define MAKERESULT(m, d) ((Result)(0x80000000u | ((d) & 0xfffu)))
#define Module_Libnx 0
#define LibnxError_BadInput 1
#define LibnxError_NotFound 2
#define R_SUCCEEDED(r) ((r) == 0)
#define R_FAILED(r) ((r) != 0)
#define MAX_FILE 0x10000
#define META_RECORD 0x80
#define META_DIGEST 0x30
#define META_SIZE 0x28
#define META_COUNT 0x04
static u8 g_list[MAX_FILE];
#include "pure.c"

static int failures;
static void check(int ok, const char* what) {
    printf("  %-60s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}
static u8* slurp(const char* path, size_t* len) {
    FILE* f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    u8* buf = malloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f); buf[n] = 0; *len = (size_t)n; return buf;
}

#define JSON_OFF 375   /* digit of the file digest inside list.msgpack */
#define SIZE_OFF 412   /* 0xCD marker of the msgpack uint16 size        */

int main(void) {
    size_t json_len = 0, list_len = 0, meta_len = 0;
    char p[512];
    snprintf(p, sizeof p, "%s/blacklist.json", DATA_DIR);
    u8* json = slurp(p, &json_len);
    snprintf(p, sizeof p, "%s/live-bcat/list.msgpack", DATA_DIR);
    u8* list = slurp(p, &list_len);
    snprintf(p, sizeof p, "%s/live-bcat/files.meta", DATA_DIR);
    u8* meta = slurp(p, &meta_len);

    u8 d[16], swapped[16], back[16];
    char hex[33];

    // 1. MD5 against the RFC 1321 vector, then the real file.
    md5_calc("abc", 3, d); hex32(d, hex);
    check(!strcmp(hex, "900150983cd24fb0d6963f7d28e17f72"), "md5(\"abc\") matches RFC 1321");
    md5_calc(json, json_len, d); hex32(d, hex);
    check(!strcmp(hex, "c77e8a5908ba4fb9510578e34c9a9c8f"), "md5(blacklist.json) matches the cache index");

    // 2. Index word order is an involution and reproduces files.meta.
    md5_meta_order(d, swapped); hex32(swapped, hex);
    check(!strcmp(hex, "b94fba08598a7ec78f9c9a4ce3780551"), "md5_meta_order gives the stored digest");
    md5_meta_order(swapped, back);
    check(!memcmp(back, d, 16), "md5_meta_order is its own inverse");

    // 3. files.meta parses the way the app expects.
    check(meta_count(meta) == 1, "files.meta count == 1");
    check(meta_size(meta) == json_len, "files.meta size == json size");
    check(!memcmp(meta + META_COUNT + META_DIGEST, swapped, 16), "files.meta digest == the json digest");
    check(!strcmp((const char*)meta + META_COUNT, "blacklist.json"), "files.meta name");

    // 4. Policy summary.
    int version = -1, records = 0; bool ok = false;
    json_summary(json, json_len, &version, &records, &ok);
    check(ok && version == 10 && records == 52, "json_summary -> v10, 52 records");

    // 5. In-place msgpack patch: digest + msgpack uint16 size, nothing else.
    memcpy(g_list, list, list_len);
    const char* old_hex = "c77e8a5908ba4fb9510578e34c9a9c8f";
    const char* new_hex = "8db79e91aaffe4f2c6a28813404702c7";
    Result rc = patch_msgpack((const u8*)old_hex, (const u8*)new_hex, 13172, 11624, list_len);
    check(R_SUCCEEDED(rc), "patch_msgpack accepts the real list.msgpack");
    int outside = 0;
    for (size_t i = 0; i < list_len; i++) {
        const int in_digest = i >= JSON_OFF && i < JSON_OFF + 32;
        const int in_size = i >= SIZE_OFF + 1 && i <= SIZE_OFF + 2;
        if (g_list[i] != list[i] && !in_digest && !in_size) outside++;
    }
    check(outside == 0, "no byte changed outside the digest and size fields");
    check(!memcmp(g_list + JSON_OFF, new_hex, 32), "new digest written over the old one");
    check(g_list[SIZE_OFF] == 0xCD && g_list[SIZE_OFF + 1] == (11624 >> 8) &&
          g_list[SIZE_OFF + 2] == (11624 & 0xff), "size re-encoded as msgpack uint16");

    // 6. Stale or short input is refused, never guessed at.
    check(R_FAILED(patch_msgpack((const u8*)old_hex, (const u8*)new_hex, 13172, 11624, list_len)),
          "a second patch with the now-stale digest is refused");
    check(R_FAILED(patch_msgpack((const u8*)old_hex, (const u8*)new_hex, 999, 11624, 64)),
          "a short buffer with no size marker is refused");

    printf("\n  %s\n", failures ? "FAILURES" : "all checks passed");
    return failures ? 1 : 0;
}
'''


def slice_main(text):
    parts = []
    for start, end in SLICES:
        i = text.find(start)
        j = text.find(end, i + 1) if i >= 0 else -1
        if i < 0 or j < 0:
            raise SystemExit(f'marker not found: {start!r} .. {end!r}')
        parts.append(text[i:j])
    return '\n'.join(parts)


def main():
    text = open(MAIN).read()
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, 'pure.c'), 'w').write(slice_main(text))
        open(os.path.join(tmp, 'harness.c'), 'w').write(HARNESS)
        exe = os.path.join(tmp, 'policy_test')
        subprocess.run(['cc', '-O1', '-std=gnu11', '-Wall', '-Wno-unused-function',
                        f'-DDATA_DIR="{DATA}"', '-o', exe,
                        os.path.join(tmp, 'harness.c')], check=True)
        print(f'  policy logic from {os.path.relpath(MAIN)} against {os.path.relpath(DATA)}')
        return subprocess.run([exe]).returncode


if __name__ == '__main__':
    sys.exit(main())
