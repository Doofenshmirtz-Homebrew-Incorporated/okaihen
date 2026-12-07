// SPDX-License-Identifier: GPL-2.0-only
#include <cstdio>
#include <cstring>
#include "../../common/plugin_boot_guard.hpp"

int main() {
    char name[64] = {};

    const char* single = "nx-ovlloader\n";
    if (!ounce::parseLastGuardPlugin(single, std::strlen(single), name, sizeof(name)) ||
        std::strcmp(name, "nx-ovlloader") != 0) {
        std::fprintf(stderr, "FAIL single\n");
        return 1;
    }

    const char* multi = "ftpd\nlibinject-plugin\r\n  nx-ovlloader  \r\n\n";
    if (!ounce::parseLastGuardPlugin(multi, std::strlen(multi), name, sizeof(name)) ||
        std::strcmp(name, "nx-ovlloader") != 0) {
        std::fprintf(stderr, "FAIL multi: got '%s'\n", name);
        return 1;
    }

    const char* bad = "../evil\nfoo/bar\nvalid-plugin\n";
    if (!ounce::parseLastGuardPlugin(bad, std::strlen(bad), name, sizeof(name)) ||
        std::strcmp(name, "valid-plugin") != 0) {
        std::fprintf(stderr, "FAIL bad skip: got '%s'\n", name);
        return 1;
    }

    const char* only_bad = "../evil\nfoo\\bar\nc:drive\n";
    if (ounce::parseLastGuardPlugin(only_bad, std::strlen(only_bad), name, sizeof(name))) {
        std::fprintf(stderr, "FAIL only_bad accepted '%s'\n", name);
        return 1;
    }

    if (ounce::parseLastGuardPlugin("", 0, name, sizeof(name))) {
        std::fprintf(stderr, "FAIL empty accepted\n");
        return 1;
    }

    std::printf("plugin boot guard test: PASS\n");
    return 0;
}
