// SPDX-License-Identifier: GPL-2.0-only
#include <cstdio>
#include <cstring>
#include "../../common/plugin_boot_guard.hpp"

int main() {
    ounce::PluginBootGuardEntry entry = {};
    constexpr char HashA[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    constexpr char HashAUpper[] = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    constexpr char HashB[] = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    // Entry with name + SHA-256 hash.
    const char* with_hash =
        "nx-ovlloader 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n";
    if (!ounce::parseLastGuardEntry(with_hash, std::strlen(with_hash), &entry) ||
        std::strcmp(entry.name, "nx-ovlloader") != 0 ||
        !entry.has_hash ||
        std::strcmp(entry.sha256, HashA) != 0) {
        std::fprintf(stderr, "FAIL with_hash: name='%s' has_hash=%d hash='%s'\n",
                     entry.name, entry.has_hash, entry.sha256);
        return 1;
    }

    // Same hash -> quarantine.
    if (!ounce::shouldQuarantinePlugin(entry, HashA) ||
        !ounce::shouldQuarantinePlugin(entry, HashAUpper)) {
        std::fprintf(stderr, "FAIL shouldQuarantine matching hash\n");
        return 1;
    }

    // Updated plugin (different hash) -> do NOT quarantine.
    if (ounce::shouldQuarantinePlugin(entry, HashB)) {
        std::fprintf(stderr, "FAIL shouldQuarantine rejected updated hash\n");
        return 1;
    }

    // Missing/unreadable plugin -> do NOT quarantine when hash was recorded.
    if (ounce::shouldQuarantinePlugin(entry, nullptr) ||
        ounce::shouldQuarantinePlugin(entry, "")) {
        std::fprintf(stderr, "FAIL shouldQuarantine missing current hash\n");
        return 1;
    }

    // Legacy name-only guard entry.
    const char* legacy = "nx-ovlloader\n";
    if (!ounce::parseLastGuardEntry(legacy, std::strlen(legacy), &entry) ||
        std::strcmp(entry.name, "nx-ovlloader") != 0 ||
        entry.has_hash ||
        !ounce::shouldQuarantinePlugin(entry, nullptr)) {
        std::fprintf(stderr, "FAIL legacy\n");
        return 1;
    }

    // Multi-line picks last valid entry.
    const char* multi =
        "ftpd 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "libinject-plugin\r\n"
        "  nx-ovlloader   fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  \r\n\n";
    if (!ounce::parseLastGuardEntry(multi, std::strlen(multi), &entry) ||
        std::strcmp(entry.name, "nx-ovlloader") != 0 ||
        !entry.has_hash ||
        std::strcmp(entry.sha256, HashB) != 0) {
        std::fprintf(stderr, "FAIL multi: got '%s' '%s'\n", entry.name, entry.sha256);
        return 1;
    }

    // Malformed lines (path traversal, short/non-hex hash) are skipped.
    const char* bad =
        "../evil 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "valid-plugin\n"
        "broken-hash deadbeef\n"
        "bad-chars zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n";
    if (!ounce::parseLastGuardEntry(bad, std::strlen(bad), &entry) ||
        std::strcmp(entry.name, "valid-plugin") != 0 ||
        entry.has_hash) {
        std::fprintf(stderr, "FAIL bad skip: got '%s' has_hash=%d\n", entry.name, entry.has_hash);
        return 1;
    }

    const char* only_bad = "../evil\nfoo\\bar\nc:drive\nshort 1234\n";
    if (ounce::parseLastGuardEntry(only_bad, std::strlen(only_bad), &entry)) {
        std::fprintf(stderr, "FAIL only_bad accepted '%s'\n", entry.name);
        return 1;
    }

    if (ounce::parseLastGuardEntry("", 0, &entry)) {
        std::fprintf(stderr, "FAIL empty accepted\n");
        return 1;
    }

    uint8_t digest[32] = {};
    for (uint8_t i = 0; i < 32; i++)
        digest[i] = i;
    char formatted[ounce::PluginGuardHashHexLen + 1] = {};
    ounce::formatSha256Hex(digest, formatted);
    if (std::strcmp(formatted,
                    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f") != 0) {
        std::fprintf(stderr, "FAIL formatSha256Hex: got '%s'\n", formatted);
        return 1;
    }

    std::printf("plugin boot guard test: PASS\n");
    return 0;
}
