// SPDX-License-Identifier: GPL-2.0-only
// The checks of plugin files: incomplete NSOs and plugin-status.txt.
#include <assert.h>
#include <string.h>

#include "../source/plugin_image.hpp"

namespace {

void testNso() {
    u8 header[ounce::NsoHeaderSize] = {};
    assert(!ounce::isCompleteNso(header, 0x1000));
    memcpy(header, "NSO0", 4);
    const u32 offsets[3] = {0x100, 0x400, 0x800};
    const u32 sizes[3] = {0x300, 0x400, 0x123};
    for (u32 segment = 0; segment < 3; segment++) {
        memcpy(header + 0x10 + segment * 0x10, &offsets[segment], 4);
        memcpy(header + 0x60 + segment * 4, &sizes[segment], 4);
    }
    assert(ounce::isCompleteNso(header, 0x923));
    assert(!ounce::isCompleteNso(header, 0x922));
    assert(!ounce::isCompleteNso(header, 0x80));
    // The sum does not wrap.
    const u32 large = 0xFFFFFFFF;
    memcpy(header + 0x60, &large, 4);
    assert(!ounce::isCompleteNso(header, 0x923));
}

void testStatusFile() {
    const char text[] =
        "first: running\n"
        "broken: not started (stage 2, result 00000202)\n"
        "second: running; HEN lists its service\n"
        "a-name-too-long-for-the-buffer: running\n"
        "third: running, but not ready after 5 seconds; its service is not listed";
    const char* cursor = text;
    const char* end = text + sizeof(text) - 1;
    char name[16];
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "first"));
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "second"));
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "third"));
    assert(!ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)));
}

void testNames() {
    assert(ounce::samePluginName("Foo-1", "foo-1"));
    assert(ounce::samePluginName("", ""));
    assert(!ounce::samePluginName("foo", "foo2"));
    assert(!ounce::samePluginName("foo2", "foo"));
    assert(!ounce::samePluginName("foo[", "foo{"));

    assert(ounce::comparePluginNames("Alpha", "beta") < 0);
    assert(ounce::comparePluginNames("beta", "Alpha") > 0);
    assert(ounce::comparePluginNames("Foo", "foo") == 0);

    assert(ounce::isHiddenPluginEntry(".DS_Store"));
    assert(ounce::isHiddenPluginEntry("._plugin.nso"));
    assert(ounce::isHiddenPluginEntry("__MACOSX"));
    assert(ounce::isHiddenPluginEntry("__macosx"));
    assert(!ounce::isHiddenPluginEntry("plugin"));

    assert(ounce::nsoStemLength("foo.nso") == 3);
    assert(ounce::nsoStemLength("FOO.NSO") == 3);
    assert(ounce::nsoStemLength(".nso") == 0);
    assert(ounce::nsoStemLength("foo.nsp") == 0);
    assert(ounce::nsoStemLength("foo") == 0);

    char path[64];
    assert(ounce::pluginFilePath(path, sizeof(path), "", "alpha", ".nso"));
    assert(!strcmp(path, "/kaihen/plugins/alpha/alpha.nso"));
    assert(ounce::pluginFilePath(path, sizeof(path), "@Sdcard:", "alpha", ".nsp"));
    assert(!strcmp(path, "@Sdcard:/kaihen/plugins/alpha/alpha.nsp"));
    assert(!ounce::pluginFilePath(path, 10, "", "alpha", ".nso"));
    assert(path[0] == '\0');
}

void testToolbox() {
    ounce::PluginToolbox tb;
    const char empty[] = "{}";
    assert(ounce::parsePluginToolbox(empty, sizeof(empty) - 1, &tb));
    assert(tb.requires_reboot == false && tb.load_priority == 50);

    const char full[] =
        "\xEF\xBB\xBF{\n"
        "  \"name\": \"My \\\"Plugin\\\"\",\n"
        "  \"nested\": { \"requires_reboot\": false, \"arr\": [1, \"}\", {\"x\": false}] },\n"
        "  \"requires_reboot\": true,\n"
        "  \"load_priority\": -10\n"
        "}\n";
    assert(ounce::parsePluginToolbox(full, sizeof(full) - 1, &tb));
    assert(tb.requires_reboot == true && tb.load_priority == -10);

    // Wrong types keep defaults.
    const char wrong_types[] =
        "{\"requires_reboot\": 1, \"load_priority\": \"high\"}";
    assert(ounce::parsePluginToolbox(wrong_types, sizeof(wrong_types) - 1, &tb));
    assert(tb.requires_reboot == false && tb.load_priority == 50);

    // Clamping huge integers.
    const char clamp_pos[] = "{\"load_priority\": 99999999999999}";
    assert(ounce::parsePluginToolbox(clamp_pos, sizeof(clamp_pos) - 1, &tb));
    assert(tb.load_priority == 0x7FFFFFFF);
    const char clamp_neg[] = "{\"load_priority\": -99999999999999}";
    assert(ounce::parsePluginToolbox(clamp_neg, sizeof(clamp_neg) - 1, &tb));
    assert(tb.load_priority == -0x7FFFFFFF);

    // Malformed JSON fails and resets to defaults.
    const char bad1[] = "{\"requires_reboot\": true";
    assert(!ounce::parsePluginToolbox(bad1, sizeof(bad1) - 1, &tb));
    assert(tb.requires_reboot == false && tb.load_priority == 50);

    const char bad2[] = "{\"requires_reboot\": true} trailing";
    assert(!ounce::parsePluginToolbox(bad2, sizeof(bad2) - 1, &tb));
    assert(tb.requires_reboot == false);

    const char bad3[] = "[]";
    assert(!ounce::parsePluginToolbox(bad3, sizeof(bad3) - 1, &tb));
    assert(tb.requires_reboot == false);
}

void testFolderOrdering() {
    ounce::PluginFolder list[3] = {};
    u32 count = 0;

    auto make = [](const char* name, s32 prio, ounce::PluginFolderState state) {
        ounce::PluginFolder f = {};
        strcpy(f.name, name);
        f.load_priority = prio;
        f.state = state;
        return f;
    };

    ounce::insertPluginFolder(list, &count, 3, make("zeta", 50, ounce::PluginFolderState_Start));
    ounce::insertPluginFolder(list, &count, 3, make("disabled", 1, ounce::PluginFolderState_Manual));
    ounce::insertPluginFolder(list, &count, 3, make("Alpha", 50, ounce::PluginFolderState_Start));
    ounce::insertPluginFolder(list, &count, 3, make("first", 10, ounce::PluginFolderState_Start));

    // Capacity 3 drops the skipped entry that sorts last.
    assert(count == 3);
    assert(!strcmp(list[0].name, "first"));
    assert(!strcmp(list[1].name, "Alpha"));
    assert(!strcmp(list[2].name, "zeta"));
}

void testStatusLimits() {
    static char text[ounce::MaxStatusSize + 1];
    memset(text, 'a', sizeof(text));
    assert(ounce::isCompletePluginStatus(text, 0));
    assert(ounce::isCompletePluginStatus(text, ounce::MaxStatusSize - 1));
    assert(!ounce::isCompletePluginStatus(text, ounce::MaxStatusSize));
    memset(text, '\n', ounce::MaxStatusPlugins);
    assert(ounce::isCompletePluginStatus(text, ounce::MaxStatusPlugins - 1));
    assert(!ounce::isCompletePluginStatus(text, ounce::MaxStatusPlugins));
}

void testToolboxMulticore() {
    ounce::PluginToolbox toolbox;
    const char empty[] = "{}";
    assert(ounce::parsePluginToolbox(empty, sizeof(empty) - 1, &toolbox));
    assert(!toolbox.requires_reboot && toolbox.load_priority == 50 && !toolbox.multicore);

    const char enabled[] = R"({"load_priority": 10, "multicore": true, "requires_reboot": false})";
    assert(ounce::parsePluginToolbox(enabled, sizeof(enabled) - 1, &toolbox));
    assert(!toolbox.requires_reboot && toolbox.load_priority == 10 && toolbox.multicore);

    const char disabled[] = R"({"multicore": false})";
    assert(ounce::parsePluginToolbox(disabled, sizeof(disabled) - 1, &toolbox));
    assert(!toolbox.multicore);

    // Wrong types keep defaults.
    const char wrong_type[] = R"({"multicore": 1, "load_priority": 25})";
    assert(ounce::parsePluginToolbox(wrong_type, sizeof(wrong_type) - 1, &toolbox));
    assert(!toolbox.multicore && toolbox.load_priority == 25);

    const char wrong_string[] = R"({"multicore": "true"})";
    assert(ounce::parsePluginToolbox(wrong_string, sizeof(wrong_string) - 1, &toolbox));
    assert(!toolbox.multicore);

    // Malformed JSON resets everything to defaults.
    const char malformed[] = R"({"multicore": true)";
    assert(!ounce::parsePluginToolbox(malformed, sizeof(malformed) - 1, &toolbox));
    assert(!toolbox.multicore && toolbox.load_priority == 50);
}

} // namespace

int main() {
    testNso();
    testStatusFile();
    testNames();
    testToolbox();
    testFolderOrdering();
    testStatusLimits();
    testToolboxMulticore();
    return 0;
}
