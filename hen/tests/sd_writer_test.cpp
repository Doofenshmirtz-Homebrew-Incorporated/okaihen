// SPDX-License-Identifier: GPL-2.0-only
// Host test of SdWriter (common/sd_writer.cpp) on a fake SD card: a file is
// only replaced once the new copy is complete, and a write that is abandoned
// leaves the old file and no part file behind.

#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "../../common/sd_writer.hpp"

namespace {

int g_failures = 0;

void expect(bool condition, const char* what) {
    if (!condition) {
        std::printf("FAIL: %s\n", what);
        g_failures++;
    }
}

constexpr Result Missing = MAKERESULT(Module_Libnx, LibnxError_NotFound);
constexpr Result Exists = MAKERESULT(Module_Libnx, LibnxError_IoError);
constexpr Handle SdHandle = 0x1234;

alignas(16) u8 g_tls[0x200];
std::map<std::string, std::vector<u8>> g_files;
std::set<std::string> g_dirs;
std::string g_open;

std::string content(const char* path) {
    auto it = g_files.find(path);
    return it == g_files.end() ? std::string("<missing>")
                               : std::string(it->second.begin(), it->second.end());
}

void reset() {
    g_files.clear();
    g_dirs = {"/kaihen"};
    g_open.clear();
}

} // namespace

extern "C" {

void* armGetTls(void) {
    return g_tls;
}

// OpenSdCardFileSystem: answer with the SD card's session as a move handle.
Result svcSendSyncRequest(Handle) {
    std::memset(g_tls, 0, sizeof(g_tls));
    HipcRequest response = hipcMakeRequest(g_tls, (HipcMetadata){
        .num_data_words = 8,
        .num_move_handles = 1,
    });
    response.move_handles[0] = SdHandle;
    CmifOutHeader* header = static_cast<CmifOutHeader*>(
        cmifGetAlignedDataStart(response.data_words, g_tls));
    header->magic = CMIF_OUT_HEADER_MAGIC;
    return 0;
}

Result fsFsGetEntryType(FsFileSystem*, const char* path, FsDirEntryType* out) {
    if (g_files.count(path)) {
        *out = FsDirEntryType_File;
        return 0;
    }
    if (g_dirs.count(path)) {
        *out = FsDirEntryType_Dir;
        return 0;
    }
    return Missing;
}

Result fsFsCreateDirectory(FsFileSystem*, const char* path) {
    g_dirs.insert(path);
    return 0;
}

Result fsFsCreateFile(FsFileSystem*, const char* path, s64 size, u32) {
    if (g_files.count(path) || g_dirs.count(path)) return Exists;
    g_files[path].assign(static_cast<size_t>(size), 0);
    return 0;
}

Result fsFsDeleteFile(FsFileSystem*, const char* path) {
    return g_files.erase(path) ? 0 : Missing;
}

Result fsFsRenameFile(FsFileSystem*, const char* from, const char* to) {
    if (!g_files.count(from)) return Missing;
    if (g_files.count(to) || g_dirs.count(to)) return Exists;
    g_files[to] = g_files[from];
    g_files.erase(from);
    return 0;
}

Result fsFsOpenFile(FsFileSystem*, const char* path, u32, FsFile*) {
    if (!g_files.count(path)) return Missing;
    g_open = path;
    return 0;
}

Result fsFileWrite(FsFile*, s64 offset, const void* bytes, u64 size, u32) {
    std::vector<u8>& file = g_files[g_open];
    if (static_cast<u64>(offset) + size > file.size()) return Exists;
    std::memcpy(file.data() + offset, bytes, size);
    return 0;
}

Result fsFileRead(FsFile*, s64, void*, u64, u32, u64*) { return Missing; }
Result fsFileGetSize(FsFile*, s64*) { return Missing; }
Result fsFileFlush(FsFile*) { return 0; }
void fsFileClose(FsFile*) { g_open.clear(); }
Result fsFsCommit(FsFileSystem*) { return 0; }
void fsFsClose(FsFileSystem*) {}

} // extern "C"

int main() {
    constexpr Handle Root = 1;
    const char* path = "/kaihen/settings.json";
    const char* part = "/kaihen/settings.json.part";

    reset();
    {
        SdWriter writer;
        expect(R_SUCCEEDED(writer.begin(Root, path, 3)), "begin on a new file");
        expect(R_SUCCEEDED(writer.write("new", 3)), "write a new file");
        expect(content(path) == "<missing>", "new file absent before finish");
        expect(R_SUCCEEDED(writer.finish()), "finish a new file");
    }
    expect(content(path) == "new", "new file written");
    expect(!g_files.count(part), "no part file after finish");

    reset();
    g_files[path] = {'o', 'l', 'd'};
    {
        SdWriter writer;
        expect(R_SUCCEEDED(writer.begin(Root, path, 4)), "begin over an old file");
        expect(content(path) == "old", "old file kept by begin");
        expect(R_SUCCEEDED(writer.write("ne", 2)), "write half of the new file");
        expect(R_FAILED(writer.finish()), "finish refuses a short file");
    }
    expect(content(path) == "old", "old file kept after a short write");
    expect(!g_files.count(part), "short write removes its part file");

    reset();
    g_files[path] = {'o', 'l', 'd'};
    {
        SdWriter writer;
        expect(R_SUCCEEDED(writer.begin(Root, path, 3)), "begin before close");
        expect(R_SUCCEEDED(writer.write("new", 3)), "write before close");
        writer.close();
    }
    expect(content(path) == "old", "old file kept when closed before finish");
    expect(!g_files.count(part), "close removes the part file");

    reset();
    g_files[path] = {'o', 'l', 'd'};
    g_files[part] = {'s', 't', 'a', 'l', 'e'};
    {
        SdWriter writer;
        expect(R_SUCCEEDED(writer.begin(Root, path, 3)), "begin over a stale part file");
        expect(R_SUCCEEDED(writer.write("new", 3)), "write over a stale part file");
        expect(R_SUCCEEDED(writer.finish()), "finish over a stale part file");
    }
    expect(content(path) == "new", "old file replaced");
    expect(!g_files.count(part), "stale part file gone");

    reset();
    g_dirs.insert(path);
    {
        SdWriter writer;
        expect(R_FAILED(writer.begin(Root, path, 3)), "directory at the path refused");
    }
    expect(!g_files.count(part), "refused path leaves no part file");

    reset();
    {
        // Fits FS's path buffer, but not with ".part" appended.
        std::string long_path = "/kaihen/";
        long_path.append(FS_MAX_PATH - 1 - long_path.size() - 2, 'a');
        SdWriter writer;
        expect(R_FAILED(writer.begin(Root, long_path.c_str(), 1)), "path too long for its part file");
        expect(g_files.empty(), "too long path creates nothing");
    }

    if (g_failures) {
        std::printf("sd writer test: %d failures\n", g_failures);
        return 1;
    }
    std::printf("sd writer test: PASS\n");
    return 0;
}
