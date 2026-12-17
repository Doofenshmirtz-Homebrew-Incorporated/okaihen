// SPDX-License-Identifier: GPL-2.0-only
#include "codefs_ips.hpp"
#include "codefs_virtual_file.hpp"

#include <new>

extern "C" {
extern void* layeredfsSdFilesystem __attribute__((visibility("hidden")));
extern uintptr_t layeredfsFsBlockManager __attribute__((visibility("hidden")));
extern LayeredFs::CodeFsBindingTable* layeredfsCodeFsBindings
    __attribute__((visibility("hidden")));
}

namespace LayeredFs {
namespace {

constexpr uint64_t StateAllocationSize = 0x1000;
constexpr uint64_t Lz4DecoderAllocationSize = 0x21000;
constexpr uint64_t ZbicDecoderAllocationSize =
    (sizeof(NsoZbicDecoder) + 0xfff) & ~uint64_t(0xfff);
constexpr uint64_t PatchBytesLimit = 0x1000000;
// Patch bytes, their records, and one persistent decoder.
constexpr uint64_t ArenaLimit =
    PatchBytesLimit + 0x40000 + ZbicDecoderAllocationSize;
constexpr size_t PatchRecordLimit = 8192;
constexpr uint32_t InvalidFileResult = 0xd401;

struct NsoFileState {
    NsoFileState(void* source_file, const FsBlockMethods& block_methods)
        : file(source_file), blocks(block_methods),
          arena(block_methods, ArenaLimit),
          patches{}, decoder(nullptr), decoder_busy(0), retained(false) {}

    void* file;
    FsBlockMethods blocks;
    FsArena arena;
    NsoVirtualView view;
    NsoIpsList patches;
    void* decoder;
    uint32_t decoder_busy;
    bool retained;
};

static_assert(sizeof(NsoFileState) <= StateAllocationSize);
static_assert(sizeof(NsoLz4Decoder) <= Lz4DecoderAllocationSize);

bool isZbic(const NsoFileState& state) {
    return (state.view.original_flags & 0x80) != 0;
}

uint64_t decoderSize(const NsoFileState& state) {
    return isZbic(state) ? sizeof(NsoZbicDecoder) : sizeof(NsoLz4Decoder);
}

uint64_t decoderAllocationSize(const NsoFileState& state) {
    return isZbic(state) ? ZbicDecoderAllocationSize
                         : Lz4DecoderAllocationSize;
}

bool readNsoSource(void* context, uint64_t offset,
                   void* output, size_t size) {
    return readNativeFile(static_cast<NsoFileState*>(context)->file,
                          offset, output, size);
}

void* allocatePatchRecord(void* context, size_t size) {
    return static_cast<NsoFileState*>(context)->arena.allocate(size);
}

NsoFileState* createState(void* file) {
    const FsBlockMethods blocks = fsBlockMethods();
    void* memory = nullptr;
    if (blocks.allocate(blocks.manager, &memory, StateAllocationSize) ||
        !memory) return nullptr;
    return new (memory) NsoFileState(file, blocks);
}

void destroyState(void* pointer) {
    auto* state = static_cast<NsoFileState*>(pointer);
    const FsBlockMethods blocks = state->blocks;
    void* file = state->file;
    const bool retained = state->retained;
    state->arena.releaseAll();
    state->~NsoFileState();
    if (retained) nativeCodeFsFileMethods().release(file);
    blocks.release(blocks.manager, state, StateAllocationSize);
}

bool loadPatch(NsoFileState* state, const CodeFsPatchFile& patch,
               uint64_t* total_bytes) {
    if (patch.size < 8 || patch.size > PatchBytesLimit ||
        patch.size > PatchBytesLimit - *total_bytes)
        return false;
    void* file = nullptr;
    const CodeFsFileMethods methods = nativeCodeFsFileMethods();
    CodeFsFileOutput output = {&file};
    if (methods.open(layeredfsSdFilesystem, &output,
                     patch.path, 1) || !file) return false;
    int64_t size = 0;
    const uint32_t size_result = methods.get_size(file, &size);
    if (size_result || size < 0 ||
        static_cast<uint64_t>(size) != patch.size) {
        methods.release(file);
        return false;
    }
    auto* bytes = static_cast<uint8_t*>(state->arena.allocate(patch.size));
    const bool read = bytes && readNativeFile(file, 0, bytes, patch.size);
    methods.release(file);
    if (!read) return false;
    if (appendNsoIpsRecords(&state->patches, bytes, patch.size,
                            allocatePatchRecord, state,
                            PatchRecordLimit) != NsoIpsStatus::Success)
        return false;
    *total_bytes += patch.size;
    return true;
}

bool prepareState(NsoFileState* state,
                  const CodeFsMountWorkspace& workspace,
                  const uint8_t header[NsoHeaderSize], uint64_t file_size) {
    uint64_t total_bytes = 0;
    for (size_t index = 0; index < workspace.patch_count; index++) {
        const CodeFsPatchFile& patch = workspace.patches[index];
        if (!nsoIpsNameMatchesBuildId(patch.path, header + 0x40))
            continue;
        if (!loadPatch(state, patch, &total_bytes)) return false;
    }
    if (!state->patches.count) return false;
    const NsoSource source = {state, readNsoSource, file_size};
    if (buildNsoVirtualView(&state->view, source,
                            state->patches.first) !=
        NsoViewStatus::Success) return false;
    // Without the decoder's memory the game loads its native, unpatched NSO.
    if (state->view.original_flags & 7) {
        state->decoder = state->arena.allocate(decoderSize(*state));
        if (!state->decoder) return false;
    }
    return true;
}

// A ZBIC decoder's buffers need no clearing, only its state.
void clearDecoder(const NsoFileState& state, void* decoder) {
    auto* bytes = static_cast<uint8_t*>(decoder);
    const size_t size = isZbic(state) ? NsoZbicStateSize
                                      : sizeof(NsoLz4Decoder);
    for (size_t index = 0; index < size; index++)
        bytes[index] = 0;
}

uint32_t readPatched(void* view, uint64_t* count,
                     int64_t offset, const CodeFsFileBuffer* buffer,
                     int64_t size, uint32_t option) {
    auto* state = static_cast<NsoFileState*>(view);
    if (!count || !buffer || !buffer->data || offset < 0 || size < 0 ||
        static_cast<uint64_t>(size) > buffer->capacity || option)
        return InvalidFileResult;
    void* decoder = nullptr;
    bool borrowed = false;
    if (state->decoder) {
        uint32_t unlocked = 0;
        borrowed = __atomic_compare_exchange_n(
            &state->decoder_busy, &unlocked, 1, false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
        if (borrowed) decoder = state->decoder;
        else {
            void* memory = nullptr;
            if (state->blocks.allocate(state->blocks.manager, &memory,
                                       decoderAllocationSize(*state)) ||
                !memory) return InvalidFileResult;
            decoder = memory;
            clearDecoder(*state, decoder);
        }
    }
    NsoVirtualReader reader = {};
    if (isZbic(*state)) reader.zbic = static_cast<NsoZbicDecoder*>(decoder);
    else reader.lz4 = static_cast<NsoLz4Decoder*>(decoder);
    size_t actual = 0;
    const NsoViewStatus result = readNsoVirtualView(
        state->view, &reader, static_cast<uint64_t>(offset), buffer->data,
        static_cast<size_t>(size), &actual);
    if (borrowed) {
        __atomic_store_n(&state->decoder_busy, 0, __ATOMIC_RELEASE);
    } else if (decoder) {
        state->blocks.release(state->blocks.manager, decoder,
                              decoderAllocationSize(*state));
    }
    if (result != NsoViewStatus::Success) return InvalidFileResult;
    *count = actual;
    return 0;
}

uint32_t sizePatched(void* view, int64_t* size) {
    const auto* state = static_cast<const NsoFileState*>(view);
    if (!size || state->view.virtual_size > INT64_MAX)
        return InvalidFileResult;
    *size = static_cast<int64_t>(state->view.virtual_size);
    return 0;
}

} // namespace
} // namespace LayeredFs

extern "C" void layeredfsTryPatchCodeFsFile(
    void* file, const LayeredFs::CodeFsMountWorkspace* workspace) {
    using namespace LayeredFs;
    if (!file || !workspace || !workspace->patch_count ||
        !layeredfsFsBlockManager || !layeredfsCodeFsBindings) return;
    const CodeFsFileMethods methods = nativeCodeFsFileMethods();
    int64_t size = 0;
    if (methods.get_size(file, &size) || size < 0 ||
        static_cast<uint64_t>(size) < NsoHeaderSize) return;
    uint8_t header[NsoHeaderSize];
    if (!readNativeFile(file, 0, header, sizeof(header)) ||
        header[0] != 'N' || header[1] != 'S' ||
        header[2] != 'O' || header[3] != '0') return;
    bool matched = false;
    for (size_t index = 0; index < workspace->patch_count; index++) {
        if (nsoIpsNameMatchesBuildId(workspace->patches[index].path,
                                     header + 0x40)) {
            matched = true;
            break;
        }
    }
    if (!matched) return;
    NsoFileState* state = createState(file);
    if (!state) return;
    if (!prepareState(state, *workspace, header, size)) {
        destroyState(state);
        return;
    }
    // The binding's reference keeps the native source live until the last
    // virtual reader has left after the client's Release; destroyState
    // drops it.
    state->retained = true;
    CodeFsVirtualFileOps ops = {};
    ops.read = readPatched;
    ops.get_size = sizePatched;
    ops.destroy = destroyState;
    if (!bindVirtualFile(file, state, ops)) {
        state->retained = false;
        destroyState(state);
    }
}
