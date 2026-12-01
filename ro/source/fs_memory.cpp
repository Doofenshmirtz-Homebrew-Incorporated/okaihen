// SPDX-License-Identifier: GPL-2.0-only
#include "fs_memory.h"

#include <atomic>
#include <cstring>
#include <switch.h>
#include "results.h"
#include <cstdlib>
#include <switch/result.h>
extern "C" {
#include <switch/kernel/svc.h>
#include <switch/kernel/virtmem.h>
#include <switch/arm/cache.h>
#include <switch/sf/hipc.h>
#include <switch/sf/cmif.h>
}
#include "../../common/ro_dmnt.h"
#include "process_memory.h"
#include "session.h"
#include "wire.h"
#include "ips_patches.hpp"

namespace {

constexpr u64 FilesystemProgramId = 0x0400000000000000ULL;
constexpr u64 PageSize = 0x1000;
constexpr u64 MaximumReadSize = 0x400000;
constexpr u64 MaximumWriteSize = 256;
constexpr u64 MaximumCodePatchSize = 16;
// The FS text sizes that LayeredFS has plans for: FS with and without the
// exFAT driver (layeredfs/fs_plan.cpp). Only their last page changes
// permission.
constexpr u64 PlannedFsTextSizes[] = {0x24e000, 0x23e000};
constexpr size_t MessageSize = 0x100;

//-----------------------------------------------------------------------------
// The adopted FS process
//-----------------------------------------------------------------------------

/// The FS process handle the bootstrap copies in at startup. It backs the
/// ldr:ro FS commands, which their homebrew clients reach without a handle.
std::atomic<Handle> g_filesystem_process{INVALID_HANDLE};
u64 g_filesystem_pid = 0;
u64 g_filesystem_program_id = 0;
bool g_filesystem_program_verified = false;

/// Keeps @p process as RO's FS process. The handle is owned by the caller:
/// it is closed here only on the failure paths.
Result adoptFilesystemProcess(Handle process) {
    if (process == INVALID_HANDLE)
        return RoResult_BadRequest;

    u64 process_id = 0;
    Result rc = svcGetProcessId(&process_id, process);
    if (R_FAILED(rc))
        return rc;

    u64 program_id = 0;
    bool verified = false;
    rc = svcGetInfo(&program_id, InfoType_ProgramId, process, 0);
    if (R_SUCCEEDED(rc)) {
        if (program_id != FilesystemProgramId)
            return RoResult_BadRequest;
        verified = true;
    }
    // A copied process handle may not answer svcGetInfo. RO still adopts:
    // every later command checks the process ID, and the client's own
    // signature checks gate what is patched.

    Handle expected = INVALID_HANDLE;
    if (!g_filesystem_process.compare_exchange_strong(expected, process))
        return RoResult_BadRequest; // Adopted already this boot.

    g_filesystem_pid = process_id;
    g_filesystem_program_id = program_id;
    g_filesystem_program_verified = verified;
    return 0;
}

/// Checks a request against the adopted process. No handle query is needed.
bool checkAdoptedRequest(const RoProcessMemoryRequest& request, u64 limit, u64 capacity) {
    return g_filesystem_process.load() != INVALID_HANDLE && request.process_id == g_filesystem_pid &&
           request.size && request.size <= limit && request.size <= capacity &&
           request.address <= UINT64_MAX - request.size;
}

struct PatchRecord {
    PatchRecord* next;
    RoFsPatchSession* owner;
    Handle process;
    u64 process_id;
    u64 address;
    u64 size;
    bool retain_on_close;
    u8 original[16];
    u8 replacement[16];
};

struct CodeMappingRecord {
    CodeMappingRecord* next;
    RoFsPatchSession* owner;
    Handle process;
    OuncehenFsCodeMapping mapping;
};

// RO serves these sessions on one thread. Records remain here until an
// explicit unpatch or successful cleanup when their session closes.
PatchRecord* g_patches = nullptr;
CodeMappingRecord* g_code_mappings = nullptr;

bool overlaps(u64 first, u64 first_size, u64 second, u64 second_size) {
    return first < second + second_size && second < first + first_size;
}

PatchRecord* findPatch(RoFsPatchSession* owner, u64 process_id, u64 address) {
    for (PatchRecord* patch = g_patches; patch; patch = patch->next) {
        if (patch->owner == owner && patch->process_id == process_id &&
            patch->address == address)
            return patch;
    }
    return nullptr;
}

void releaseRecord(PatchRecord* record) {
    PatchRecord** link = &g_patches;
    while (*link && *link != record)
        link = &(*link)->next;
    if (*link == record)
        *link = record->next;
    svcCloseHandle(record->process);
    std::free(record);
}

CodeMappingRecord* findCodeMapping(const OuncehenFsCodeMapping& mapping) {
    for (CodeMappingRecord* record = g_code_mappings; record; record = record->next) {
        if (!std::memcmp(&record->mapping, &mapping, sizeof(mapping)))
            return record;
    }
    return nullptr;
}

void releaseCodeMapping(CodeMappingRecord* record) {
    CodeMappingRecord** link = &g_code_mappings;
    while (*link && *link != record)
        link = &(*link)->next;
    if (*link == record)
        *link = record->next;
    svcCloseHandle(record->process);
    std::free(record);
}

/// Checks that @p process is FS with the requested process ID, and that the
/// range fits the caller's buffer and the command's limit.
Result checkFsRequest(Handle process, const RoProcessMemoryRequest& request, u64 limit, u64 capacity) {
    u64 process_id = 0;
    u64 program_id = 0;
    Result rc = svcGetProcessId(&process_id, process);
    if (R_SUCCEEDED(rc))
        rc = svcGetInfo(&program_id, InfoType_ProgramId, process, 0);
    if (R_FAILED(rc))
        return rc;

    if (program_id != FilesystemProgramId || request.process_id != process_id || !request.size ||
        request.size > limit || request.size > capacity || request.address > UINT64_MAX - request.size)
        return RoResult_BadRequest;
    return 0;
}

Result queryFsMemory(Handle process, const RoProcessMemoryRequest& request,
                     void* output, u64 capacity) {
    u64 process_id = 0;
    u64 program_id = 0;
    Result rc = svcGetProcessId(&process_id, process);
    if (R_SUCCEEDED(rc))
        rc = svcGetInfo(&program_id, InfoType_ProgramId, process, 0);
    if (R_FAILED(rc))
        return rc;
    if (program_id != FilesystemProgramId || request.process_id != process_id ||
        request.size || request.reserved || !output || capacity < sizeof(MemoryInfo))
        return RoResult_BadRequest;

    MemoryInfo info = {};
    u32 page = 0;
    rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_SUCCEEDED(rc))
        std::memcpy(output, &info, sizeof(info));
    return rc;
}

/// Checks that the range lies in one block of FS code memory: static or
/// mutable code for a read, writable mutable code for a write.
Result checkCodeBlock(Handle process, const RoProcessMemoryRequest& request, bool write) {
    MemoryInfo info = {};
    u32 page = 0;
    const Result rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;

    const bool inside = request.address >= info.addr && request.size <= info.size &&
                        request.address - info.addr <= info.size - request.size;
    const bool data = (info.type == MemType_Heap || info.type == MemType_MappedMemory) &&
                      (info.perm & Perm_R);
    const bool code = write ? (info.type == MemType_CodeMutable && (info.perm & Perm_W))
                            : (info.type == MemType_CodeStatic || info.type == MemType_CodeMutable ||
                               data);
    if (!inside || !code || info.attr)
        return RoResult_BadRequest;
    return 0;
}

Result checkHeapBlock(Handle process, const RoProcessMemoryRequest& request) {
    MemoryInfo info = {};
    u32 page = 0;
    const Result rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    if (info.type != MemType_Heap || info.perm != Perm_Rw || info.attr ||
        request.address < info.addr || request.size > info.size ||
        request.address - info.addr > info.size - request.size)
        return RoResult_BadRequest;
    return 0;
}

Result checkMutableBlock(Handle process, const RoProcessMemoryRequest& request) {
    MemoryInfo info = {};
    u32 page = 0;
    const Result rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    if (info.type != MemType_CodeMutable || info.perm != Perm_Rw || info.attr ||
        request.address < info.addr || request.size > info.size ||
        request.address - info.addr > info.size - request.size)
        return RoResult_BadRequest;
    return 0;
}

/// The pages of a range, mapped into RO.
struct MappedRange {
    void* local;
    u64 page_address;
    u64 mapping_size;
    u8* bytes;
};

Result mapRange(Handle process, u64 address, u64 size, MappedRange* out) {
    const u64 page_address = address & ~(PageSize - 1);
    const u64 within_page = address - page_address;
    const u64 mapping_size = (within_page + size + PageSize - 1) & ~(PageSize - 1);

    virtmemLock();
    void* local = virtmemFindAslr(mapping_size, PageSize);
    if (!local) {
        virtmemUnlock();
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    const Result rc = svcMapProcessMemory(local, process, page_address, mapping_size);
    virtmemUnlock();
    if (R_FAILED(rc))
        return rc;

    *out = MappedRange{local, page_address, mapping_size, static_cast<u8*>(local) + within_page};
    return 0;
}

Result unmapRange(Handle process, const MappedRange& range) {
    return svcUnmapProcessMemory(range.local, process, range.page_address, range.mapping_size);
}

Result readFsMemory(Handle process, const RoProcessMemoryRequest& request, void* output, u64 capacity) {
    Result rc = checkFsRequest(process, request, MaximumReadSize, capacity);
    if (R_SUCCEEDED(rc))
        rc = checkCodeBlock(process, request, false);
    RoMappedRange range;
    if (R_SUCCEEDED(rc))
        rc = roMapProcessRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    std::memcpy(output, range.bytes, request.size);
    return roUnmapProcessRange(process, range);
}

Result writeFsMemory(Handle process, const RoProcessMemoryRequest& request, const void* input, u64 capacity) {
    Result rc = checkFsRequest(process, request, MaximumWriteSize, capacity);
    if (R_SUCCEEDED(rc))
        rc = checkCodeBlock(process, request, true);
    RoMappedRange range;
    if (R_SUCCEEDED(rc))
        rc = roMapProcessRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    std::memcpy(range.bytes, input, request.size);
    armDCacheFlush(range.bytes, request.size);
    return roUnmapProcessRange(process, range);
}

/// The server's own view of a mapped range must be plain read-write memory.
Result checkLocalAlias(const MappedRange& range) {
    MemoryInfo alias = {};
    u32 page = 0;
    const Result rc = svcQueryMemory(&alias, &page, reinterpret_cast<u64>(range.local));
    if (R_FAILED(rc))
        return rc;
    if (alias.perm != (Perm_R | Perm_W) || alias.attr)
        return RoResult_BadRequest;
    return 0;
}

/// Maps @p address, journals what is there, optionally writes @p write_bytes,
/// and unmaps. On a write, verifies that the bytes stuck.
Result accessCodeRange(Handle process, u64 address, u64 size, const void* write_bytes,
                      u8* journal, bool* wrote, Result* detail) {
    *wrote = false;
    if (detail) *detail = 0;
    MappedRange range;
    Result rc = mapRange(process, address, size, &range);
    if (R_FAILED(rc)) {
        if (detail) *detail = rc;
        return rc;
    }
    rc = checkLocalAlias(range);
    if (R_SUCCEEDED(rc) && journal)
        std::memcpy(journal, range.bytes, size);
    if (R_SUCCEEDED(rc) && write_bytes) {
        std::memcpy(range.bytes, write_bytes, size);
        armDCacheFlush(range.bytes, size);
        armICacheInvalidate(range.bytes, size);
        *wrote = true;
        if (std::memcmp(range.bytes, write_bytes, size))
            rc = RoResult_PatchVerifyFailed;
    }
    const Result unmap_rc = unmapRange(process, range);
    if (R_SUCCEEDED(rc))
        rc = unmap_rc;
    if (R_FAILED(rc) && detail) *detail = rc;
    return rc;
}

void fillQueryResult(RoProcessQueryResult* out, u64 process_id, u64 program_id,
                     const MemoryInfo& info, u32 page) {
    out->process_id = process_id;
    out->program_id = program_id;
    out->base_address = info.addr;
    out->size = info.size;
    out->memory_type = info.type;
    out->memory_attr = info.attr;
    out->permission = info.perm;
    out->ipc_refcount = info.ipc_refcount;
    out->device_refcount = info.device_refcount;
    out->page_info = page;
}

//-----------------------------------------------------------------------------
// ro:dmnt serving
//-----------------------------------------------------------------------------
Result readFsHeap(Handle process, const RoProcessMemoryRequest& request,
                  void* output, u64 capacity) {
    if (!output)
        return RoResult_BadRequest;
    Result rc = checkFsRequest(process, request, MaximumReadSize, capacity);
    if (R_SUCCEEDED(rc))
        rc = checkHeapBlock(process, request);
    RoMappedRange range;
    if (R_SUCCEEDED(rc))
        rc = roMapProcessRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;
    std::memcpy(output, range.bytes, request.size);
    return roUnmapProcessRange(process, range);
}

Result publishFsContext(Handle process,
                        const OuncehenFsContextPublication& publication) {
    if ((publication.address & 7) || !publication.expected ||
        !publication.replacement)
        return RoResult_BadRequest;
    const RoProcessMemoryRequest range = {
        publication.process_id, publication.address, sizeof(u64), 0,
    };
    Result rc = checkFsRequest(process, range, sizeof(u64), sizeof(u64));
    if (R_SUCCEEDED(rc))
        rc = checkHeapBlock(process, range);
    RoMappedRange mapped;
    if (R_SUCCEEDED(rc))
        rc = roMapProcessRange(process, range.address, range.size, &mapped);
    if (R_FAILED(rc))
        return rc;

    MemoryInfo alias = {};
    u32 page = 0;
    rc = svcQueryMemory(&alias, &page, reinterpret_cast<u64>(mapped.local));
    if (R_SUCCEEDED(rc) && (alias.perm != Perm_Rw || alias.attr))
        rc = RoResult_BadRequest;
    if (R_SUCCEEDED(rc)) {
        u64 expected = publication.expected;
        if (!__atomic_compare_exchange_n(
                reinterpret_cast<u64*>(mapped.bytes), &expected,
                publication.replacement, false,
                __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            rc = RoResult_BadRequest;
        } else {
            armDCacheFlush(mapped.bytes, sizeof(u64));
        }
    }
    const Result unmap = roUnmapProcessRange(process, mapped);
    return R_FAILED(unmap) ? unmap : rc;
}

Result replaceFsData(Handle process, const RoProcessMemoryRequest& request,
                     const void* expected, u64 expected_size,
                     const void* replacement, u64 replacement_size,
                     bool mutable_code) {
    if (!expected || !replacement)
        return RoResult_BadRequest;
    Result rc = checkFsRequest(process, request, MaximumWriteSize,
                               expected_size < replacement_size ? expected_size : replacement_size);
    if (R_SUCCEEDED(rc))
        rc = mutable_code ? checkMutableBlock(process, request)
                          : checkHeapBlock(process, request);
    RoMappedRange range;
    if (R_SUCCEEDED(rc))
        rc = roMapProcessRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    MemoryInfo alias = {};
    u32 page = 0;
    rc = svcQueryMemory(&alias, &page, reinterpret_cast<u64>(range.local));
    if (R_SUCCEEDED(rc) && (alias.perm != Perm_Rw || alias.attr))
        rc = RoResult_BadRequest;
    if (R_SUCCEEDED(rc) && std::memcmp(range.bytes, expected, request.size))
        rc = RoResult_BadRequest;
    if (R_SUCCEEDED(rc)) {
        std::memcpy(range.bytes, replacement, request.size);
        armDCacheFlush(range.bytes, request.size);
    }
    const Result unmap_result = roUnmapProcessRange(process, range);
    return R_FAILED(unmap_result) ? unmap_result : rc;
}

Result mapFsCode(RoFsPatchSession* owner, Handle process,
                 const OuncehenFsCodeMapping& mapping, bool* retain_process) {
    constexpr u64 MaximumMappingSize = 0x400000;
    if (!mapping.size || mapping.size > MaximumMappingSize ||
        ((mapping.source | mapping.destination | mapping.size) & (PageSize - 1)) ||
        mapping.source > UINT64_MAX - mapping.size ||
        mapping.destination > UINT64_MAX - mapping.size)
        return RoResult_BadRequest;

    const RoProcessMemoryRequest source = {
        mapping.process_id, mapping.source, mapping.size, 0,
    };
    Result rc = checkFsRequest(process, source, MaximumMappingSize, MaximumMappingSize);
    if (R_SUCCEEDED(rc))
        rc = checkHeapBlock(process, source);
    if (R_FAILED(rc))
        return rc;

    MemoryInfo free_region = {};
    u32 page = 0;
    rc = svcQueryProcessMemory(&free_region, &page, process, mapping.destination);
    if (R_FAILED(rc))
        return rc;
    if (free_region.type != MemType_Unmapped || mapping.destination < free_region.addr ||
        mapping.size > free_region.size ||
        mapping.destination - free_region.addr > free_region.size - mapping.size)
        return RoResult_BadRequest;
    if (findCodeMapping(mapping))
        return RoResult_BadRequest;

    auto* record = static_cast<CodeMappingRecord*>(std::calloc(1, sizeof(CodeMappingRecord)));
    if (!record)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    rc = svcMapProcessCodeMemory(process, mapping.destination, mapping.source, mapping.size);
    if (R_FAILED(rc)) {
        std::free(record);
        return rc;
    }

    // Record ownership before changing permissions. If rollback fails, the
    // mapping and process handle remain available for explicit cleanup.
    *record = {g_code_mappings, owner, process, mapping};
    g_code_mappings = record;
    *retain_process = true;
    rc = svcSetProcessMemoryPermission(process, mapping.destination, mapping.size, Perm_Rx);
    if (R_FAILED(rc)) {
        const Result rollback = svcUnmapProcessCodeMemory(
            process, mapping.destination, mapping.source, mapping.size);
        if (R_SUCCEEDED(rollback)) {
            releaseCodeMapping(record);
        }
        return R_FAILED(rollback) ? rollback : rc;
    }
    return 0;
}

Result unmapFsCode(RoFsPatchSession* owner, const OuncehenFsCodeMapping& mapping) {
    CodeMappingRecord* record = findCodeMapping(mapping);
    if (!record || (record->owner && record->owner != owner))
        return RoResult_BadRequest;
    const Result rc = svcUnmapProcessCodeMemory(record->process, mapping.destination,
                                                mapping.source, mapping.size);
    if (R_SUCCEEDED(rc))
        releaseCodeMapping(record);
    return rc;
}

bool isPlannedFsTextSize(u64 size) {
    for (const u64 planned : PlannedFsTextSizes) {
        if (size == planned) return true;
    }
    return false;
}

Result setFsTextTailPermission(Handle process,
                               const OuncehenFsTextPermission& request) {
    const RoProcessMemoryRequest range = {
        request.process_id, request.address, request.size, 0,
    };
    Result rc = checkFsRequest(process, range, PageSize, PageSize);
    if (R_FAILED(rc))
        return rc;
    if ((request.address & (PageSize - 1)) || request.size != PageSize ||
        (request.permission != Perm_X && request.permission != Perm_Rx))
        return RoResult_BadRequest;

    MemoryInfo region = {};
    u32 page = 0;
    rc = svcQueryProcessMemory(&region, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    if (region.type != MemType_CodeStatic || region.attr ||
        (region.perm != Perm_X && region.perm != Perm_Rx))
        return RoResult_BadRequest;

    // X -> RX starts from a complete planned text mapping. RX -> X starts
    // from the single-page mapping made by the first permission change.
    if (request.permission == Perm_Rx) {
        if (region.perm != Perm_X || !isPlannedFsTextSize(region.size) ||
            request.address != region.addr + region.size - PageSize)
            return RoResult_BadRequest;
    } else {
        if (region.perm != Perm_Rx || region.addr != request.address ||
            region.size != PageSize)
            return RoResult_BadRequest;
    }
    return svcSetProcessMemoryPermission(
        process, request.address, request.size,
        static_cast<u32>(request.permission));
}

/// Replaces a short FS executable span through RO's writable process alias.
/// This is the native instruction-patch route used by the acquisition probe
/// (ns2jb/engine/switch2/ro/payload/process.c, command 0x524f0014).
Result patchFsCode(Handle process, const RoProcessCodePatchRequest& patch, bool* changed) {
    *changed = false;
    const RoProcessMemoryRequest& request = patch.range;
    Result rc = checkFsRequest(process, request, MaximumCodePatchSize,
                               MaximumCodePatchSize);
    if (R_FAILED(rc))
        return rc;

    if ((request.address & 3) || (request.size != 4 && request.size != 16) ||
        (request.address & (PageSize - 1)) + request.size > PageSize)
        return RoResult_BadRequest;

    MemoryInfo remote = {};
    u32 page = 0;
    rc = svcQueryProcessMemory(&remote, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    if (remote.type != MemType_CodeStatic || !(remote.perm & Perm_X) || remote.attr ||
        request.address < remote.addr || request.size > remote.size ||
        request.address - remote.addr > remote.size - request.size)
        return RoResult_BadRequest;

    RoMappedRange range;
    rc = roMapProcessRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    MemoryInfo alias = {};
    rc = svcQueryMemory(&alias, &page, reinterpret_cast<u64>(range.local));
    if (R_SUCCEEDED(rc) && (alias.perm != Perm_Rw || alias.attr))
        rc = RoResult_BadRequest;
    if (R_SUCCEEDED(rc) && std::memcmp(range.bytes, patch.expected, request.size))
        rc = RoResult_BadRequest;

    if (R_SUCCEEDED(rc)) {
        // The caller arranges that the affected code is not executing. A
        // four-byte branch patch is one aligned instruction store.
        auto* instructions = reinterpret_cast<volatile u32*>(range.bytes);
        for (u64 offset = 0; offset < request.size; offset += sizeof(u32)) {
            u32 replacement;
            std::memcpy(&replacement, patch.replacement + offset, sizeof(replacement));
            instructions[offset / sizeof(u32)] = replacement;
        }
        *changed = true;
        roPublishCode(range.bytes, request.size);
        if (std::memcmp(range.bytes, patch.replacement, request.size))
            rc = RoResult_BadRequest;
    }

    const Result unmap_result = roUnmapProcessRange(process, range);
    return R_FAILED(unmap_result) ? unmap_result : rc;
}

Result installFsPatch(RoFsPatchSession* owner, Handle process,
                      const RoProcessCodePatchRequest& patch, bool* retain_process) {
    if (patch.range.reserved & ~u64(OuncehenCodePatchFlag_RetainOnClose))
        return RoResult_BadRequest;
    u64 process_id = 0;
    Result rc = svcGetProcessId(&process_id, process);
    if (R_FAILED(rc))
        return rc;
    for (PatchRecord* current = g_patches; current; current = current->next) {
        if (current->process_id == process_id &&
            overlaps(current->address, current->size, patch.range.address,
                     patch.range.size))
            return MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);
    }

    auto* record = static_cast<PatchRecord*>(std::malloc(sizeof(PatchRecord)));
    if (!record)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    bool changed = false;
    rc = patchFsCode(process, patch, &changed);
    if (!changed) {
        std::free(record);
        return rc;
    }

    record->next = g_patches;
    record->owner = owner;
    record->process = process;
    record->process_id = process_id;
    record->address = patch.range.address;
    record->size = patch.range.size;
    record->retain_on_close =
        (patch.range.reserved & OuncehenCodePatchFlag_RetainOnClose) != 0;
    std::memcpy(record->original, patch.expected, sizeof(record->original));
    std::memcpy(record->replacement, patch.replacement, sizeof(record->replacement));
    g_patches = record;
    *retain_process = true;
    // Keep ownership even if publication or unmapping failed after the
    // instruction store. Closing this session can still restore the bytes.
    return rc;
}

Result restoreFsPatch(PatchRecord* record) {
    RoProcessCodePatchRequest request = {};
    request.range = {record->process_id, record->address, record->size, 0};
    std::memcpy(request.expected, record->replacement, sizeof(request.expected));
    std::memcpy(request.replacement, record->original, sizeof(request.replacement));
    bool changed = false;
    return patchFsCode(record->process, request, &changed);
}

/// Answers RoDiagnosticsCommand, if that is the request.
bool serveDiagnostics(void* message, const HipcParsedRequest& request) {
    const CmifInHeader* header = roGetRequestHeader(message, request, 0);
    if (!header || !roHasRequestShape(request, 0, 0, 1) || header->magic != CMIF_IN_HEADER_MAGIC ||
        header->command_id != RoDiagnosticsCommand)
        return false;

    const RoDiagnostics diagnostics = roGetDiagnostics();
    void* output = hipcGetBufferAddress(&request.data.recv_buffers[0]);
    const u64 capacity = hipcGetBufferSize(&request.data.recv_buffers[0]);
    Result rc = RoResult_BadRequest;
    if (output && capacity >= sizeof(diagnostics)) {
        std::memcpy(output, &diagnostics, sizeof(diagnostics));
        rc = 0;
    }
    roWriteReply(message, rc, 0, false);
    return true;
}

/// Answers RoProcessAdoptCommand. The command owns its copied handle: on
/// failure it is closed here, on success RO keeps it for the boot.
bool serveAdopt(void* message, const HipcParsedRequest& request) {
    const CmifInHeader* header = roGetRequestHeader(message, request, 0);
    if (!header || !roHasRequestShape(request, 1, 0, 0) || header->magic != CMIF_IN_HEADER_MAGIC ||
        header->command_id != RoProcessAdoptCommand)
        return false;

    const Handle process = request.data.copy_handles[0];
    const Result rc = adoptFilesystemProcess(process);
    if (R_FAILED(rc) && process != INVALID_HANDLE)
        svcCloseHandle(process);
    roWriteReply(message, rc, 0, false);
    return true;
}

/// Runs a read or write request, or returns RoResult_BadRequest for any other.
/// Runs an FS memory request. Returns KAIHEN_RESULT_UNKNOWN_COMMAND for a
/// command ID that ro:dmnt does not have.
Result runMemoryCommand(void* message, const HipcParsedRequest& request,
                        RoFsPatchSession* owner, bool* retain_process) {
    // The command decides the payload, so it is identified first: an
    // unknown command is UnknownCommand whatever its payload.
    const CmifInHeader* header = roGetRequestHeader(message, request, 0);
    if (!header || header->magic != CMIF_IN_HEADER_MAGIC)
        return RoResult_BadRequest;

    const bool read = header->command_id == RoProcessReadCommand;
    const bool write = header->command_id == RoProcessWriteCommand;
    const bool patch_code = header->command_id == RoProcessPatchCodeCommand;
    const bool unpatch_code = header->command_id == RoProcessUnpatchCodeCommand;
    const bool query = header->command_id == OuncehenRoQueryFsMemoryCommand;
    const bool read_heap = header->command_id == OuncehenRoReadFsHeapCommand;
    const bool replace_heap = header->command_id == OuncehenRoReplaceFsHeapCommand;
    const bool replace_mutable = header->command_id == OuncehenRoReplaceFsMutableCommand;
    const bool map_code = header->command_id == OuncehenRoMapFsCodeCommand;
    const bool unmap_code = header->command_id == OuncehenRoUnmapFsCodeCommand;
    const bool set_text_permission =
        header->command_id == OuncehenRoSetFsTextPermissionCommand;
    const bool publish_context =
        header->command_id == OuncehenRoPublishFsContextCommand;
    if (!read && !write && !patch_code && !unpatch_code && !query &&
        !read_heap && !replace_heap && !replace_mutable && !map_code &&
        !unmap_code && !set_text_permission && !publish_context)
        return KAIHEN_RESULT_UNKNOWN_COMMAND;
    header = roGetRequestHeader(message, request, sizeof(RoProcessMemoryRequest));
    if (!header)
        return RoResult_BadRequest;

    if (unpatch_code) {
        if (!roHasRequestShape(request, 0, 0, 0))
            return RoResult_BadRequest;
        RoProcessMemoryRequest range;
        std::memcpy(&range, header + 1, sizeof(range));
        PatchRecord* record = findPatch(owner, range.process_id, range.address);
        if (!record || record->size != range.size)
            return RoResult_BadRequest;
        Result rc = restoreFsPatch(record);
        if (R_SUCCEEDED(rc))
            releaseRecord(record);
        return rc;
    }
    if (unmap_code) {
        if (!roHasRequestShape(request, 0, 0, 0))
            return RoResult_BadRequest;
        OuncehenFsCodeMapping mapping;
        std::memcpy(&mapping, header + 1, sizeof(mapping));
        return unmapFsCode(owner, mapping);
    }
    if (!roHasRequestShape(request, 1, (replace_heap || replace_mutable) ? 2 : write ? 1 : 0,
                  (patch_code || read || query || read_heap) ? 1 : 0))
        return RoResult_BadRequest;

    const Handle process = request.data.copy_handles[0];
    if (process == INVALID_HANDLE)
        return RoResult_BadRequest;

    if (publish_context) {
        OuncehenFsContextPublication publication;
        std::memcpy(&publication, header + 1, sizeof(publication));
        return publishFsContext(process, publication);
    }

    if (set_text_permission) {
        OuncehenFsTextPermission permission;
        std::memcpy(&permission, header + 1, sizeof(permission));
        return setFsTextTailPermission(process, permission);
    }

    if (patch_code) {
        header = roGetRequestHeader(message, request, sizeof(RoProcessCodePatchRequest));
        void* owned_out = hipcGetBufferAddress(&request.data.recv_buffers[0]);
        if (!header || !owned_out ||
            hipcGetBufferSize(&request.data.recv_buffers[0]) != sizeof(u8))
            return RoResult_BadRequest;
        RoProcessCodePatchRequest patch;
        std::memcpy(&patch, header + 1, sizeof(patch));
        const Result rc = installFsPatch(owner, process, patch, retain_process);
        *static_cast<u8*>(owned_out) = *retain_process ? 1 : 0;
        return rc;
    }
    if (map_code) {
        OuncehenFsCodeMapping mapping;
        std::memcpy(&mapping, header + 1, sizeof(mapping));
        return mapFsCode(owner, process, mapping, retain_process);
    }

    RoProcessMemoryRequest args;
    std::memcpy(&args, header + 1, sizeof(args));
    if (query)
        return queryFsMemory(process, args,
                             hipcGetBufferAddress(&request.data.recv_buffers[0]),
                             hipcGetBufferSize(&request.data.recv_buffers[0]));
    if (read_heap)
        return readFsHeap(process, args,
                          hipcGetBufferAddress(&request.data.recv_buffers[0]),
                          hipcGetBufferSize(&request.data.recv_buffers[0]));
    if (replace_heap || replace_mutable)
        return replaceFsData(process, args,
                             hipcGetBufferAddress(&request.data.send_buffers[0]),
                             hipcGetBufferSize(&request.data.send_buffers[0]),
                             hipcGetBufferAddress(&request.data.send_buffers[1]),
                             hipcGetBufferSize(&request.data.send_buffers[1]),
                             replace_mutable);
    if (read) {
        return readFsMemory(process, args, hipcGetBufferAddress(&request.data.recv_buffers[0]),
                            hipcGetBufferSize(&request.data.recv_buffers[0]));
    }
    return writeFsMemory(process, args, hipcGetBufferAddress(&request.data.send_buffers[0]),
                         hipcGetBufferSize(&request.data.send_buffers[0]));
}

void closeRequestHandles(const HipcParsedRequest& request, bool retain_process) {
    for (u32 i = 0; i < request.meta.num_copy_handles; i++) {
        if (!(retain_process && i == 0) && request.data.copy_handles[i] != INVALID_HANDLE)
            svcCloseHandle(request.data.copy_handles[i]);
    }
    for (u32 i = 0; i < request.meta.num_move_handles; i++) {
        if (request.data.move_handles[i] != INVALID_HANDLE)
            svcCloseHandle(request.data.move_handles[i]);
    }
}

} // namespace

void roFsMemoryDispatch(void* message, RoFsPatchSession* owner) {
    if (roReplyQueryPointerBufferSize(message))
        return;

    const HipcParsedRequest request = hipcParseRequest(message);
    if (serveDiagnostics(message, request))
        return;
    if (serveAdopt(message, request))
        return; // The command consumed its own handle.

    const CmifInHeader* header = roGetRequestHeader(message, request, 0);
    if (header && header->magic == CMIF_IN_HEADER_MAGIC &&
        header->command_id == RoAdoptPatchFilesystemCommand) {
        Result rc = RoResult_BadRequest;
        if (roHasRequestShape(request, 1, 0, 0))
            rc = roAdoptPatchFilesystem(request.data.copy_handles[0]);
        closeRequestHandles(request, R_SUCCEEDED(rc));
        roWriteReply(message, rc, 0, false);
        return;
    }

    bool retain_process = false;
    const Result rc = runMemoryCommand(message, request, owner, &retain_process);
    closeRequestHandles(request, retain_process);
    roWriteReply(message, rc, 0, false);
}

Result roFsStatus(KaihenFsStatus* out) {
    std::memset(out, 0, sizeof(*out));
    out->process_id = g_filesystem_pid;
    out->program_id = g_filesystem_program_id;
    out->adopted = g_filesystem_process.load() != INVALID_HANDLE ? 1u : 0u;
    out->program_verified = g_filesystem_program_verified ? 1u : 0u;
    return 0;
}

Result roFsQuery(const RoProcessMemoryRequest& request, RoProcessQueryResult* out) {
    std::memset(out, 0, sizeof(*out));
    const Handle process = g_filesystem_process.load();
    if (process == INVALID_HANDLE || request.process_id != g_filesystem_pid ||
        request.size || request.reserved)
        return RoResult_BadRequest;

    MemoryInfo info = {};
    u32 page = 0;
    const Result rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    fillQueryResult(out, g_filesystem_pid, g_filesystem_program_id, info, page);
    return 0;
}

Result roFsRead(const RoProcessMemoryRequest& request, void* output, u64 capacity) {
    const Handle process = g_filesystem_process.load();
    if (!checkAdoptedRequest(request, MaximumReadSize, capacity))
        return RoResult_BadRequest;
    Result rc = checkCodeBlock(process, request, false);
    MappedRange range;
    if (R_SUCCEEDED(rc))
        rc = mapRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    std::memcpy(output, range.bytes, request.size);
    return unmapRange(process, range);
}

Result roFsPatch(const RoProcessMemoryRequest& request, const void* expected, u64 expected_size,
                 const void* replacement, u64 replacement_size, RoProcessPatchResult* out) {
    std::memset(out, 0, sizeof(*out));
    const Handle process = g_filesystem_process.load();
    const u64 size = request.size;
    if (process == INVALID_HANDLE || request.process_id != g_filesystem_pid ||
        size < 4 || size > RoProcessPatchMaximum || (size & 3) ||
        (request.address & 3) || request.address > UINT64_MAX - size ||
        replacement_size != size || expected_size != size || request.reserved)
        return RoResult_BadRequest;

    MemoryInfo info = {};
    u32 page = 0;
    Result rc = svcQueryProcessMemory(&info, &page, process, request.address);
    if (R_FAILED(rc))
        return rc;
    const bool inside = request.address >= info.addr && size <= info.size &&
                        request.address - info.addr <= info.size - size;
    if (!inside || info.attr ||
        (info.type != MemType_CodeStatic && info.type != MemType_CodeMutable))
        return RoResult_BadRequest;

    // Journal the bytes that are there now, so a mismatch reports them.
    bool wrote = false;
    rc = accessCodeRange(process, request.address, size, nullptr, out->original, &wrote,
                         &out->last_error);
    if (R_FAILED(rc))
        return rc;

    out->process_id = g_filesystem_pid;
    out->address = request.address;
    out->size = size;
    out->permission_before = info.perm;

    if (std::memcmp(out->original, expected, size))
        return RoResult_PatchMismatch; // Someone else wrote here first.

    rc = accessCodeRange(process, request.address, size, replacement, nullptr, &wrote,
                         &out->last_error);
    if (R_FAILED(rc) && wrote) {
        // The write went in but did not verify. Put the journaled bytes back.
        bool rollback_wrote = false;
        Result rollback_detail = 0;
        const Result rollback_rc =
            accessCodeRange(process, request.address, size, out->original, nullptr,
                            &rollback_wrote, &rollback_detail);
        out->reserved = R_SUCCEEDED(rollback_rc) ? 1 : 2;
    }
    return rc;
}

Result roFsMemoryClose(RoFsPatchSession* owner) {
    Result result = 0;
    PatchRecord* record = g_patches;
    while (record) {
        PatchRecord* next = record->next;
        if (record->owner == owner) {
            if (record->retain_on_close) {
                record->owner = nullptr;
            } else {
                Result rc = restoreFsPatch(record);
                if (R_SUCCEEDED(rc))
                    releaseRecord(record);
                else if (R_SUCCEEDED(result))
                    result = rc;
            }
        }
        record = next;
    }
    // Removing entry patches prevents new calls, but a thread may still be
    // executing inside a mapped resident. Leave its executable pages intact
    // until an explicit, quiesced unmap or FS process exit.
    if (R_SUCCEEDED(result)) {
        for (CodeMappingRecord* mapping = g_code_mappings; mapping; mapping = mapping->next) {
            if (mapping->owner == owner)
                mapping->owner = nullptr;
        }
    }
    return result;
}

//-----------------------------------------------------------------------------
// Patching the calling process's own executable text
//-----------------------------------------------------------------------------

/// Patches executable text of the client process in place. The covering pages
/// are made writable, the expected bytes verified, the replacement written and
/// the pages mapped executable again. The client invalidates its own
/// instruction cache afterwards.
Result roPatchClientCode(Handle process, u64 address, u64 size, const void* expected,
                         u64 expected_size, const void* replacement, u64 replacement_size) {
    constexpr u64 MaximumPatchSize = 0x1000;
    if (!process || !size || size > MaximumPatchSize || (size & 3) || (address & 3) ||
        address > UINT64_MAX - size || replacement_size != size || expected_size != size ||
        !replacement || !expected)
        return RoResult_BadRequest;

    MemoryInfo info = {};
    u32 page = 0;
    Result rc = svcQueryProcessMemory(&info, &page, process, address);
    if (R_FAILED(rc))
        return rc;
    const bool inside = address >= info.addr && size <= info.size &&
                        address - info.addr <= info.size - size;
    if (!inside || info.attr ||
        (info.type != MemType_CodeStatic && info.type != MemType_CodeMutable &&
         info.type != MemType_ModuleCodeStatic && info.type != MemType_ModuleCodeMutable))
        return RoResult_BadRequest;

    // The permission change needs whole pages that stay inside that block.
    const u64 page_mask = PageSize - 1;
    const u64 page_address = address & ~page_mask;
    const u64 page_size = ((address + size + page_mask) & ~page_mask) - page_address;
    if (page_address < info.addr || page_size > info.size - (page_address - info.addr))
        return RoResult_BadRequest;

    rc = svcSetProcessMemoryPermission(process, page_address, page_size, Perm_Rw);
    if (R_FAILED(rc))
        return rc;

    MappedRange range;
    rc = mapRange(process, address, size, &range);
    if (R_SUCCEEDED(rc)) {
        if (std::memcmp(range.bytes, expected, size)) {
            rc = RoResult_PatchMismatch; // The client's view of its text is stale.
        } else {
            std::memcpy(range.bytes, replacement, size);
            armDCacheFlush(range.bytes, size);
            if (std::memcmp(range.bytes, replacement, size))
                rc = RoResult_PatchVerifyFailed;
        }
        const Result unmap_rc = unmapRange(process, range);
        if (R_SUCCEEDED(rc))
            rc = unmap_rc;
    }

    const Result restored =
        svcSetProcessMemoryPermission(process, page_address, page_size, Perm_Rx);
    if (R_SUCCEEDED(rc))
        rc = restored;
    return rc;
}
