// SPDX-License-Identifier: GPL-2.0-only
#include "fs_memory.h"

#include <atomic>
#include <cstring>
#include <switch.h>
#include "results.h"
#include "session.h"
#include "wire.h"

namespace {

constexpr u64 FilesystemProgramId = 0x0400000000000000ULL;
constexpr u64 PageSize = 0x1000;
constexpr u64 MaximumReadSize = 0x400000;
constexpr u64 MaximumWriteSize = 256;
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
    MappedRange range;
    if (R_SUCCEEDED(rc))
        rc = mapRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    std::memcpy(output, range.bytes, request.size);
    return unmapRange(process, range);
}

Result writeFsMemory(Handle process, const RoProcessMemoryRequest& request, const void* input, u64 capacity) {
    Result rc = checkFsRequest(process, request, MaximumWriteSize, capacity);
    if (R_SUCCEEDED(rc))
        rc = checkCodeBlock(process, request, true);
    MappedRange range;
    if (R_SUCCEEDED(rc))
        rc = mapRange(process, request.address, request.size, &range);
    if (R_FAILED(rc))
        return rc;

    std::memcpy(range.bytes, input, request.size);
    armDCacheFlush(range.bytes, request.size);
    return unmapRange(process, range);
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

/// The CMIF header, or null when it does not fit with @p payload_size bytes
/// after it.
const CmifInHeader* getHeader(void* message, const HipcParsedRequest& request, size_t payload_size) {
    const u8* end = reinterpret_cast<const u8*>(request.data.data_words + request.meta.num_data_words);
    const auto* header = static_cast<const CmifInHeader*>(cmifGetAlignedDataStart(request.data.data_words, message));
    if (end > static_cast<const u8*>(message) + MessageSize ||
        reinterpret_cast<const u8*>(header + 1) + payload_size > end)
        return nullptr;
    return header;
}

/// True for a Request without a PID or descriptors other than the given buffers.
bool hasShape(const HipcParsedRequest& request, u32 copy_handles, u32 send_buffers, u32 recv_buffers) {
    const HipcMetadata& meta = request.meta;
    return meta.type == CmifCommandType_Request && !meta.send_pid &&
           meta.num_copy_handles == copy_handles && !meta.num_move_handles &&
           !meta.num_send_statics && meta.num_send_buffers == send_buffers &&
           meta.num_recv_buffers == recv_buffers && !meta.num_exch_buffers && !meta.num_recv_statics;
}

/// Answers RoDiagnosticsCommand, if that is the request.
bool serveDiagnostics(void* message, const HipcParsedRequest& request) {
    const CmifInHeader* header = getHeader(message, request, 0);
    if (!header || !hasShape(request, 0, 0, 1) || header->magic != CMIF_IN_HEADER_MAGIC ||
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
    const CmifInHeader* header = getHeader(message, request, 0);
    if (!header || !hasShape(request, 1, 0, 0) || header->magic != CMIF_IN_HEADER_MAGIC ||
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
Result runMemoryCommand(void* message, const HipcParsedRequest& request) {
    const CmifInHeader* header = getHeader(message, request, sizeof(RoProcessMemoryRequest));
    if (!header || header->magic != CMIF_IN_HEADER_MAGIC)
        return RoResult_BadRequest;

    const bool read = header->command_id == RoProcessReadCommand;
    const bool write = header->command_id == RoProcessWriteCommand;
    if ((!read && !write) || !hasShape(request, 1, write ? 1 : 0, read ? 1 : 0))
        return RoResult_BadRequest;

    const Handle process = request.data.copy_handles[0];
    if (process == INVALID_HANDLE)
        return RoResult_BadRequest;

    RoProcessMemoryRequest args;
    std::memcpy(&args, header + 1, sizeof(args));
    if (read) {
        return readFsMemory(process, args, hipcGetBufferAddress(&request.data.recv_buffers[0]),
                            hipcGetBufferSize(&request.data.recv_buffers[0]));
    }
    return writeFsMemory(process, args, hipcGetBufferAddress(&request.data.send_buffers[0]),
                         hipcGetBufferSize(&request.data.send_buffers[0]));
}

void closeRequestHandles(const HipcParsedRequest& request) {
    for (u32 i = 0; i < request.meta.num_copy_handles; i++) {
        if (request.data.copy_handles[i] != INVALID_HANDLE)
            svcCloseHandle(request.data.copy_handles[i]);
    }
    for (u32 i = 0; i < request.meta.num_move_handles; i++) {
        if (request.data.move_handles[i] != INVALID_HANDLE)
            svcCloseHandle(request.data.move_handles[i]);
    }
}

} // namespace

void roFsMemoryDispatch(void* message) {
    if (roReplyQueryPointerBufferSize(message))
        return;

    const HipcParsedRequest request = hipcParseRequest(message);
    if (serveDiagnostics(message, request))
        return;
    if (serveAdopt(message, request))
        return; // The command consumed its own handle.

    const Result rc = runMemoryCommand(message, request);
    closeRequestHandles(request);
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
