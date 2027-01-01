// SPDX-License-Identifier: ISC
// The plugin server's worker against a scripted kernel: every request gets
// its reply, on its own session, with the wait for the next one.
#include "../source/plugin_server.cpp"

#include <cassert>
#include <cstdio>

alignas(16) static unsigned char gTls[0x200];
extern "C" void* armGetTls(void) { return gTls; }

namespace {

constexpr Handle StopRead = 1, WakeRead = 2;

enum class Event { Request, ReplyFails, Closed, CloseRequest, Wake, AddSession, Stop };
struct Step { Event event; Handle session; u32 value; };

const Step* gStep;
u32 gReplies, gClosed, gCalls;
Handle gReplyTo = INVALID_HANDLE; // the session that must get a reply next
u32 gReplyValue;
PluginService* gService;

s32 indexOf(const Handle* handles, s32 count, Handle handle) {
    for (s32 i = 0; i < count; i++)
        if (handles[i] == handle) return i;
    assert(!"the worker does not wait on the session");
    return -1;
}

void writeRequest(u32 type, u32 value) {
    std::memset(gTls, 0, 0x100);
    HipcRequest r = hipcMakeRequestInline(gTls, .type = type, .num_data_words = 9);
    auto* header = static_cast<CmifInHeader*>(cmifGetAlignedDataStart(r.data_words, gTls));
    header->magic = CMIF_IN_HEADER_MAGIC;
    header->command_id = 7;
    std::memcpy(header + 1, &value, sizeof(value));
}

Result handler(u32 command, const void* in, size_t in_size, void* out, size_t* out_size, void*) {
    u32 value = 0;
    assert(command == 7 && in_size >= sizeof(value));
    std::memcpy(&value, in, sizeof(value));
    value++;
    std::memcpy(out, &value, sizeof(value));
    *out_size = sizeof(value);
    gCalls++;
    std::memset(gTls, 0xee, 0x100); // a handler may make IPC calls of its own
    return 0;
}

Result run(const Step* steps) {
    static PluginService service;
    service = {};
    service.stop_read = StopRead;
    service.wake_read = WakeRead;
    service.handler = handler;
    service.sessions[0] = 10;
    service.sessions[3] = 13;
    gService = &service;
    gStep = steps;
    gReplies = gClosed = gCalls = 0;
    gReplyTo = INVALID_HANDLE;
    return runWorker(&service);
}

} // namespace

extern "C" {
Result svcReplyAndReceive(s32* index, const Handle* handles, s32 count, Handle target, u64 timeout) {
    assert(count >= 2 && handles[0] == StopRead && handles[1] == WakeRead && timeout == UINT64_MAX);
    assert(target == gReplyTo);
    const Step step = *gStep++;
    *index = -1;
    if (target != INVALID_HANDLE) {
        indexOf(handles, count, target);
        const HipcParsedRequest reply = hipcParseRequest(gTls);
        const auto* header = static_cast<const CmifOutHeader*>(
            cmifGetAlignedDataStart(reply.data.data_words, gTls));
        u32 value = 0;
        std::memcpy(&value, header + 1, sizeof(value));
        assert(header->magic == CMIF_OUT_HEADER_MAGIC && !header->result && value == gReplyValue);
        gReplyTo = INVALID_HANDLE;
        if (step.event == Event::ReplyFails) return step.value;
        gReplies++;
    }
    switch (step.event) {
    case Event::Request:
        *index = indexOf(handles, count, step.session);
        writeRequest(CmifCommandType_Request, step.value);
        gReplyTo = step.session;
        gReplyValue = step.value + 1;
        return 0;
    case Event::CloseRequest:
        *index = indexOf(handles, count, step.session);
        writeRequest(CmifCommandType_Close, 0);
        return 0;
    case Event::Closed:
        *index = indexOf(handles, count, step.session);
        return KERNELRESULT(ConnectionClosed);
    case Event::AddSession:
        gService->sessions[1] = step.session;
        [[fallthrough]];
    case Event::Wake:
        *index = 1;
        return 0;
    case Event::Stop:
        *index = 0;
        return 0;
    case Event::ReplyFails:
        break;
    }
    assert(!"a reply was expected");
    return 0;
}
Result svcCloseHandle(Handle) { gClosed++; return 0; }
Result svcClearEvent(Handle handle) { assert(handle == WakeRead); return 0; }
Result svcSignalEvent(Handle) { return 0; }
Result svcCreateEvent(Handle*, Handle*) { return 1; }
Result svcCreateSession(Handle*, Handle*, u32, u64) { return 1; }
void mutexLock(Mutex*) {}
void mutexUnlock(Mutex*) {}
Result threadCreate(Thread*, ThreadFunc, void*, void*, size_t, int, int) { return 1; }
Result threadStart(Thread*) { return 1; }
Result threadWaitForExit(Thread*) { return 0; }
Result threadClose(Thread*) { return 0; }
Result pluginRuntimeAcceptFilesystemProcess(Handle) { return 0; }
}

int main() {
    // Sessions take turns, and a new one joins while a reply is pending.
    const Step turns[] = {{Event::Request, 10, 5}, {Event::Request, 13, 6}, {Event::AddSession, 11, 0},
                          {Event::Request, 11, 7}, {Event::Request, 11, 8}, {Event::Stop, 0, 0}};
    assert(!run(turns) && gCalls == 4 && gReplies == 4 && !gClosed);

    // A client that left before its reply loses its session, and only that one.
    const Step left[] = {{Event::Request, 13, 1}, {Event::ReplyFails, 0, KERNELRESULT(ConnectionClosed)},
                         {Event::Request, 10, 2}, {Event::Stop, 0, 0}};
    assert(!run(left) && gReplies == 1 && gClosed == 1 && gService->sessions[3] == INVALID_HANDLE &&
           gService->sessions[0] == 10);

    // One client's reply goes out while another closes.
    const Step closes[] = {{Event::Request, 10, 1}, {Event::Closed, 13, 0}, {Event::CloseRequest, 10, 0},
                           {Event::Wake, 0, 0}, {Event::Stop, 0, 0}};
    assert(!run(closes) && gReplies == 1 && gClosed == 2);

    // Any other failure ends the worker.
    const Step fails[] = {{Event::Request, 10, 1}, {Event::ReplyFails, 0, KERNELRESULT(InvalidHandle)}};
    assert(run(fails) == KERNELRESULT(InvalidHandle));
    std::puts("PASS: test_plugin_server");
}
