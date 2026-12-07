# Native plugins

Each `.nso` in `/kaihen/plugins` starts as a separate process, after HEN.
Bootstrap temporarily reaches the plugin through `mig:usr` and gives it an
initialized SM session and FS root of its own: a session on HEN's SM proxy
and a clone of HEN's FS root, so that a plugin cannot close FS's SM session
or the FS root for everyone. `pluginRuntimeInitialize()` receives those handles,
releases the temporary service registration, and installs them as libounce-nx
overrides. The plugin can then use ordinary `smGetService()` calls. A plugin
that needs files calls `fsInitialize()` before its first `fs*()` call and
`fsExit()` before `pluginRuntimeExit()`. Plugins that never use FS do not
open or clone FS sessions.
Call `pluginRuntimeExit()` before returning from `main`.

`source/plugin_runtime.cpp` provides that startup code for plugin NSOs, and
`source/plugin_server.cpp` the optional service below; both use the server-side
CMIF helpers in `source/cmif_server.hpp`. Their public
declaration is `include/kaihen/plugin.h` (C), which the devkit installs with
the runtime as `-lkaihen_plugin`. `source/plugin_startup.h` is the bootstrap's
side of the handoff. The plugin runtime defaults `__nx_fs_num_sessions` to
one when FS is initialized. A plugin can define its own value if it needs
concurrent FS calls. Its returned ready event
belongs to the runtime; the plugin signals it after its own initialization.
The bootstrap waits up to 5 seconds for it. A plugin that is not ready by
then keeps running, but HEN does not list its service. The bootstrap skips a
plugin whose file name is too long or whose package it cannot write. A
failure while starting a plugin process or handing it the services stops the
plugins after it, because the plugin may still hold `mig:usr`; HEN is
running already, so startup goes on. `/kaihen/plugin-status.txt` has one line for each plugin:
running, not listed, or not started, with the stage and result of a failure.

A plugin that reads or writes the running game, as a cheat engine does,
uses RO's `ro:dmnt` service: `kaihenOpenProcessMemoryService`,
`kaihenGetApplicationProcess` with the PID from
`pmdmntGetApplicationProcessId`, and the query, read and write functions in
`kaihen.h`. RO finds every Switch 2 game while kaiHEN's attach module is on:
`[modules] attach = 1` in `sdmc:/kaihen/config/kaihen.ini`, which is off by
default, so a plugin's instructions should say to turn it on
(`../attach/README.md`). They reach the game's code and data, not its heap, which the
kernel does not let RO map; a module that runs inside the game uses the heap
directly. Close the game's process handle when the game exits: while a
handle is open, the exited game's memory stays allocated.

A plugin that patches FS's code with `kaihen/patch.h` needs FS's process
handle. It opens `ldr:ro`, sends `kaihenAttachProcess`, gets HEN's session
with `kaihenOpenHomebrewSession` and calls `henGetFilesystemProcess`.
Startup gives HEN the handle after the plugins are ready, so the plugin asks
again after NotInitialized, from a thread of its own or between requests.

## Starting, stopping and restarting

Homebrew does this with `henRunPluginAction`, and follows the action with
`henGetPluginActionStatus`. Restart uses the `.nso` that is on the SD card at that
moment. HEN checks the file and writes its package first, so an incomplete
file leaves the old plugin running. Stopping lasts until the plugin is
started again or the console restarts.

Before HEN stops a plugin, it asks it to close. A plugin that has something
to clean up, such as a patch or a setting, calls `pluginServiceAcceptExit`
after `pluginServiceStart`, waits on the event, cleans up and returns from
`main`. It can take as long as it needs. When it still runs after 5 seconds,
the action ends with `KAIHEN_RESULT_PLUGIN_STILL_RUNNING` and the plugin goes
on closing. The caller can repeat the action to wait 5 seconds more, force
it, or leave it. `HenPluginAction_ForceStop` and `_ForceRestart` end a plugin
at once and work at any time.

HEN ends a plugin at once when it has no service or does not accept the
request. A change that it made in another process can then outlast it.

HEN and every plugin have the same program ID, so HEN ends a plugin by its
process ID. The bootstrap tells HEN only about plugins with a service. HEN
finds the others by their program ID and the order of `plugin-status.txt`.
When one of those has exited before HEN looks, the rest are "unknown", and
cannot be stopped or restarted until the console restarts.

## Optional IPC service

The ordinary `pluginRuntimeInitialize(&ready)` path does not publish a
service. A plugin that wants homebrew to contact it calls
`pluginRuntimeInitializeWithService(&ready, &control_session)` instead. The
runtime creates an unnamed session pair and returns its borrowed server
handle. Bootstrap passes the client handle to HEN after the plugin reports
ready. HEN lists it under the `.nso` filename without the suffix, with the
plugin's process ID. Before it returns the plugin count and before it opens a
plugin, HEN asks `pm:dmnt` whether each listed process still exists and stops
listing the ones that have exited. It also stops listing a plugin whose
control session is closed when it is opened.

The handoff reply always has three handles: the release event, the ready
event and the control session's client end, which is `INVALID_HANDLE` for a
plugin without a service (the kernel passes it through unchanged). Its data
is the runtime version, `PluginRuntimeVersion` in `source/plugin_startup.h`. The
first runtime sent a 0/1 "publishes a service" flag in that word and a third
handle only for 1; the bootstrap still accepts that reply, so plugins built
with the earlier devkit keep working.

`pluginServiceStart` runs a scalar CMIF command server on that session. A
control thread answers HEN's session requests and never runs plugin code, so
HEN does not wait for a slow command; a worker thread serves the client
sessions. The plugin provides a callback that receives a command ID and
up to 64 input bytes and writes up to 64 reply bytes. Call
`pluginServiceStop` before `pluginRuntimeExit`. A plugin that needs mapped
buffers, transferred handles or domain objects can serve the same control
session with libounce-nx's `svcCreateSession`, `svcReplyAndReceive` and
HIPC/CMIF primitives instead.

CMIF rounds input data to whole words, so the callback's input size may
include trailing padding. Define each command's payload size and read only
those fields.

Homebrew obtains HEN's session through RO as before, calls
`henGetPluginCount` and `henGetPluginName` to enumerate published plugins,
then `henOpenPlugin` to obtain a fresh session. HEN requests it through the retained
control session for each open; the plugin creates a new session pair and
returns the client end. Callers do not share one plugin session. HEN closes
its control-session copy at exit; the plugin owns its server end until
`pluginRuntimeExit`. These new commands require protocol version 6.

Plugins link `-lounce_core`, libounce without mimalloc, and keep newlib's
malloc.

## Settings exposed to hbmenu

`include/kaihen/plugin_settings.h` adds a small, optional settings table to a
plugin service. hbmenu lists it under **Settings → Plugins**, one page per
plugin. The plugin owns the values, applies changes immediately, and saves
them however it wants.

The commands are reserved (`0x4B530001`–`0x4B530003`) and all payloads fit the
64-byte `PluginService` message. The client helpers are inline;
`kaihenPluginSettingsHandle` is in `libkaihen_plugin.a`.

```c
static KaihenPluginSetting g_settings[] = {
    {
        .key = "enabled", .label = "Enable overlay",
        .type = KaihenPluginSetting_Bool, .value = 1,
        .min = 0, .max = 1, .step = 1,
    },
    {
        .key = "scale", .label = "Scale",
        .type = KaihenPluginSetting_Int, .value = 100,
        .min = 50, .max = 200, .step = 10,
    },
};

static KaihenPluginSettingsTable g_table = {
    .name = "My Plugin",
    .settings = g_settings,
    .count = sizeof(g_settings) / sizeof(g_settings[0]),
    .apply = NULL, /* or a callback that applies and saves the value */
};

static Result handler(u32 command_id, const void* input, size_t input_size,
                      void* output, size_t* output_size, void* context) {
    if (command_id >= KaihenPluginSettingsCommand_GetInfo &&
        command_id <= KaihenPluginSettingsCommand_SetSetting)
        return kaihenPluginSettingsHandle(&g_table, command_id, input,
                                          input_size, output, output_size);
    return MAKERESULT(Module_Libnx, LibnxError_BadInput); /* plugin's own commands */
}
```

The UI displays `Bool` as On/Off and `Int` as a number between `min` and
`max`. Use `step = 1` for a plain integer. A plugin without this table simply
does not appear in the Plugins page; its own service commands are unchanged.

## Hot-reloading plugin code (`kaihen/plugin_payload.h`)

A plugin process cannot be replaced without a reboot (see
`docs/REPORT-plugin-hot-reload-feasibility.md`), but its *code* can: this
library loads a payload `.nro` into the running plugin with `ldr:ro`.

Design: a thin permanent host `.nso` owns the handoff sessions and the
settings service; the actual logic lives in a payload `.nro` next to it on
the SD card.

```c
KaihenPayload payload;
R_TRY(kaihenPayloadLoad(&payload, "/switch/myplugin/payload.nro"));
R_TRY(kaihenPayloadCall(&payload, &my_host_api));   // hbloader entry convention
/* later, from a host thread: */
my_registered_teardown(teardown_ctx);              // payload must stop its threads
kaihenPayloadUnload(&payload);                     // unmap + free the buffers
```

The payload is entered exactly like a homebrew NRO: `main(argc, argv)` with
`argv[0]` pointing to the host API. **The payload must never return from
`main`** -- the NRO crt0 would call `exit()` and kill the whole process.
Instead the payload spawns its worker threads, registers a teardown
callback through `host->register_teardown(...)`, parks on an event, and
ends with `svcExitThread()` when the host signals that event.

Safety rules:

1. The host code that calls `kaihenPayloadUnload` must live in the `.nso`,
   never in the payload: the return from `UnloadNro` would fault on
   freshly unmapped pages.
2. The registered teardown must join every payload thread and stop every
   service the payload initialized before it returns; the host waits for
   the payload's parked entry thread to exit before unloading.
3. `kaihenPayloadLoad` keeps the `.nro` and `.bss` buffers page-aligned on
   the heap and alive until `kaihenPayloadUnload`, because the fork's RO
   maps the client's backing pages directly into executable space.

`ldr:ro` resolves through HEN's SM proxy for a plugin (the proxy forwards
`GetServiceHandle` verbatim), with one hardware check outstanding; if the
token ever denies the name, the fallback is a cloned session handed over a
HEN control command (see the report).
