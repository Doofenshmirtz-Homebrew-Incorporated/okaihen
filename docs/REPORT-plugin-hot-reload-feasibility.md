
---

## Verification addendum (ro/ + hen/ audit)

### 1. SM access to `ldr:ro` from a plugin process — PASS (proxy layer, code-proven)

`hen/source/sm_proxy.cpp` is **name-agnostic**. Every `GetServiceHandle` from a
proxied program (plugin or game) is forwarded verbatim through HEN's master SM
session — there is no allowlist and no name filtering:

```cpp
case Command::GetServiceHandle:
    rc = lookUpService(request.name, &handle);
    break;
...
Result SmProxy::lookUpService(const SmServiceName& name, Handle* out_handle) {
    Service master;
    serviceCreate(&master, master_);
    master.own_handle = false;
    return serviceDispatchIn(&master, static_cast<u32>(Command::GetServiceHandle), name,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = out_handle,
    );
}
```

A plugin's SM session is exactly such a proxied session
(`HenControlCommand_CreateServiceManagerSession`: "A plugin's SM session, on the
proxy as a homebrew program's is"). Precedent that restricted system services
resolve through this path: ouncerpc already acquires `pmdmnt`, `ns`, `setsys` and
BSD sockets through it. Residual risk (hardware-only to close): whether HEN's
master SM token permits the literal name `ldr:ro` (registered by RO in service
sets 1 and 2, per `ro/source/main.cpp`: `{"ldr:ro", 1, false}, {"ldr:ro", 2, false}`).

### 2. `ro/` client registration — no conflict by construction (code-proven)

`ro/source/session.cpp` binds **one ldr:ro context per process id**, tracked
entirely inside RO, keyed by the sender's pid + process handle:

```cpp
Result initialize(RoSession* sessions, u32 num_sessions, u32 index, const RoRequest& request) {
    ...
    // A context initialized again keeps its handle; the new copy is closed.
    if (R_SUCCEEDED(rc) && s->process_handle) {
        svcCloseHandle(request.process);
        return s->process_id == pid ? 0 : RoResult_BadRequest;
    }
    for (u32 i = 0; ...; i++) {
        if (i != index && sessions[i].process_handle && sessions[i].process_id == pid)
            rc = RoResult_BadRequest;          // one context per pid
    }
```

RO's client table and HEN's plugin table (`hen/server.cpp` `adoptPlugin`) are
disjoint data with no cross-references; a plugin calling `ldrRoInitialize` creates
its first (and only permitted) RO context and touches nothing in HEN. The only
rule: **a process gets exactly one ldr:ro session** — re-initializing the same
context is idempotent, a second context for the same pid is rejected.

### 3. Significant finding: self-reload of plugin code IS available via ldr:ro

This fork's RO exposes `RoCmd_LoadNro`, and `loadNro` maps the image **into the
sender's own process** (`s->process_handle` is the client's own handle):

```cpp
Result loadNro(RoSession* s, const RoRequest& request, CommandReply* reply) {
    ...
    const Result rc = roMapImage(s->process_handle, image, &s->nro[i], ...);
```

Implication for report Question 3: a plugin **can** re-exec its own logic without
a reboot — acquire `ldr:ro`, `LoadNro` the new build into its own address space,
transfer control to the new entrypoint, `UnloadNro` the old image. This is a
module-level hot reload (same process, same handoff, same HEN table entry — no
relaunch machinery involved at all), and it reuses exactly the mechanism
hbloader-style homebrew uses. It does not cover "swap the whole .nso process",
but it fully covers "update plugin code without a reboot", pending the
hardware-only confirmation that `ldr:ro` resolves through the proxy for a plugin
pid.

### 4. Runtime-safety constraints for the in-process swap design

* **Host code must stay outside the `.nro`.** The trampoline that calls
  `UnloadNro(old)` / `LoadNro(new)` cannot live in the mapped payload -- the
  return from `roUnmapImage` faults on freshly unmapped pages. The thin boot
  `.nso` (or a pinned allocation) is the permanent host loop that owns the
  `ldr:ro` session, the HEN control session, and the
  load -> enter -> teardown -> unload transition.
* **Quiesce before unload.** The payload's teardown entrypoint must join every
  worker thread it spawned and stop/close every service it published
  (`pluginServiceStop` et al.) before the host unmaps it, so no thread or
  callback ever executes unmapped `.text`/`.rodata`.
* **Alignment and lifetime of the backing buffers.** Both the `.nro` buffer and
  its `.bss` buffer must be `0x1000`-aligned and must stay allocated until
  `UnloadNro` completes: `roMapImage` maps the client's backing pages directly
  into executable space.

### 5. Fallback if `ldr:ro` does not resolve through the proxy

If the hardware check yields `0x415` (service not permitted on HEN's master SM
token), the fallback is structural, not new research: the bootstrap already
connects RO to HEN (`ro/source/control.cpp` `roControlAdopt` -> HEN control
session), so `ro` or `hen` can clone/forward an `ldr:ro` session to plugins
through a HEN control command, or register a fallback name. No launch machinery
is involved -- only an extra proxied session.

**Bottom line:** process respawn = impossible post-boot (Sections 1-5);
in-process `.nro` module hot-reload = viable, one hardware check away.
