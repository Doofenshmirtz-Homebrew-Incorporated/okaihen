# Guide: Migrating kaiHEN `.nso` Plugins to `.nro` (`plugin-host.nso`)

> Give this guide directly to Claude (or any coding agent) when converting an existing kaiHEN `.nso` plugin (e.g. `ftpd`, `nupvfs`, `libinject-plugin`, `padbridge`) into a dynamically loaded `.nro` plugin hosted by `plugin-host.nso`.

---

## 1. Context & Architecture

Legacy kaiHEN plugins run as separate HOS `mig` processes (`/kaihen/plugins/<name>/<name>.nso`), which hits a hardware-proven **~3-plugin system/applet memory pool ceiling** on Switch 2 and requires repacking `.nsp` + holding the Loader gate to restart.

`plugin-host.nso` solves this by running **one** resident `mig` process (starting at 2 MiB heap, lazily growing up to 16 MiB via `svcSetHeapSize`) that dynamically loads `/kaihen/plugins/<name>.nro` (or `/kaihen/plugins/<name>/<name>.nro`) through kaiHEN's patched `ldr:ro`:
- **Zero SD file lock:** `plugin-host` reads the `.nro` into heap memory and closes the SD file before calling `ldrRoLoadNro`, so you can overwrite `.nro` files over FTP while running.
- **Instant hot-reload:** `HenPluginAction_Start` / `Stop` / `Restart` routes straight to `plugin-host` (zero Loader gate, zero `.nsp`, zero reboot).
- **Zero client breakage:** `henGetPluginCount`, `henGetPluginName`, `henOpenPlugin`, `kaihenPluginSettings*`, and `ounce-hbmenu` Settings → Plugins work identically.

### Authoritative Reference Paths on This Machine
- **ABI & Support Headers (v1):** `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/libkaihen/include/kaihen/plugin_nro.h` and `plugin_nro_support.h` (synced in `/home/miella/Documents/ns2/libokaihen/include/kaihen/`)
- **Static Shim Library:** `libkaihen_nro.a` (includes `plugin_nro_support.o`) + `kaihen_nro.specs` (includes `-u smGetServiceOverride`) under `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/libkaihen/` (and `/home/miella/Documents/ns2/libokaihen/`)
- **Working Reference `.nro` Plugin:** `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/echo-plugin/` (`source/main.c`, `Makefile`)
- **Host Implementation:** `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/plugin-host/source/` (`host_api.cpp`, `nro_loader.cpp`, `ipc_mux.cpp`, `crash_guard.cpp`, `main.cpp`)
- **Host Unit Test for ABI:** `/home/miella/Documents/ns2/libokaihen/tests/test_plugin_nro.c`

---

## 2. Hard Rules (Non-Negotiable)

1. **NEVER write to NAND.** Only touch SDMC (`/kaihen/...`) via `host->fs_*` or `host->settings_*`.
2. **NEVER push to the Switch** without explicit user approval; stage builds offline and run host tests first.
3. **NEVER leave a background thread running past `shutdown()`.** `plugin-host` unmaps the `.nro` via `ldrRoUnloadNro` right after `shutdown()` returns. Any surviving thread executing `.nro` instructions will immediately crash `plugin-host`.
4. **NEVER close borrowed handles** (`borrow_sm_session()`, `borrow_fs_root()`, `borrow_fs_process()`). Only close handles you opened yourself (e.g. via `smGetService`).
5. **NEVER call `fsInitialize()`, `fsdevMountSdmc()`, `socketInitializeDefault()`, `smInitialize()` (raw), or `svcExitProcess()`.** The host owns process-global sessions.
6. **NEVER install both `.nso` and `.nro` of the same plugin.** Both would start (patching FS twice, spawning duplicate virtual controllers, or colliding on port 5000). Both `plugin-host.nso` (`NroLoader::scanAndLoadAll` skips any `.nro` with an active `.nso`) and the staging scripts (`send-kaihen.cjs` / `send-kaihen-ns2jb.cjs` reject duplicate names across formats) enforce this.
7. **NEVER use `__thread` / `thread_local` variables in a `.nro` plugin.** `plugin_nro_support.c` provides one shared 256-byte TLS block (`g_kaihen_nro_tls`) solely to satisfy `libounce_core`'s `g_fsPriority`.

---

## 3. What `libkaihen_nro.a` Shims Automatically vs. What You Must Rewrite

| Subsystem | Handled by `libkaihen_nro.a`? | What the Plugin Must Do |
|---|---|---|
| **Startup / Entry / CRT0** | **Yes** (`nro_crt0.S`, `nro_runtime.c` zero `.bss`, relocate `DT_RELA`/`DT_RELR`, run `.init_array`/`.fini_array`) | Delete `main()`, `__nx_applet_type`, `__nx_heap_size`, `__appInit()`, `__appExit()`, `pluginRuntimeInitialize*`, `svcSignalEvent(ready)`, `pluginRuntimeExit()`. Export `KAIHEN_DEFINE_NRO_PLUGIN(...)`. |
| **Heap (`malloc`, `calloc`, `realloc`, `free`, `memalign`, `aligned_alloc`, `posix_memalign`)** | **Yes** (`nro_shim_alloc.c` routes all standard + newlib `_r` allocators to `host->alloc`/`free`) | Works as-is. Before large contiguous allocations (`>= 1 MiB`), call `host->heap_ensure_free(bytes)` — the host probes with `memalign(0x1000, bytes)` and only grows its shared 16 MiB heap in 2 MiB steps if no contiguous block fits. Free all allocations in `shutdown()`. |
| **`libounce_core` Runtime Shims & Worker Gate** | **Yes** (`plugin_nro_support.c` in `libkaihen_nro.a`, forced in by `-u smGetServiceOverride` in `kaihen_nro.specs`) | Provides `smGetServiceOverride`, `envHasRandomSeed`/`envGetRandomSeed`, `appletGetAppletResourceUserId`, `__aarch64_read_tp`, `__syscall_getreent`, `kaihenNroOpenSdCard(&fs)`, and `KaihenNroWorker` (`kaihenNroWorkerStart`/`Accept`/`Enter`/`Leave`/`Stop`). Include `<kaihen/plugin_nro_support.h>` when using `libounce_core`. |
| **SM Services (`smGetService`, `smInitialize`, `smExit`)** | **Yes** (`nro_shim_services.c` forwards `smGetService*` to `host->sm_get_service` on HEN's wildcard FS SM proxy) | Keep `smGetService(&srv, "...")` calls as-is; always `serviceClose(&srv)` in `shutdown()`. |
| **Borrowed Handles (`pluginRuntimeBorrow*`)** | **Yes** (`nro_shim_services.c`) | Keep `pluginRuntimeBorrowSmSession()`, `pluginRuntimeBorrowFilesystemRoot()`, `pluginRuntimeBorrowFilesystemProcess()`. Do not close them. Note: incoming IPC request handles are closed by `IpcMux` (`PluginServiceBuffers` v1 does not forward incoming handles); request handles such as the FS process handle from HEN directly instead. |
| **BSD Sockets (`socket`, `bind`, `listen`, `accept`, `connect`, `send`, `recv`, `setsockopt`, `getsockopt`, `shutdown`, `close`, `poll`, `fcntl`, `errno`)** | **Yes** (`nro_shim_services.c` lazily initializes host BSD on first `socket()`) | Delete `socketInitializeDefault()` / `socketExit()`. Ensure all sockets are closed in `shutdown()` (and use `poll()` with short timeouts so accept/recv loops wake up on stop flag!). |
| **IPC Service (`PluginService`)** | **Yes** (`pluginServiceStart`/`StartEx`/`Stop` forward to `host->service_register`/`unregister`) | Either pass `handle_cmd_fn` directly to `KAIHEN_DEFINE_NRO_PLUGIN(...)` (preferred — auto-registered in `IpcMux`) OR call `pluginServiceStart*` in `init` and `pluginServiceStop` in `shutdown`. Keep `kaihenPluginSettingsHandle` unchanged! Note: all `.nro` plugins share one `IpcMux` command thread, so long-running commands briefly block commands for other `.nro` plugins. |
| **Threads** | **Helper provided** (`KaihenNroWorker` in `plugin_nro_support.h`) | Replace `threadCreate`/`threadStart`/`threadWaitForExit`/`threadClose` with **`KaihenNroWorker`** (or **`host->thread_create` / `host->thread_join`** directly). Every thread must exit cleanly when `shutdown()` signals stop. |
| **SD Card Files (`fopen` / `FsFileSystem` / `fsdev`)** | **Helper provided** (`kaihenNroOpenSdCard` or `host->fs_*`) | Either call **`kaihenNroOpenSdCard(&sd)`** (opens a plugin-owned `FsFileSystem` from the host's FS root so `libounce`'s `fsFs*`/`fsFile*`/`fsDir*` work — close with `fsFsClose()` in `shutdown()`, never call `fsInitialize()`/`fsExit()`), or use **`host->fs_*`** directly with SD-root relative paths (`"/kaihen/..."`, NO `"sdmc:"` prefix). Note: `close(fd)` in `libkaihen_nro.a` is BSD socket `close`, NOT file `close`! |
| **Settings Persistence** | **Helper provided** | Use `host->settings_read("name", buf, cap, &out_sz)` / `host->settings_write("name", buf, sz)` (reads/writes `/kaihen/config/<name>.cfg`). |
| **Logging** | **Helper provided** | Use `host->log("name", "message")` (appends to `/kaihen/logs/plugin-host.log`) or `host->fs_*` for a dedicated `/kaihen/logs/<name>.log`. |

---

## 4. Code Migration Template

### Before (Legacy `.nso`)
```c
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}

int main(void) {
    Handle ready, control;
    if (R_FAILED(pluginRuntimeInitializeWithService(&ready, &control)))
        return 1;
    // init state, start worker thread, start PluginService...
    svcSignalEvent(ready);
    // wait on exit event...
    // stop worker, pluginServiceStop, pluginRuntimeExit()
    return 0;
}
```

### After (`.nro` Plugin)
```c
#include <stdatomic.h>
#include <string.h>
#include <kaihen/plugin_nro.h>
#include <kaihen/plugin_settings.h>

typedef struct {
    const KaihenHostApi* host;
    void* worker_thread;
    atomic_bool stop_requested;
} MyPlugin;

static MyPlugin g_plugin;

static void worker_main(void* arg) {
    MyPlugin* st = (MyPlugin*)arg;
    while (!atomic_load_explicit(&st->stop_requested, memory_order_acquire)) {
        // Do work; sleep or poll with short timeout (e.g. 50-100 ms)
        // so shutdown() joins promptly.
        svcSleepThread(50000000LL);
    }
}

static Result my_init(const KaihenHostApi* host, void** out_ctx) {
    memset(&g_plugin, 0, sizeof(g_plugin));
    g_plugin.host = host;
    atomic_store(&g_plugin.stop_requested, false);

    // Optional: grow shared heap if plugin needs >1 MiB buffers.
    // host->heap_ensure_free(0x200000);

    Result rc = host->thread_create("myplugin", worker_main, &g_plugin,
                                    0x8000, 0x2C, &g_plugin.worker_thread);
    if (R_FAILED(rc))
        return rc;

    if (host->log) host->log("myplugin", "started");
    *out_ctx = &g_plugin;
    return 0;
}

static void my_shutdown(void* ctx) {
    MyPlugin* st = (MyPlugin*)ctx;
    if (!st) return;
    atomic_store_explicit(&st->stop_requested, true, memory_order_release);
    if (st->worker_thread && st->host && st->host->thread_join) {
        st->host->thread_join(st->worker_thread);
        st->worker_thread = NULL;
    }
    // Close any SM services / sockets / heap allocations opened in my_init().
    if (st->host && st->host->log) st->host->log("myplugin", "stopped");
}

static Result my_handle_cmd(u32 cmd_id, const void* input, size_t input_size,
                            void* output, size_t* output_size,
                            PluginServiceBuffers* buffers, void* ctx) {
    (void)buffers;
    (void)ctx;
    // Handle KaihenPluginSettingsCommand_* first if exposing hbmenu toggles,
    // then plugin-specific commands.
    return KAIHEN_RESULT_UNKNOWN_COMMAND;
}

KAIHEN_DEFINE_NRO_PLUGIN("myplugin", my_init, my_shutdown, my_handle_cmd, NULL)
```

---

## 5. Build System Template (`Makefile`)

Copy directly from `/home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/programs/echo-plugin/Makefile`:

```makefile
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
LIBKAIHEN ?= /home/miella/Documents/ns2/civ7-fs-kaihen/kaihen/libkaihen
include $(LIBOUNCE)/switch2_cpu.mk

PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
OUT := build
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -I$(LIBOUNCE)/include -I$(LIBKAIHEN)/include

all: $(OUT)/myplugin.nro

$(OUT):
	mkdir -p $@

$(OUT)/kaihen_nro.specs: $(LIBKAIHEN)/kaihen_nro.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /libounce/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/%.o: source/%.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

# Include plugin_settings.c if using kaihenPluginSettingsHandle:
$(OUT)/plugin_settings.o: $(LIBKAIHEN)/source/plugin_settings.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/myplugin.elf: $(OUT)/main.o $(OUT)/plugin_settings.o $(OUT)/kaihen_nro.specs $(LIBKAIHEN)/build/libkaihen_nro.a
	$(PREFIX)gcc $(ARCH) -specs=$(OUT)/kaihen_nro.specs -Wl,--gc-sections \
	    $(OUT)/main.o $(OUT)/plugin_settings.o \
	    -L$(LIBKAIHEN)/build -lkaihen_nro -lgcc -o $@

$(OUT)/myplugin.nro: $(OUT)/myplugin.elf
	$(DEVKITPRO)/tools/bin/elf2nro $< $@
```

> [!WARNING]
> **Critical Linker Traps:**
> - **Do NOT link `-lkaihen_plugin`** — that pulls in standalone `.nso` `mig:usr` startup. Link **`-lkaihen_nro`** instead.
> - **If using C++ (`g++`):** add `-fno-exceptions -fno-rtti` and keep `KAIHEN_DEFINE_NRO_PLUGIN(...)` outside anonymous namespaces (`extern "C"` linkage is already inside `plugin_nro.h`).
> - **If linking libounce helpers (`serviceDispatch*`, `svc*`, `smEncodeName`, `hid*`, `fsFs*`):** link `-L$(LIBOUNCE)/lib -lounce_core` **AFTER** `-lkaihen_nro`. `kaihen_nro.specs` already passes `-u smGetServiceOverride` so `plugin_nro_support.o` is pulled out of `libkaihen_nro.a` before `libounce_core`'s `sm.o` / `env.o` / `applet.o` even for plugins that only call `hidInitialize()`. If you use a custom specs file or link line, pass `-Wl,-u,smGetServiceOverride` (or compile `plugin_nro_support.c` directly into the plugin).
> - **Verify `.nro` header:** confirm `magic == "NRO0"` at offset `+0x10`, `image_size` and `bss_size` are 4 KiB-aligned (`plugin-host`'s `parseNroHeader` rejects unaligned segments).

---

## 6. Per-Plugin Migration Notes (Priority Order)

1. **`libinject-plugin` (Easiest, high impact):**
   - **Keep the registered service name `"libinject-plugin"`** (NOT `"libinject"`), because its clients open it by that exact name (`KAIHEN_DEFINE_NRO_PLUGIN("libinject-plugin", ...)`).
   - Replace `fsdev`/SD config writes with `host->fs_*`, `host->settings_*`, or `kaihenNroOpenSdCard()`.
   - Keep `clkrst`/`ts`/`tc`/`fan`/`psm` `smGetService` calls as-is (auto-shimmed via `libkaihen_nro.a` + `plugin_nro_support`).
   - Route telemetry polling thread through `KaihenNroWorker` (or `host->thread_create`/`thread_join` in `shutdown()`).
2. **`ftpd` (Medium — sockets + SD I/O):**
   - BSD sockets are already shimmed by `libkaihen_nro.a` (drop `socketInitializeDefault`/`socketExit`).
   - Use `kaihenNroOpenSdCard(&sd)` so existing `fsFs*`/`fsFile*`/`fsDir*` directory listing and file I/O work without `fsInitialize()`.
   - Ensure `poll()` uses a short timeout and closes the listening socket + client sockets cleanly in `shutdown()`.
   - Expect slightly lower peak throughput than standalone `ftpd.nso` because buffers and network sessions are shared with other `.nro` plugins.
3. **`padbridge` (Medium — USB:HS + `hid:sys`):**
   - `usb:hs` and `hid:sys` open via shimmed `smGetService` (HEN's wildcard SM proxy); `plugin_nro_support` prevents `hid.o` from pulling `applet.o`/`env.o`.
   - Use `KaihenNroWorker` (`host->thread_create`/`thread_join`) for the worker thread.
   - Replace `/kaihen/padbridge.off` and `/kaihen/config/padbridge.cfg` checks with `host->fs_get_entry_type` / `host->settings_read`.
4. **`nupvfs` (Careful — high-throughput VFS + large buffers):**
   - Call `host->heap_ensure_free(...)` before allocating large lookup caches and free everything in `shutdown()`.
   - Uses `PluginServiceHandlerEx` (`PluginServiceBuffers` with HIPC MapAlias send/recv buffers) — supported by `plugin-host`'s `IpcMux`.
   - **Incoming handles (`NupVfsCmd_GiveFsProcess`):** `IpcMux` closes incoming request handles (`PluginServiceBuffers` v1 does not pass request handles to plugins), so Load-inator cannot hand over the FS process handle via IPC. Ask HEN for the FS process handle directly instead (verify on-console when testing `nupvfs.nro`).
   - Because all `.nro` plugins share one `IpcMux` command thread, mounting a large mod folder briefly blocks commands for other `.nro` plugins.
   - **Never install `nupvfs.nso` and `nupvfs.nro` together** — both would patch FS. Keep `nupvfs.nro` in `plugins-disabled/` while testing other `.nro` plugins first.

---

## 7. Verification Checklist for Every Migrated `.nro`

1. **Offline build:** Compiles with `-Wall -Wextra -Werror` and zero undefined references; `echo $? == 0`.
2. **Header sanity check (host):**
   ```sh
   python3 -c '
   import struct, sys
   d = open(sys.argv[1], "rb").read()
   magic, ver, sz, _, to, ts, ro, rs, do, ds, bss = struct.unpack_from("<4sIIIIIIIIII", d, 0x10)
   assert magic == b"NRO0", f"bad magic {magic}"
   assert sz == len(d) and (sz & 0xfff) == 0 and (bss & 0xfff) == 0
   assert to == 0 and ro == to + ts and do == ro + rs and do + ds == sz
   print(f"OK: {sys.argv[1]} size=0x{sz:x} bss=0x{bss:x}")
   ' build/<name>.nro
   ```
3. **Console validation (only after user pushes):**
   - Place `<name>.nro` in `/kaihen/plugins/<name>.nro` (and `plugin-host.nso` in `/kaihen/plugins/plugin-host/plugin-host.nso`).
   - Check `/kaihen/logs/plugin-host.log` shows `[<name>] boot load rc=0x0`.
   - Confirm plugin appears in `ounce-hbmenu` → Settings → Plugins and responds to IPC.
   - Overwrite `/kaihen/plugins/<name>.nro` over FTP while running, trigger Restart via `henRunPluginAction`, confirm clean `shutdown` → `initialized` in `/kaihen/logs/plugin-host.log` with zero crash and zero reboot.
   - If a crash occurs, inspect `/kaihen/logs/plugin-host-crash.log` (shows exact `module=<name> offset=0x...`) and remove `/kaihen/plugins/<name>.nro.crash` after fixing.
