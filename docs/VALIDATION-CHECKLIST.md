# kaiHEN Hardware Validation Checklist (Staged Offline)

Strictly read-only on NAND; all builds verified offline via host unit tests and Switch 2 cross-compilation (`-Wall -Wextra -Werror`). Push to SD only when explicitly ready.

## 1. Staged Artifacts (`civ7-fs-kaihen/kai-local/`)

| Artifact | Target SD Path | Purpose |
|---|---|---|
| `hen/main` | `/kaihen/bin/hen/main` | Tracks A, C, E (`plugin-host` routing, `ReloadConfig`, `!override_key`, per-game `layeredfs = 0`, off-main-thread `AutoErpt`, `NativeOnly` reload fix) |
| `attach/subsdk` & `subsdk_fps` | `/kaihen/bin/attach/subsdk` | Track B (`HKCPULD1` + `HKFPS001` + `HKMEM001` validated heap R/W mailbox) |
| `plugins/plugin-host.nso` | `/kaihen/plugins/plugin-host/plugin-host.nso` | Track A (single-resident `.nro` plugin host, 2 MiB initial heap, lazy growth, crash guard) |
| `plugins/echo.nro` | `/kaihen/plugins/echo.nro` | Track A smoke-test `.nro` plugin (Ping IPC + hbmenu Settings toggle) |
| `donors/am-helper.nso` | `/kaihen/bin/donors/am-helper.nso` | Space-2 `appletAE` + `svcSetProcessActivity` / `PulseProcessActivity` |
| `donors/nvgpu-probe.nso` | `/kaihen/bin/donors/nvgpu-probe.nso` | `FECS-D9` (`MEM_TARGET` + `SEC` DMATRF load matrix) |
| `programs/gpu-cmpt-probe.nro` | `/switch/gpu-cmpt-probe.nro` | Menu runner for `AM-RESIDENT` and `FECS-D9` |

## 2. Verification Steps (In Recommended Order)

1. **Track C — HEN Core QoL & Auto-ERPT**
   - Boot HEN and check `/kaihen/logs/last_crash.txt` populates automatically if a crash report exists in `erpt:r`.
   - Edit `/kaihen/config/kaihen.ini`: set `[hbloader] override_key = !R` and `[game.<tid>] layeredfs = 0`, call `henReloadConfig()` (`HenHomebrewCommand_ReloadConfig = 39`), verify immediate effect without reboot.
2. **Track E — Live HEN Reload After Game Launch**
   - Launch an unmodded game or hbmenu, close it, invoke `ReloadHenFromApplication`, and confirm `/kaihen/hen-reload.txt` completes `HenReloadStage_LayeredFs` without `0x95c [slots=0x1]`.
3. **Track B — `attach` on 64-bit `04` and `01` Titles + `HKMEM001`**
   - Launch a 64-bit Switch 2 (`04`) and 64-bit Switch 1 (`01`) title with `[modules] attach = 1`.
   - Verify Status Monitor still reads `HKCPULD1` (`+0x0`) and `HKFPS001` (`+0x100`).
   - Call `kaihenAttachFindMailbox()` -> `kaihenAttachQueryMemory()` -> `kaihenAttachReadMemory()` / `WriteMemory()` on a heap address; verify an unmapped address (`0xdead0000`) returns `LibnxError_BadInput` without crashing the game.
4. **Track A — `plugin-host.nso` + `echo.nro`**
   - Boot with `plugin-host.nso` + `echo.nro` alongside `ftpd.nso` and `nupvfs.nso` via SmileBASIC -> exit to HOME with zero freeze.
   - Open hbmenu Settings -> Plugins: verify `Echo (.nro)` appears and toggles live.
   - Overwrite `/kaihen/plugins/echo.nro` over FTP while running and trigger `HenPluginAction_Restart` via `henRunPluginAction` -> confirm instant reload without reboot.
5. **Previously Staged Hardware Checks**
   - **`AM-RESIDENT`** (`gpu-cmpt-probe.nro`): verify disposable-SM space-2 preflight -> `appletAE` open -> `Ping` / `SetProcessActivity` / `Pulse(50 ms)` / `Exit` -> clean exit in `pm:dmnt` (`sdmc:/kaihen/logs/am-resident.txt`).
   - **Unsigned `META +0x10` (`gpu_remote_memory`):** single-boot test confirming Loader passes boosted `+0x10` without ACID check failure.
   - **`FECS-D9`** (`gpu-cmpt-probe.nro`): idle HOME menu fresh reboot, no game running; check `sdmc:/kaihen/logs/fecs-probe.txt` per `FECS-DMEM-VALIDATION.md` guardrails.
