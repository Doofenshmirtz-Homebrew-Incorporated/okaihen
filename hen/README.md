# HEN

HEN is the resident homebrew environment. The native bootstrap starts it
and hands it the sessions it keeps for the whole boot: the FS proxy root,
FS's SM session, the process handles for game launches, and the control
sessions of the plugins. Build it with `make` in kaiHEN (or `make -C hen`);
`sh hen/test.sh` runs its host tests.

One thread serves HEN's IPC and runs game arming as resumable steps. A
synchronous service call on that thread pauses the whole loop, so keep slow
work off it.

## Control interface

The bootstrap and RO use the control interface (`common/control.h`, HEN's
own CMIF commands). It adopts the sessions and handles above, creates
homebrew sessions, starts game arming and reports its state, and, for each
plugin, creates an SM proxy session and a clone of the FS root.

## Homebrew interface

Homebrew programs get a HEN session through RO
(`kaihenOpenHomebrewSession` in `libkaihen/include/kaihen.h`). Its
commands are declared in `libkaihen/include/kaihen/protocol.h`, protocol
version 7:

| Command | Returns |
|---|---|
| 0 `GetStatus` | HEN's process ID, protocol version and startup result |
| 16 `GetFilesystemRoot` | a new clone of the FS proxy root |
| 17 `GetSettingsSession` | a new clone of HEN's `set:sys` session |
| 18 `GetProcessHandle` | a copy of the caller's process handle |
| 19 `GetServiceManager` | a new session on HEN's SM proxy |
| 20, 21 `GetPluginCount`, `GetPluginName` | the plugins that publish IPC |
| 22 `OpenPlugin` | a new session with a plugin |
| 23 `GetLoaderRoot` | a new clone of the fsp-ldr root |
| 24 `SendNotification` | posts a `HenNotification` to the home menu's `ovln` queue |
| 25, 26 `GetNotificationSetting`, `SetNotificationSetting` | reads or persists `/kaihen/hen-settings.json` |
| 27 `ProbeAdraw` | opens `adraw:a` and returns its applet-session result |

HEN does **not** run the display probe at startup. `hen/source/display_probe.cpp`
is retained for a lookup-only diagnostic. The live lookup showed `disp:s` and
`vi2:*` resolve, but `disp:s` is the display/accessibility **settings** service:
its command 0 toggles system color inversion, not a layer. The layer experiment
was removed; the overlay path is VI2/GSV, which HEN cannot initialize.

HEN owns `/kaihen/hen-settings.json`: command 25 reads the notification
setting and command 26 persists it. A missing file means compiled defaults;
the first command 26 creates it. Startup does not write it.

When notifications are enabled, HEN posts a launch toast at startup with the
verified operation `19000` (play-time notice, one minute). Its text is the
fixed system message; custom text still needs the Overlay applet path.
Command 24 is refused while notifications are off.

The FS root is already initialized. libounce installs it as the `fsp-srv`
override and clones it without sending `SetCurrentProcess`, which would
change the process identity that FS uses for every holder of the root.

The loader passes each libounce Switch 2 program a clone of the fsp-ldr
root as its `fsp-ldr` override, so `fsldrInitialize` and
`fsldrOpenCodeFileSystem` work as on Switch 1. libounce does not send
`SetCurrentProcess` on the override either: every clone shares the system
Loader's object. A program without libounce's Switch 2 mark gets no
override.

## SM proxy

Programs never receive FS's SM session: SM closes a session after a request
it cannot process, and a shared session would then take SM from every
program until HEN restarted. Each program gets its own session on HEN's SM
proxy (`source/sm_proxy.cpp`), served on a thread of its own so that a
lookup that waits does not stop HEN's main loop. The proxy answers
RegisterClient and DetachClient itself and forwards GetServiceHandle to SM
as a request it builds from the decoded arguments; it refuses
RegisterService and UnregisterService. A request it cannot decode closes
only that program's session.

## Game arming

When the player holds R while starting a native game, HEN lets the game's
process start with the homebrew loader in place of the game. The first such
launch runs the game normally while HEN saves its signed policy to the SD
card; later launches start hbloader, which runs hbmenu.
