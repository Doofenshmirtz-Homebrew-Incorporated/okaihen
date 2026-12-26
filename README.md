# kaiHEN改変

kaiHEN改変 is a homebrew environment and minimal custom firmware for Switch 2.

## Warning

It's still a work in progress, and might have bugs.
This is also a bleeding-edge/test build for me to try out dumb shit.

We allow full access to the system, including the system NAND. A malicious
homebrew might write to your Switch 2 and brick it forever, so be warned.

## Components

- `ro/`: an `ldr:ro` service. It maps NROs into its clients' processes,
  publishes JIT code for them, and gives initialized clients a session with
  HEN.
- `bootstrap/`: the startup program. It starts HEN and the plugins, hands
  them the sessions they keep, and connects RO to HEN.
- `hen/`: HEN service. It starts the homebrew loader when a
  native game is opened with R held, gives each program its own session on
  an SM proxy, and serves the homebrew interface. See `hen/README.md`.
- `layeredfs/`: game mods from the SD card. HEN installs it into the FS
  process when it starts. See `layeredfs/README.md`.
- `attach/`: a small module that LayeredFS adds to 64-bit Switch 1/2 games,
  so that plugins can reach the running game. See `attach/README.md`.
- `creport/`: a creport replacement that LayeredFS adds to the system's
  `creport`, so that a crashing program leaves a full report. See
  `creport/README.md`.
- `libkaihen/`: kaiHEN's homebrew API, with added JIT support, the plugin
  runtime (`pluginRuntimeInitialize*`), the plugin settings service and the
  in-process `.nro` payload loader. See `libkaihen/PLUGINS.md`.
- `common/`: code and protocol definitions.

## Starting it

HEN is started from various acquisition tools available for Switch 2. Run a
native game by holding R. The second launch and onwards will launch into
hbmenu. `sdmc:/kaihen/config/kaihen.ini` can change the button and turn
mods off; see [`hen/README.md`](hen/README.md#configuration). Holding R on a 64-bit Switch 1 game, or on a Switch 2 Edition that
runs as one, opens hbmenu too, while LayeredFS is on.

A Switch 1 game started with R held launches into hbmenu when a donor
package is on the SD card: its own at `/kaihen/bin/s1/<program ID>.nsp`, or
the shared `/kaihen/bin/s1/default.nsp` built from another Switch 1 game (see
`hen/README.md`). Without one it starts normally. A Switch 1 game does not
need a native game to have been launched first.

## Mods

kaiHEN loads game mods from the SD card, in a layout like Atmosphère's
LayeredFS. See [`layeredfs/README.md`](layeredfs/README.md).

## How the plugin system works

Each `.nso` dropped into `/kaihen/plugins/` on the SD card becomes a plugin:
a separate OS process that the **bootstrap** starts at boot, before hbmenu.
Starting a plugin is deliberately a boot-time-only trick: the bootstrap
captures one real Loader request, briefly "parks" the Loader session, replays
that captured request once per plugin, and starts the produced pid with
`pmdmntStartProcess`. Because of that, a plugin **process** cannot be
replaced without a reboot -- the captured request, the parked gate and the
boot-granted sessions all cease to exist after startup.

What makes a process a *plugin* is the handoff, not the binary: through
`mig:usr` the bootstrap hands it an SM session (a private line on HEN's SM
proxy) and a clone of HEN's FS root; the plugin publishes a control session
back, which HEN adopts and lists. hbmenu enumerates the listed plugins, so
any plugin that serves the reserved settings commands
(`kaihenPluginSettingsHandle`, `libkaihen`) shows up in hbmenu's
Settings -> Plugins tab with live On/Off toggles -- changes apply instantly,
no reboot.

For **no-reboot code updates**, split a plugin in two: a thin permanent host
`.nso` (owns the handoff sessions and the settings service) plus a
reloadable payload `.nro` with the actual logic. The host loads the payload
with `ldr:ro` -- `LoadNro` maps the host's own heap pages as executable
code -- calls it the way hbloader calls a homebrew NRO, and unloads it after
the payload's registered teardown returned. The process, its pid, its HEN
table entry and every boot-granted session survive; only the payload code
is swapped. The loader ships as `kaihen/plugin_payload.h`
(`-lkaihen_plugin`). The full analysis, including why *process*-level
respawn is impossible and the safety rules for the swap, is in
`docs/REPORT-plugin-hot-reload-feasibility.md`.

## Settings and notifications

The release also contains `programs/hen-settings.nro`, a small settings screen
launched from hbmenu. It stores its settings in `/kaihen/hen-settings.json` and
has a test action for HEN's new notification command.

`HenHomebrewCommand_SendNotification` (libkaihen protocol 7) posts a
`HenNotification` to the home menu's `ovln` queue. The queue selects a fixed,
localized system message by operation number; it has no free-text operation.
HEN obtains `ovln:snd` through the retained FS SM session, because HEN's own
migration policy does not list it.

## Developing homebrew

See the devkit repository,
[ouncebrew/ounce-devkit](https://github.com/ouncebrew/ounce-devkit), to
build homebrew. Existing Switch 1 homebrew that uses libnx and OpenGL or
Vulkan can be compiled for Switch 2 with it.

Homebrew and plugins are allowed access to all system modules fs can access,
so a large number of them.

## Building

With the Switch 2 devkit installed in devkitPro (see the devkit repository,
ouncebrew/ounce-devkit):

```sh
make
```

This builds RO (`ro/build/main`), HEN (`hen/build/main`), the bootstrap
(`bootstrap/build/bootstrap.bin`) and libkaihen (`libkaihen/build/`).
`make LIBOUNCE=DIR` can build against another libounce.

With Docker (or Podman), in the devkit's image.

```sh
docker build --output out .
```

writes `out/ro/main`, `out/hen/main`, `out/attach/subsdk`,
`out/bootstrap.bin` and `out/libkaihen/`.

```sh
docker build --build-arg RELEASE=1 --output out .
```

writes the release, `out/kaiHEN.zip`. Its `sdcard/` folder is the SD card:
nx-hbmenu (`sdcard/hbmenu.nro`), RO, kaiHEN and nx-hbloader
(`sdcard/kaihen/bin/ro/main`, `sdcard/kaihen/bin/hen/main`,
`sdcard/kaihen/bin/game/main`), the attach module
(`sdcard/kaihen/bin/attach/subsdk`), the creport replacement
(`sdcard/kaihen/bin/creport/rtld`), OunceShell
(`sdcard/switch/ounceshell/ounceshell.nro`, a file manager with an FTP server), and the
shared libraries of dynamically linked programs from the devkit's packages
(`sdcard/kaihen/lib/`), all built at the commits that the Dockerfile names.
The acquisition tool also reads RO from there during startup. It reads
`bootstrap.bin` itself, and that file does not go on the SD card. `licenses/` has the licenses of
everything in the zip.

`make test` runs all the host tests. They build with the host compiler
and read libounce's headers from `LIBOUNCE`. CI runs them before each
build (`docker build --target test .`).

## License

Copyright (c) 2026 kaiHEN contributors.

kaiHEN is licensed under the GNU General Public License, version 2 only
(GPL-2.0-only, `LICENSE`), with the exemption below. `libkaihen/` is ISC.

Each file names its license in an SPDX header.

Exemptions:

- [Nintendo](https://github.com/Nintendo) is exempt from GPLv2 licensing
  and may (at its option) instead license any source code authored for the
  kaiHEN project under the Zero-Clause BSD license.

Contributions to kaiHEN are accepted under these terms: GPL-2.0-only with
this exemption, or the permissive license of the part they change.

Thanks to

- [ouncebrew/kaihen](https://github.com/ouncebrew/kaihen) for upstream kaiHEN, HEN/RO hot-reload ([PR #65](https://github.com/ouncebrew/kaihen/pull/65)), and [kaihen-updater](https://github.com/ouncebrew/kaihen-updater).
- [Malev0](https://github.com/Malev0) for live plugin start/stop/restart ([PR #63](https://github.com/ouncebrew/kaihen/pull/63)).
- All kaiHEN改変 private beta testers.
- r/switch2hacks discord for a place to do and share research.
