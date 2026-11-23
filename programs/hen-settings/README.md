# hen-settings

kaiHEN's settings screen, built with [ounce-devkit](../../../ounce-devkit).
This is the first slice of the home-menu notification work: it owns the
`Notifications` toggle, persists it, and can call HEN's notification command
to prove the home-menu notification path.

It is a normal homebrew NRO launched from hbmenu. It is not a replacement for
Nintendo's System Settings applet; that applet's UI cannot be extended without
patching the system title.

## Build

```sh
export DEVKITPRO=/path/to/devkitpro
make -j
```

produces `hen-settings.nro` (and `hen-settings.nacp`). Copy it to the SD card:

```text
/switch/hen-settings.nro
```

The Makefile uses kaiHEN's in-tree `libkaihen/include` headers, so it sees the
current `HenNotification` protocol even when the devkit's installed copy is
older.

## What it does

```text
  kaiHEN Settings
  ===============

   > Notifications: ON
     Send test notification

  D-pad select   A open/toggle   B/+ exit
```

`A` on `Notifications` flips the value and saves it immediately through
`HenHomebrewCommand_SetNotificationSetting`. `A` on `Send test notification`
calls `HenHomebrewCommand_SendNotification`, which posts a 128-byte payload to
the home menu's `ovln` queue. HEN refuses that command while notifications are
off, so the toggle gates the feature.

The value lives in `/kaihen/hen-settings.json`:

```json
{"notifications":true}
```

HEN owns the file: it reads it into `HenSettings` when the bootstrap adopts
the FS root, creates it with defaults on first boot, and is the only writer.
The app never opens the file itself.

## Notification text is operation-selected

The home menu's overlay queue (`ovln`) renders **fixed, localized system
messages** chosen by the payload's operation number. The firmware does not
expose an operation that carries arbitrary text; the body supplies numeric or
identity arguments for the selected message. The test therefore uses operation
`19000`, the play-time notice, because it is a known-displaying operation.

Showing a PS5-HEN-style custom string ("HEN loaded", "Plugin started") needs a
different presentation path: either a HEN-owned overlay that draws its own
toast, or patching the overlay's localized text resource. That is the next
decision, not a setting in this app.

## HEN side

- `libkaihen/include/kaihen/protocol.h`: `HenNotification`,
  `HenHomebrewCommand_SendNotification`, and the get/set notification-setting
  commands (protocol 7).
- `hen/source/settings.cpp`: `HenSettings`, HEN's single writer for
  `/kaihen/hen-settings.json`.
- `hen/source/notification.cpp`: opens `ovln:snd` through the retained FS SM
  session, creates the `overlay` source with capacity 1, and sends the
  `{u32 operation, u32 body_bytes, u8 body[120]}` payload.
- HEN's own policy does not list `ovln:snd`; the retained FS SM session is what
  makes the lookup possible.
