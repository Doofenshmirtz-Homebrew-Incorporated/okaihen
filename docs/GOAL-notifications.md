# Goal: PS5-HEN-style custom text notifications

Post custom-text toast notifications over the Switch 2 home menu, like PS5
HEN, with a HEN-owned settings option. Tracked here so the goal survives
across sessions.

## Done

- `HenSettings` (`hen/source/settings.{hpp,cpp}`) owns
  `/kaihen/hen-settings.json`; HEN loads it at FS-root adoption and is the
  only writer.
- Protocol 7 commands in `libkaihen/include/kaihen/protocol.h`:
  - 23 `SendNotification` — posts a `HenNotification`, refused while
    notifications are off.
  - 24 `GetNotificationSetting` — one byte 0/1.
  - 25 `SetNotificationSetting` — one byte, persisted.
- `NotificationSender` (`hen/source/notification.{hpp,cpp}`) opens `ovln:snd`
  through the retained FS SM session, creates the `overlay` source with
  capacity 1, and sends the 136-byte packet.
- `programs/hen-settings` is a thin HEN-client UI (toggle + test action).
- HEN's settings load keeps compiled defaults when `/kaihen/hen-settings.json`
  is missing; the first `SetNotificationSetting` creates the file. Startup
  performs no settings write.

## Probe

`hen/source/display_probe.cpp` is retained, but it is **not called during
startup**. The synchronous service lookups held HEN's control reply past the
launcher's 60 s native-thread timeout. It was removed from the startup path so
HEN boots.

The app-side lookup probe showed `disp:s`, `disp:ev`, `vi2:m1`, `vi2:m2` and
`vi2:v` all resolve with 0. That is **not** display composition access:
`disp:s` is the **display/accessibility settings** service. Its command 0 is
the system color-inversion toggle; calling it inverted the whole console and
persisted in System Settings. It was reverted in System Settings, and the
command-26 layer experiment was removed from HEN and the app. Do not send
display-system commands without recovering their exact semantics first.

The actual drawing path is **`adraw:a`** (applet drawing coordinator) plus
`pl:u`, which the Overlay applet's own policy allows. The overlay applet also
uses `disp:s`, `imf`, and `ovln:rcv`.

A homebrew app can call
`appletCreateLibraryApplet(AppletId_OverlayApplet,
LibAppletMode_AllForegroundInitiallyHidden)`. It returns 0 and the holder
reports `appletId=0x2, mode=4`. That creates the real Overlay applet (or the
system singleton); it does **not** load our code and does not change the text.
The launch probe was removed after this result.

The missing piece is the **AM/System applet identity wrapper**: AM's
AppletId-to-program/loader mapping must load our custom applet main, or the
System applet must launch it. kaiHEN's existing `ldr:ro` hook is the
NRO/JIT runtime loader, not the applet/NCA loader, so it cannot do this.

## Launch toast

HEN posts a native overlay notification from `adoptServiceManager()` when
notifications are enabled. Only operation `19000` (play-time notice, u32
minutes) was verified to display on this build. `5002` ("Ready to play!") and
`18001` ("Play time extended!") were sent by the app and produced no toast.
The launch toast therefore uses `19000` with one minute; the text is the fixed
system "1 Minute left", not a welcome string.

## Remaining (the actual goal)

The overlay queue (`ovln`) selects a fixed, localized MSBT message by payload
operation number. It has **no free-text operation**, so a PS5-style custom
string cannot be posted through it. Two viable routes, not yet started:

1. **HEN-owned toast overlay** — a process/applet that draws its own banner
   layer. Needs the VI2/GSV layer path, not `disp:s`. HEN's migration policy
   (`040000000000003a`) has neither, so this needs a display-capable signed
   policy or an Overlay applet hook.
2. **Patch the home menu's text** — repurpose a message in the Overlay
   applet's localized MSBT (`Mals/*.OverlayApplet.500.sarc.zs`) so a known
   operation renders custom text. Needs an applet RomFS substitution.

## Non-goals

- Extending Nintendo's System Settings applet UI (separate applet/NSO patch).
- Emulating the whole notification center; only the toast + toggle are in
  scope.
