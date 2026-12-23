# attach

kaiHEN's attach module, `build/subsdk`. The release installs it as
`sdmc:/kaihen/bin/attach/subsdk`, and LayeredFS adds it to the code of every
**64-bit game** (Switch 1 `01` or Switch 2 `04` program ID) as one more
`subsdk` while `[modules] attach` is on (`../hen/README.md`). It is on by
default: Status Monitor's game cores and frame rate and plugins that reach
the running game, such as a cheat engine, need it; `attach = 0` turns it off
for every game or for one. 32-bit games cannot load this 64-bit module and
keep their native code view. This is also the safe Switch 1 compat hook: it
leaves stock `cmptldr` patches untouched, unlike re-donating `ldr:cmpt`,
which Loader replaces.

rtld runs the module's initializer before the game's `main`. It opens
`ldr:ro` and sends `KaihenRoCommand_AttachProcess` with the game's process
handle. RO holds the handle while the session is open, which is for as long
as the game runs, so plugins find the game through `ro:dmnt`'s
`GetApplicationProcess` (`../libkaihen/PLUGINS.md`). The session is not the
game's NRO context, so the game can still use `nn::ro`.

A process can hold one connection to the `sm:` port at a time, and the
game's SDK already holds it. The module therefore gets `ldr:ro` through the
SDK's own `nn::sm::Initialize`, `nn::sm::GetServiceHandle` and
`nn::sm::Finalize`, which rtld binds when it relocates the module. They are
weak imports: a game whose SDK lacks them starts without the module's work.

On Switch 2, Loader loads `subsdk0`, `subsdk1` and so on up to the first
missing one, so LayeredFS puts the module in the next free slot.

The module is linked as a shared object without startup files
(`attach.ld`, `source/crt0.s`): MOD0 at the start, `kaihenAttachInit` as its
`DT_INIT`, and no symbols of its own visible to the game.

## Core load

A plugin's threads run only on the system's core (the plugin policy allows
core 63, which the system places on core 7), and the kernel gives a core's
idle time only to a thread on that core. So the module also starts one
thread in the game, at the game's lowest priority, that visits each of the
game's cores (0-5 on Switch 2) in turn: 100 ms on each, reading the core's
idle ticks before and after. It keeps the result in `kaihenCpuLoad`, the
first object in the module's data (`attach.ld`), and writes nothing else.
Status Monitor finds the block through `ro:dmnt` by its magic
(`HKCPULD1`, version 1) and only reads it: `idle`, `window` (system ticks)
and `updated` per core, with `seq` odd while a core is being written. The block is published
either way: if the game can't give the module a thread, nothing is sampled
and `status` holds the result that said no (0 while sampling).

Homebrew runs in hbloader's process instead of a game's, so the module is
not there. kaiHEN's hbloader starts the same sampler itself, always
(`release/patches/hbloader-core-sampler.patch`, applied to the pinned
nx-hbloader by `release/Makefile`). Its block sits in hbloader's data a little
after the start of the region (its linker puts `.init_array` and the like
first), so Status Monitor searches the start of each writable code region
once per program when no region begins with the block.

## Frame rate (`build/subsdk_fps`)

`build/subsdk_fps` is the same module with the game's frame rate added
(`source/fps.c`). The release installs it as `kaihen/bin/attach/subsdk`, so
the frame rate is on by default, with both builds beside it
(`subsdk_fps`, and `subsdk_cpu`: `build/subsdk`, without the frame rate);
copying one over `kaihen/bin/attach/subsdk` switches the frame rate on or off
from the next game launch (LayeredFS reads the file at each mount). The
watchers keep x18 (the platform's register) and every argument register as
they came, and tail-call the real function.

At the module's initializer, after rtld bound every module, the game's
modules are read from their dynamic sections. The first one that defines the
SDK's window present (`nn::gs::sdk::PresentNativeWindowBuffer`, else
`nn::vi`'s `LayerNativeWindow::PresentBuffer`), which the graphics driver
calls once per picture, has every link to it (a `JUMP_SLOT`, `GLOB_DAT` or
`ABS64` relocation's slot, in a module's read-write data) pointed at a
watcher that notes the picture and calls the real function. Each window is
counted apart (up to four); the frame rate is the window that shows the most.
Only when there are no such links, two fallbacks: the links to
`nvnBootstrapLoader`, whose present functions are handed out watched, and
the SDK's own function-pointer variables for those functions. The real
functions are the modules' defined symbols; a module whose header or tables
don't check out is left alone.

The count is published 0x100 into the module's data, after the core
sampler's block (`source/fps.h`, `KaihenFps`, magic `HKFPS001`, version 2):
`status` (linked 0x1, asked 0x2, counting 0x4, no loader 0x8, variable 0x10,
window present 0x20), `seq` (odd while written), the modules read and links
changed, `fps` (pictures in the last whole second), `frames`, `last_tick`,
the last ten frame times in system ticks, and the windows with each one's
count. kaiHEN's hbloader keeps a block of the same layout for homebrew
(`release/patches/hbloader-frame-counter.patch`; status 0x400 when the
program counts). Status Monitor reads it with the core sampler's block and
shows it as it shows SaltyNX's NX-FPS (no resolutions).
