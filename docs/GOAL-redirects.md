# Goal: L-held launch redirects for installed titles

Holding **L** while opening an installed title can run the title's dumped
code instead of the game. Holding **R** keeps its hbmenu meaning. The
launched process keeps the installed title's own signed policy and
entitlement; only the code file system Loader hands the process is
substituted. Only the SD card is written anywhere in this feature.

## Mechanism

HEN's game arming already parks Loader and swaps the second CodeFS mount of
an armed application launch for the hbloader package
(`GameArm::receiveGameMount`). `sampleArm` now recognizes both buttons: R
arms the hbmenu loader, L arms a redirect. A redirect replaces only the
package choice:

- `/kaihen/redirects.cfg` holds one entry per line:
  `<16 hex title id> <absolute SD path of a PFS0 exefs image>`.
- `RedirectTable` (`hen/source/redirects.*`) reads the file through HEN's FS
  root once per arm cycle, so the manager homebrew's changes apply to the
  next launch without restarting HEN. A missing file disables redirects; a
  read error keeps the previous table.
- On an L-held launch whose title has an entry, `package_->open` receives
  that image instead of `@Sdcard:/kaihen/bin/game/exefs.nsp`. The
  `PackageOpened` trace value records the choice: 0 hbmenu loader, 1
  redirected image. An L-held launch with no entry restores Loader's gate
  and boots the title stock; R is unchanged.
- Id matching is resilient where it can be: the cfg entry is written from
  the dump's NPDM application id, and `RedirectTable` also matches after
  clearing the update bit (+0x800) and/or the namespace byte. A native
  Switch 2 program id, however, is console-assigned and not bit-related to
  the NPDM id, so it cannot be derived offline. HEN records the live id of
  every armed launch in `/kaihen/redirect-last.txt` (and the armed button
  in `/kaihen/redirect-arm.txt`); the manager's **Y** action binds that
  observed id to the selected entry and adds it to the cfg.
- If the image cannot be opened, the existing restore path lets the pending
  title continue on its stock CodeFS, exactly as a failed hbmenu package
  does.

## The image

`tools/pack_redirect.py DUMP_ROOT OUT.nsp` packs a dumped title's ExeFS as
the PFS0 that FS's `OpenFileSystemWithId` (command 10) serves. The newest
update ExeFS is preferred over base, because installed titles launch their
update code. The image contains `main`, `main.npdm`, `rtld` and `sdk`; the
NPDM is the title's own genuine signed policy.

Copy it to the SD card as `/kaihen/redirects/<title id>/exefs.nsp`.

## Manager homebrew

`programs/redirect-manager` scans `/backups/<name>` for game dumps
(`base/program/0/exefs` or `updates/<id>/program/0/exefs`, newest update
preferred), reads the title id from the dump's own `main.npdm` (ACI0),
packs the ExeFS into `/kaihen/redirects/<title id>/exefs.nsp` on the
console and writes `/kaihen/redirects.cfg`. Pre-packed images placed in
`/kaihen/redirects/<title id>/exefs.nsp` (e.g. from the host packer) are
listed too. It writes only the SD card.

## Limits (deliberate)

- **Arming only sees cartridge launches of native titles.** Live
  observation: only a Switch 2 cartridge launch (the same launches that
  can open hbmenu with R) sends its CodeFS mount through the parked Loader
  session. Digital and Switch 1 compat launches never traverse the gate,
  so redirects — like hbmenu itself — apply to S2 cartridge titles only.
- **Installed/licensed titles only.** A redirect never creates an
  entitlement; the process runs with the launched title's policy. Images of
  titles the console does not have licensed cannot be launched with this
  feature, and that is out of scope.
- **RomFS stays stock.** HEN substitutes Loader's CodeFS only; the game
  still mounts RomFS (and reads save data) from its installed content. Pack
  the dump of the version that is installed. Serving a dumped RomFS would
  need an fs-level gate that does not exist.
- The first armed (R or L) launch of a title still captures its policy
  before any redirect applies, as before.

## Proven on hardware

The full chain (L arm -> native id match -> entry package served as CodeFS,
`rc=0`) was validated live with a Fire Emblem canary entry:
`redirect title=04007ef01f8ae000 rc=00000000
path=@Sdcard:/kaihen/redirects/04007ef01f8ae000/exefs.nsp`.

Two facts cost real debugging time and are recorded here so they are not
relearned:

- **Homebrew SD writes need raw fsFs plus fsFsCommit.** stdio (devoptab)
  writes in the hbmenu environment report success and then discard the
  data; the journal is only persisted by an explicit commit. The manager
  writes the cfg and packs images through `fsOpenSdCardFileSystem` ->
  create -> write -> flush -> commit, exactly like HEN's own SdWriter.
- **Native program ids are console-assigned.** A title's live id (0x04
  namespace) shares no bits with its NPDM application id, so it cannot be
  derived offline. The manager's Y action binds the id HEN records in
  `/kaihen/redirect-last.txt` to the selected entry.

## Proving it loaded

A same-version dump is byte-identical to the installed code, so a successful
redirect is invisible. Prove the mechanism first with a canary package:

1. Pack hbloader's `main` with the title's own `main.npdm` (the same shape
   HEN serves for hbmenu):

   ```sh
   mkdir -p /tmp/canary/base/program/0/exefs
   cp kai-local/game/main /tmp/canary/base/program/0/exefs/main
   cp <dump>/updates/<id>/program/0/exefs/main.npdm /tmp/canary/base/program/0/exefs/main.npdm
   python3 kaihen/tools/pack_redirect.py /tmp/canary canary.nsp --base
   ```

2. Copy `canary.nsp` to the SD as `/kaihen/redirects/<title id>/exefs.nsp`
   and enable the entry. Hold L on the title: **hbmenu appearing instead
   of the game proves the whole path** — L arm, title lookup, the PFS0
   served through fsp-srv, and Loader accepting it as CodeFS.
3. Open the manager and press A on the entry to repack the real dump; the
   next L-hold runs the game from SD.

If the game boots normally instead, the swap did not engage — most likely a
title-id spelling the table's masks do not cover; the trace value on
`PackageOpened` (1 = redirect) records the decision for a follow-up.

## Use

1. Send the new HEN with your launcher (`engine/hen.cjs`, or
   `source/send-kaihen.cjs RUN_DIR --dir kai-local`); the manager homebrew
   is staged to `/switch/` with it.
2. Put the game dump on the SD card as `/backups/<name>` (or pack on the
   host with `python3 kaihen/tools/pack_redirect.py` and place the image in
   `/kaihen/redirects/<title id>/`).
3. Open the redirect-manager homebrew from hbmenu, select the dump and
   press A to pack and enable it.
4. Hold L while opening the title from the home menu. Normal launches and
   R-held hbmenu launches are unchanged; L with no entry boots the game
   stock.
