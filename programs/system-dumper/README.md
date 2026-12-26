# system-dumper

Read-only raw BIS dumper for kaiHEN. It uses HEN's promoted FS root
(`henGetFilesystemRoot`) and fsp-srv command 12 (`OpenBisStorage`) to read the
raw BOOT0 (BIS 0), BOOT1 (BIS 10), USER (BIS 30) and SYSTEM (BIS 31)
partitions. It never writes NAND.

Output:

```text
/kaihen/system-dump/bis0.bin    BOOT0 (BCT, bootloaders)
/kaihen/system-dump/bis10.bin   BOOT1
/kaihen/system-dump/bis30.bin   USER
/kaihen/system-dump/bis31.bin   SYSTEM
```

The images are raw partition dumps, not FAT files. Use an FTP server such as
OunceShell to retrieve them from SD, or pull the SD card.

## Build

```sh
export DEVKITPRO=/path/to/devkitpro
make -j
```

Produces `system-dumper.nro`. Launch it from hbmenu while HEN is running.
