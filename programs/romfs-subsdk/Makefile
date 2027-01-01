# SPDX-License-Identifier: MIT
PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
CC     := $(PREFIX)gcc
AS     := $(PREFIX)gcc
LD     := $(PREFIX)gcc
ELF2NSO := $(DEVKITPRO)/tools/bin/elf2nso

CFLAGS := -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIC -O2 -Wall -Wextra \
          -ffreestanding -fno-stack-protector -fno-builtin -fvisibility=hidden \
          -fno-asynchronous-unwind-tables -fno-unwind-tables
LDFLAGS := -shared -nostdlib -Wl,-T,link.ld -Wl,--build-id=sha1 -Wl,-Bsymbolic \
           -Wl,-init,_init -Wl,--version-script=module.ver -Wl,--exclude-libs=ALL -Wl,--hash-style=sysv

TARGET := romfs-subsdk

.PHONY: all clean

all: $(TARGET).nso

build/start.o: source/start.S
	@mkdir -p build
	$(AS) $(CFLAGS) -c $< -o $@

build/main.o: source/main.c source/save_map.h source/standin.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET).elf: build/start.o build/main.o link.ld module.ver
	$(LD) $(LDFLAGS) build/start.o build/main.o -o $@

$(TARGET).nso: $(TARGET).elf
	$(ELF2NSO) $< $@

clean:
	rm -rf build $(TARGET).elf $(TARGET).nso
