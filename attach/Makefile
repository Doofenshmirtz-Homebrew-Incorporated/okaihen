# SPDX-License-Identifier: GPL-2.0-only
# kaiHEN's attach module, build/subsdk: an NSO that LayeredFS adds to a
# Switch 2 game's code. See source/attach.c.
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
# The Switch 2 CPU flags (SWITCH2_CPU).
include $(LIBOUNCE)/switch2_cpu.mk
PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
OUT := build
# -ffixed-x18: x18 is the platform's register (as kaiHEN's hbloader keeps it); the frame counter's
# watchers run on the game's own threads, between the game and its SDK.
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIC -ffixed-x18
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror -fvisibility=hidden \
    -ffunction-sections -fno-stack-protector -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ -I$(LIBOUNCE)/include -I../libkaihen/include

# build/subsdk: the module (attach, core sampler). build/subsdk_fps: the same
# and the game's frame rate (source/fps.c), for Status Monitor. The release
# installs subsdk_fps as kaihen/bin/attach/subsdk (the frame counter on by
# default), and both builds beside it (subsdk_fps, subsdk_cpu), so that it can
# be switched off or on again by copying one over subsdk.
all: $(OUT)/subsdk $(OUT)/subsdk_fps

$(OUT):
	mkdir -p $@

$(OUT)/%.o: source/%.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/%.o: source/%.s | $(OUT)
	$(PREFIX)gcc $(ARCH) -c $< -o $@

$(OUT)/attach_fps.o: source/attach.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -DKAIHEN_ATTACH_FPS=1 -c $< -o $@

# A shared object without startup files. rtld relocates it, binds its
# imports from the game's SDK and runs kaihenAttachInit as its DT_INIT. The
# static libraries' symbols stay local to the module.
$(OUT)/attach.elf: $(OUT)/crt0.o $(OUT)/attach.o $(OUT)/mem_bridge.o attach.ld
	$(PREFIX)gcc $(ARCH) -nostartfiles -shared -Wl,-T,attach.ld -Wl,--gc-sections \
	    -Wl,-z,text -Wl,--build-id=sha1 -Wl,--hash-style=sysv -Wl,-init=kaihenAttachInit \
	    -Wl,-Bsymbolic -Wl,--exclude-libs=ALL \
	    $(OUT)/crt0.o $(OUT)/attach.o $(OUT)/mem_bridge.o -L$(LIBOUNCE)/lib -lounce_core -lc -lgcc -o $@

$(OUT)/attach_fps.elf: $(OUT)/crt0.o $(OUT)/attach_fps.o $(OUT)/fps.o $(OUT)/mem_bridge.o attach.ld
	$(PREFIX)gcc $(ARCH) -nostartfiles -shared -Wl,-T,attach.ld -Wl,--gc-sections \
	    -Wl,-z,text -Wl,--build-id=sha1 -Wl,--hash-style=sysv -Wl,-init=kaihenAttachInit \
	    -Wl,-Bsymbolic -Wl,--exclude-libs=ALL \
	    $(OUT)/crt0.o $(OUT)/attach_fps.o $(OUT)/fps.o $(OUT)/mem_bridge.o -L$(LIBOUNCE)/lib -lounce_core -lc -lgcc -o $@

$(OUT)/subsdk: $(OUT)/attach.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

$(OUT)/subsdk_fps: $(OUT)/attach_fps.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

test: | $(OUT)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
	    -I../libkaihen/include -Isource \
	    source/mem_bridge.c tests/mem_bridge_test.c -o $(OUT)/mem_bridge_test
	./$(OUT)/mem_bridge_test

clean:
	rm -rf $(OUT)

-include $(OUT)/*.d

.PHONY: all test clean
