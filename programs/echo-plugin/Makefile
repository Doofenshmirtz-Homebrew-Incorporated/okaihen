# SPDX-License-Identifier: ISC
# Builds echo.nro: minimal smoke-test .nro plugin for plugin-host.nso.
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
include $(LIBOUNCE)/switch2_cpu.mk

PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
OUT := build
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -I$(LIBOUNCE)/include -I../../libkaihen/include

all: $(OUT)/echo.nro

$(OUT):
	mkdir -p $@

$(OUT)/kaihen_nro.specs: ../../libkaihen/kaihen_nro.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /libounce/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/main.o: source/main.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/plugin_settings.o: ../../libkaihen/source/plugin_settings.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/echo.elf: $(OUT)/main.o $(OUT)/plugin_settings.o $(OUT)/kaihen_nro.specs ../../libkaihen/build/libkaihen_nro.a
	$(PREFIX)gcc $(ARCH) -specs=$(OUT)/kaihen_nro.specs -Wl,--gc-sections \
	    $(OUT)/main.o $(OUT)/plugin_settings.o \
	    -L../../libkaihen/build -lkaihen_nro -lgcc -o $@

$(OUT)/echo.nro: $(OUT)/echo.elf
	$(DEVKITPRO)/tools/bin/elf2nro $< $@

clean:
	rm -rf $(OUT)

-include $(OUT)/*.d
.PHONY: all clean
