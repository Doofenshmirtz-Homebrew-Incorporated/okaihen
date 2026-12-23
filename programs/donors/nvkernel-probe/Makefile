# SPDX-License-Identifier: GPL-2.0-only
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
include $(LIBOUNCE)/switch2_cpu.mk

PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
OUT := build
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CXXFLAGS := $(ARCH) -std=gnu++20 -O2 -Wall -Wextra -Werror \
    -Wno-missing-field-initializers -fno-exceptions -fno-rtti \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ -I$(LIBOUNCE)/include -I../../../libkaihen/include
LDFLAGS := $(ARCH) -specs=$(OUT)/switch.specs -Wl,--gc-sections \
    -Wl,-Map,$(OUT)/nvkernel-probe.map

all: $(OUT)/nvkernel-probe.nso

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /lib\(nx\|ounce\)/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

OBJS := $(OUT)/main.o $(OUT)/svc8x_audit.o $(OUT)/el1_dma_audit.o

$(OUT)/main.o: source/main.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/svc8x_audit.o: source/svc8x_audit.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/el1_dma_audit.o: source/el1_dma_audit.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/nvkernel-probe.elf: $(OBJS) $(OUT)/switch.specs $(LIBOUNCE)/lib/libounce_core.a
	$(PREFIX)g++ $(LDFLAGS) $(OBJS) -L$(LIBOUNCE)/lib -lounce_core -o $@

$(OUT)/nvkernel-probe.nso: $(OUT)/nvkernel-probe.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

clean:
	rm -rf $(OUT)

-include $(OUT)/main.d
.PHONY: all clean
