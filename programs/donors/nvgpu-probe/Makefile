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
    -Wl,-Map,$(OUT)/nvgpu-probe.map

all: $(OUT)/nvgpu-probe.nso

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /lib\(nx\|ounce\)/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

OBJS := $(OUT)/main.o $(OUT)/el1_audit.o $(OUT)/track_audit.o $(OUT)/fecs_audit.o $(OUT)/fecs_method_audit.o $(OUT)/fecs_xfer_audit.o $(OUT)/fecs_xfer_target_audit.o $(OUT)/fecs_ext_read_audit.o $(OUT)/fecs_ext_write_audit.o $(OUT)/gmmu_donor.o $(OUT)/gsp_mem_audit.o

$(OUT)/%.o: source/%.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/nvgpu-probe.elf: $(OBJS) $(OUT)/switch.specs $(LIBOUNCE)/lib/libounce_core.a
	$(PREFIX)g++ $(LDFLAGS) $(OBJS) -L$(LIBOUNCE)/lib -lounce_core -o $@

$(OUT)/nvgpu-probe.nso: $(OUT)/nvgpu-probe.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

clean:
	rm -rf $(OUT)

-include $(OBJS:.o=.d)
.PHONY: all clean
