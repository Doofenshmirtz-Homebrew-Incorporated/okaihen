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
    -D__SWITCH__ -D__SWITCH2__ -I$(LIBOUNCE)/include -I../../../libkaihen/include -I../../../libkaihen/source
LDFLAGS := $(ARCH) -specs=$(OUT)/switch.specs -Wl,--gc-sections \
    -Wl,-Map,$(OUT)/bus-probe.map

all: $(OUT)/bus-probe.nso

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /lib\(nx\|ounce\)/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

OBJECTS := $(OUT)/main.o $(OUT)/dt_probe.o $(OUT)/gpcdma_probe.o

$(OUT)/%.o: source/%.cpp $(OUT)/switch.specs | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/bus-probe.elf: $(OBJECTS) $(OUT)/switch.specs $(LIBOUNCE)/lib/libounce_core.a
	$(PREFIX)g++ $(LDFLAGS) $(OBJECTS) -L$(LIBOUNCE)/lib -lounce_core -o $@

$(OUT)/bus-probe.nso: $(OUT)/bus-probe.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

clean:
	rm -rf $(OUT)

-include $(OBJECTS:.o=.d)
.PHONY: all clean
