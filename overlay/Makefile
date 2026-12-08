# SPDX-License-Identifier: GPL-2.0-only
# Builds kaiHEN's built-in VI2 global overlay + notifications + ovlloader daemon:
#   overlay/build/main -> sdmc:/kaihen/bin/overlay/main
DEVKITPRO     ?= /opt/devkitpro
LIBOUNCE      ?= $(DEVKITPRO)/libounce
PORTLIBS      ?= $(DEVKITPRO)/portlibs/switch
ULTRAHAND_DIR := third_party/ultrahand-ounce
ULTRAHAND_LIB := $(ULTRAHAND_DIR)/build_ns2/libultrahand_ounce.a

include $(LIBOUNCE)/switch2_cpu.mk

PREFIX  := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
CXX     := $(PREFIX)g++
ELF2NSO := $(DEVKITPRO)/tools/bin/elf2nso
OUT     := build

ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CXXFLAGS := $(ARCH) -std=gnu++20 -O2 -Wall -Wextra -Werror \
    -Wno-missing-field-initializers -fno-exceptions -fno-rtti \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -I../libkaihen/include -I$(LIBOUNCE)/include -I$(DEVKITPRO)/libnx/include \
    -Isource -Iovlloader/source

LDFLAGS := $(ARCH) -specs=$(OUT)/switch.specs -Wl,--gc-sections \
    -Wl,-Map,$(OUT)/overlay.map

CORE_OBJS := \
    $(OUT)/main.o \
    $(OUT)/vi2_surface.o \
    $(OUT)/hw_monitor.o \
    $(OUT)/toast_manager.o \
    $(OUT)/toast_renderer.o \
    $(OUT)/ovl_host.o

OVL_OBJS := \
    $(OUT)/ovl_ovl_fb.o \
    $(OUT)/ovl_ovl_loader.o \
    $(OUT)/ovl_vi_nv_virt.o \
    $(OUT)/ovl_deswizzle.o \
    $(OUT)/ovl_trampoline.o

.PHONY: all test clean

all: $(OUT)/main

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /lib\(nx\|ounce\)/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/%.o: source/%.cpp | $(OUT)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OUT)/ovl_%.o: ovlloader/source/%.cpp | $(OUT)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OUT)/ovl_trampoline.o: ovlloader/source/trampoline.S | $(OUT)
	$(PREFIX)gcc $(ARCH) -c $< -o $@

$(ULTRAHAND_LIB):
	$(MAKE) -C $(ULTRAHAND_DIR) -f Makefile.switch2

$(OUT)/overlay.elf: $(CORE_OBJS) $(OVL_OBJS) $(ULTRAHAND_LIB) $(OUT)/switch.specs ../libkaihen/build/libkaihen_plugin.a
	$(CXX) $(LDFLAGS) $(CORE_OBJS) $(OVL_OBJS) \
	    -Wl,--start-group $(ULTRAHAND_LIB) -Wl,--end-group \
	    -L$(PORTLIBS)/lib -lminizip -lz \
	    -L../libkaihen/build -lkaihen_plugin \
	    -L$(LIBOUNCE)/lib -lounce_core -lm -o $@

$(OUT)/main: $(OUT)/overlay.elf
	$(ELF2NSO) $< $@

test: | $(OUT)
	g++ -std=gnu++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
	    -Isource tests/toast_manager_test.cpp source/toast_manager.cpp -o $(OUT)/toast_manager_test
	./$(OUT)/toast_manager_test

clean:
	rm -rf $(OUT)
	$(MAKE) -C $(ULTRAHAND_DIR) -f Makefile.switch2 clean

-include $(wildcard $(OUT)/*.d)
