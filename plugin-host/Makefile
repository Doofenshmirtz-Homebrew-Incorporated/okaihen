# SPDX-License-Identifier: GPL-2.0-only
# Builds kaiHEN's single-resident .nro plugin host: build/plugin-host.nso
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
include $(LIBOUNCE)/switch2_cpu.mk

PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
OUT := build
SOURCES := source/main.cpp source/host_api.cpp source/ipc_mux.cpp \
           source/nro_loader.cpp source/crash_guard.cpp
OBJECTS := $(patsubst source/%.cpp,$(OUT)/%.o,$(SOURCES)) $(OUT)/sd_writer.o \
           $(OUT)/config.o $(OUT)/config_file.o

ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CXXFLAGS := $(ARCH) -std=gnu++20 -O2 -Wall -Wextra -Werror \
    -Wno-missing-field-initializers -fno-exceptions -fno-rtti \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -I$(LIBOUNCE)/include -I../libkaihen/include -Isource
LDFLAGS := $(ARCH) -specs=$(OUT)/switch.specs -Wl,--gc-sections \
    -Wl,-Map,$(OUT)/plugin-host.map

all: $(OUT)/plugin-host.nso

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /lib\(nx\|ounce\)/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/%.o: source/%.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/sd_writer.o: ../common/sd_writer.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

# HEN's reader of /kaihen/config/kaihen.ini, for [log].
$(OUT)/config.o $(OUT)/config_file.o: $(OUT)/%.o: ../hen/source/%.cpp | $(OUT)
	$(PREFIX)g++ $(CXXFLAGS) -c $< -o $@

$(OUT)/plugin-host.elf: $(OBJECTS) $(OUT)/switch.specs ../libkaihen/build/libkaihen_plugin.a $(LIBOUNCE)/lib/libounce_core.a
	$(PREFIX)g++ $(LDFLAGS) $(OBJECTS) \
	    -L../libkaihen/build -lkaihen_plugin \
	    -L$(LIBOUNCE)/lib -lounce_core -o $@

$(OUT)/plugin-host.nso: $(OUT)/plugin-host.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

test: | $(OUT)
	$(CXX) -std=gnu++20 -O2 -Wall -Wextra -Werror -Wno-missing-field-initializers \
	    -pthread -fsanitize=address,undefined -I../libkaihen/include -Isource \
	    source/ipc_mux.cpp source/crash_guard.cpp tests/plugin_host_test.cpp \
	    -o $(OUT)/plugin_host_test
	./$(OUT)/plugin_host_test

clean:
	rm -rf $(OUT)

-include $(OBJECTS:.o=.d)
.PHONY: all test clean
