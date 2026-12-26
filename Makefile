# SPDX-License-Identifier: GPL-2.0-only
# Builds kaiHEN with the Switch 2 devkit:
#   ro/build/main                 RO
#   hen/build/main                HEN
#   bootstrap/build/bootstrap.bin the native bootstrap
#   attach/build/subsdk           the attach module that LayeredFS adds to games
#   creport/build/rtld            the rtld that LayeredFS adds to creport
#   overlay/build/main            the built-in VI2 global overlay & ovlloader daemon
#   libkaihen/build/            the homebrew API library the devkit ships
#   programs/hen-settings/hen-settings.nro  the settings screen
#   programs/system-dumper/system-dumper.nro  read-only BIS dumper
#
#   make test                the host tests, with the host's compiler
#   make                     with an installed devkit ($DEVKITPRO/libounce)
#   make LIBOUNCE=DIR     with a libounce build (a checkout's nx folder,
#                            after `make SWITCH2=1 lib/libounce_core.a` there)
# The Dockerfile runs this in the devkit's image.
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
export DEVKITPRO LIBOUNCE

COMPONENTS := libkaihen ro hen bootstrap attach creport plugin-host programs/echo-plugin programs/hen-settings programs/system-dumper

all: $(COMPONENTS)

$(COMPONENTS):
	$(MAKE) -C $@

# The others link libkaihen, so it comes first in a parallel build.
$(filter-out libkaihen,$(COMPONENTS)): libkaihen

# Serial: libkaihen's tests build the library that others link.
test:
	sh hen/test.sh
	sh ro/test.sh
	bash libkaihen/test.sh
	$(MAKE) -C plugin-host test
	$(MAKE) -C attach test
	$(MAKE) -C layeredfs test LIBOUNCE_NX=$(abspath $(LIBOUNCE)) \
	    A64_PREFIX=$(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-

clean:
	for component in $(COMPONENTS); do $(MAKE) -C $$component clean; done

.PHONY: all test clean $(COMPONENTS)
