#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Host tests of HEN's code that does not need the console.
set -eu
cd "$(dirname "$0")"
nx=${LIBOUNCE:-../../../../api_reimplement/libounce-nx/nx}
mkdir -p build/tests
cxx=${CXX:-g++}
# libnx's HIPC parser reads unaligned fields, as allowed on AArch64. Keep the
# other ASan/UBSan checks.
flags="-std=gnu++20 -Wall -Wextra -Werror -Wno-missing-field-initializers -fsanitize=address,undefined -fno-sanitize=alignment -D__SWITCH__ -D__SWITCH2__ -DLIBNX_HOST_TEST_TLS"
$cxx $flags -I"$nx/include" -I../libkaihen/include tests/mount_request_test.cpp -o build/tests/mount_request
build/tests/mount_request
$cxx $flags -I"$nx/include" -I../libkaihen/include tests/sm_request_test.cpp -o build/tests/sm_request
build/tests/sm_request
$cxx $flags -I"$nx/include" tests/game_title_test.cpp -o build/tests/game_title
build/tests/game_title
$cxx $flags -I"$nx/include" tests/donor_layout_test.cpp -o build/tests/donor_layout
build/tests/donor_layout
$cxx $flags -I"$nx/include" source/config.cpp tests/config_test.cpp -o build/tests/config
build/tests/config
$cxx $flags -I"$nx/include" tests/plugin_image_test.cpp -o build/tests/plugin_image
build/tests/plugin_image
$cxx $flags -I"$nx/include" tests/plugin_boot_guard_test.cpp -o build/tests/plugin_boot_guard
build/tests/plugin_boot_guard
${CC:-gcc} -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -c ../common/erpt_decode.c -o build/tests/erpt_decode.o
$cxx $flags build/tests/erpt_decode.o tests/erpt_decode_test.cpp -o build/tests/erpt_decode
build/tests/erpt_decode
${CC:-gcc} -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -DKAIHEN_HOST_TEST -c ../common/nvgem_cd.c -o build/tests/nvgem_cd.o
$cxx $flags -DKAIHEN_HOST_TEST build/tests/nvgem_cd.o tests/nvgem_cd_test.cpp -o build/tests/nvgem_cd
build/tests/nvgem_cd
$cxx $flags -I"$nx/include" tests/exefs_package_test.cpp -o build/tests/exefs_package
build/tests/exefs_package
$cxx $flags -I"$nx/include" -I../libkaihen/include tests/policy_meta_test.cpp -o build/tests/policy_meta
build/tests/policy_meta
$cxx $flags tests/srepo_relay_test.cpp -o build/tests/srepo_relay
build/tests/srepo_relay
python3 ../tools/check_invariants.py --sm-root ../hen --sm-root ../ro --sm-root ../libkaihen --sm-root ../programs
