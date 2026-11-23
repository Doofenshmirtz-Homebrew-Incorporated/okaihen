// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>

class SmProxy;

/// Records whether the display services needed by a HEN-owned toast overlay
/// resolve through HEN's SM session. The result is written to
/// /kaihen/display-probe.txt so it can be read from the SD card without a
/// console session. This is a probe, not an overlay.
Result probeDisplayServices(SmProxy& sm, Handle fs_root);
