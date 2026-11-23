// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>

/// HEN's own settings, persisted on the SD card at /kaihen/hen-settings.json.
/// HEN owns the file; homebrew reads and writes the values through the
/// homebrew protocol so there is one writer and one schema.
class HenSettings {
  public:
    /// Reads the file through HEN's FS root. A missing file keeps the
    /// defaults and writes them back. Other errors keep the defaults.
    Result load(Handle fs_root);

    /// Writes the current values. The caller owns fs_root.
    Result save(Handle fs_root) const;

    bool notifications() const { return notifications_; }
    void setNotifications(bool value) { notifications_ = value; }

  private:
    bool notifications_ = true;
};
