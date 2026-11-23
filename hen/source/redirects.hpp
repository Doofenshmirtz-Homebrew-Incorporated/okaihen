// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <switch.h>

/// R-held launches of an installed title can substitute the title's CodeFS
/// with a packed ExeFS image on the SD card. The config is
/// /kaihen/redirects.cfg, one entry per line:
///   <16 hex title id> <absolute SD path of a PFS0 exefs image>
/// The redirect-manager homebrew writes the file; HEN only reads it. The
/// path names a genuine dumped ExeFS (main, main.npdm, rtld, sdk), so the
/// process keeps the installed title's own signed policy and entitlement.
class RedirectTable {
  public:
    /// Reads the config through HEN's FS root. A missing file clears the
    /// table; any other read error keeps the previous contents so a slow or
    /// flaky SD cannot change what the next launch runs. The caller may
    /// ignore the result: a failed load never faults an arm cycle.
    Result load(Handle fs_root);

    /// True when the title has an entry; path receives the "@Sdcard:" form
    /// that FS's OpenFileSystemWithId expects.
    bool lookup(u64 title, char* path, size_t capacity) const;

    u32 count() const { return count_; }

  private:
    static constexpr u32 MaxEntries = 8;
    struct Entry {
        u64 title;
        char path[FS_MAX_PATH - 16];
    };
    Entry entries_[MaxEntries] = {};
    u32 count_ = 0;
};
