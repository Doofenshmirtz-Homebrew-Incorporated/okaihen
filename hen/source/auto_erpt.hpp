// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <switch.h>
#include "sm_proxy.hpp"

/// Off-main-thread read-only ERPT crash watcher. Queries erpt:r via HEN's
/// FS SM proxy on startup (establishing baseline / capturing latest crash) and
/// whenever a game exits, writing decoded summaries to
/// /kaihen/logs/last_crash.txt. Never mutates or deletes NAND ERPT reports.
class AutoErpt {
  public:
    explicit AutoErpt(SmProxy& sm_proxy) : sm_proxy_(sm_proxy) {}
    ~AutoErpt();
    AutoErpt(const AutoErpt&) = delete;
    AutoErpt& operator=(const AutoErpt&) = delete;

    void setFilesystemRoot(Handle fs_root) { fs_root_ = fs_root; }
    void setReady() { ready_ = true; }

    /// Schedules a non-blocking scan on a worker thread. Safe to call from
    /// HEN's main loop; coalesces if a scan is already running.
    void triggerCheck();

    /// Reaps a completed worker thread. Call periodically from main loop.
    void step();

    /// Waits for any in-flight scan to finish before HEN exits on reload.
    void stop();

  private:
    static void threadMain(void* arg);
    void runOnce();

    SmProxy& sm_proxy_;
    Handle fs_root_ = INVALID_HANDLE;
    bool ready_ = false;
    bool baseline_captured_ = false;
    bool has_last_id_ = false;
    u8 last_id_[20] = {};
    u64 last_timestamp_ = 0;

    bool busy_ = false;
    bool pending_recheck_ = false;
    std::atomic<bool> finished_{false};
    Thread thread_ = {};
};
