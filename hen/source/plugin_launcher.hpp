// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <switch.h>
#include <kaihen/protocol.h>
#include "game_arm.hpp"
#include "sm_proxy.hpp"
#include "../../common/policy_package.hpp"

/// Starts, stops and restarts one plugin at a time, after startup.
///
/// It starts a plugin as the bootstrap does: it writes the plugin's package,
/// has PM launch HEN's own program, exchanges that program's code mount for
/// the package through the Loader gate, and hands the process its services
/// over mig:usr.
///
/// An action runs on a thread of its own. HEN's main loop goes on answering
/// requests meanwhile, which matters: RO has one thread, and a request to RO
/// can make it wait for HEN while this thread waits for RO. The main loop
/// does not step game arming or LayeredFS while ownsGate(), since they use
/// the same gate and memory channel, and does not call PM then: PM can be
/// waiting for Loader, and Loader for this thread.
class PluginLauncher {
  public:
    /// The multi-core system program (bsdsocket: System Pool, cores 0..7,
    /// SVC 0x50/0x51) used by plugins that opt into "multicore": true.
    static constexpr u64 MulticoreProgramId = 0x0400000000000012ull;

    struct Request {
        HenPluginName name;
        HenPluginAction action;
        /// The running process to stop, or zero.
        u64 old_process;
        /// An earlier action asked it to exit already.
        bool old_closing;
        /// Its control session, or INVALID_HANDLE. Given back in Outcome
        /// when the process was not stopped, unless an exit request that
        /// the plugin has not answered still uses it.
        Handle old_control;
        /// True when LayeredFS's FS handoff broker hook is installed.
        bool handoff_ready;
        /// True when LayeredFS is Ready.
        bool serves_creport;
        bool creport_setting;
    };

    struct Outcome {
        Request request;
        Result result;
        bool stopped;    ///< The old process is gone.
        /// The old process was asked to exit, or is being ended. When
        /// neither this nor stopped is set, it runs as before.
        bool closing;
        bool ready;      ///< The new process signaled its ready event.
        u64 new_process; ///< Zero when none was started.
        /// The new process's control session, or INVALID_HANDLE. The caller owns it.
        Handle new_control;
    };

    static bool startsPlugin(u32 action) {
        return action != HenPluginAction_Stop && action != HenPluginAction_ForceStop;
    }

    PluginLauncher(GameArm& game, SmProxy& sm_proxy) : game_(game), sm_proxy_(sm_proxy) {}
    ~PluginLauncher();
    PluginLauncher(const PluginLauncher&) = delete;
    PluginLauncher& operator=(const PluginLauncher&) = delete;

    /// HEN's FS root and FS's SM session. HEN keeps both.
    void setFilesystemRoot(Handle root) { fs_root_ = root; }
    void setServiceManager(Handle session) { sm_session_ = session; }

    struct DonorOutcome {
        u64 program_id;
        u64 process_id;
        Result result;
    };

    /// An action on a .nro plugin inside plugin-host.
    struct HostedAction {
        HenPluginActionRequest request;
        u64 host_process;
        /// plugin-host's control session. The thread has it to itself: a
        /// second request on it would wait for the first one's answer.
        Handle host_control;
        Result result;
    };

    /// Starts the thread. On failure the request's handles stay the caller's.
    Result begin(const Request& request);
    /// Starts an arbitrary BuiltInSystem donor program on the launcher thread.
    Result beginDonor(u64 program_id, const char* executable_path);
    /// Has plugin-host load, unload or reload a plugin. The plugin's own code
    /// runs meanwhile and can call HEN, so HEN's main loop must not wait for
    /// it. On failure host_control stays the caller's.
    Result beginHosted(const HenPluginActionRequest& request, u64 host_process,
                       Handle host_control);
    bool busy() const { return busy_; }
    /// The action that plugin-host is running, or null.
    const HostedAction* hostedAction() const {
        return busy_ && mode_ == Mode::Hosted ? &hosted_action_ : nullptr;
    }
    /// True while an action needs the Loader gate and FS's memory to itself.
    /// Stopping does not, and must not pause game arming: PM can be waiting
    /// for a game launch that game arming has to finish first.
    bool ownsGate() const {
        return busy_ && (mode_ == Mode::Donor ||
                         (mode_ == Mode::Plugin && startsPlugin(outcome_.request.action)));
    }
    /// True once the thread has finished; ends the action and returns it.
    bool takeOutcome(Outcome* out);
    /// True once a donor launch thread has finished; ends it and returns it.
    bool takeDonorOutcome(DonorOutcome* out);
    /// True once a hosted action's thread has finished; ends it and returns
    /// it. The caller owns host_control again.
    bool takeHostedAction(HostedAction* out);
    /// A HEN reload runs the functions below on a thread of its own while no
    /// action runs.

    /// A plugin for stopPlugins.
    struct RunningPlugin {
        u64 process;
        Handle control; ///< Borrowed, or INVALID_HANDLE.
        bool closing;   ///< It was asked to exit already.
    };
    /// Gives a new HEN what it needs, on its mig:usr session.
    using HandOverHen = Result (*)(void* context, Service* hen);

    /// Starts the HEN at /kaihen/bin/hen/main beside this one and runs
    /// hand_over with it. On success *out_session is the caller's. On failure
    /// the new process is gone.
    Result startHen(HandOverHen hand_over, void* context, u64* out_process,
                    Handle* out_session);
    /// Starts the RO at /kaihen/bin/ro/main beside the running one, whose
    /// program it runs as. On failure the new process is gone.
    Result startRo(u64 program_id, u64* out_process);
    /// Starts any BuiltInSystem program_id with @p executable_path packaged
    /// into @p package_path under that program's signed ACID.
    Result startSystemDonor(u64 program_id, const char* executable_path,
                            const char* package_path, u64* out_process);
    /// Asks the plugins to exit, waits 5 seconds, and ends those that are
    /// left, as well as every other process of HEN's program between
    /// own_process and new_process: a plugin starts after its HEN.
    Result stopPlugins(const RunningPlugin* plugins, u32 count, u64 own_process,
                       u64 new_process);
    bool processExists(u64 process) const;
    /// Ends a process and waits until it is gone.
    Result endProcess(u64 process);
    /// Gives Loader its session back.
    void restoreGate(GameGate& gate);

    HenPluginStage stage() const { return stage_.load(std::memory_order_relaxed); }

  private:
    /// What the thread runs, and so which outcome it leaves.
    enum class Mode { Plugin, Donor, Hosted };

    struct LaunchCall;
    struct HandoffCall;
    struct ExitRequestCall;

    static void threadMain(void* argument);
    static void donorThreadMain(void* argument);
    static void hostedThreadMain(void* argument);
    Result startAction(Mode mode, ThreadFunc entry);
    bool takeFinished(Mode mode);
    static void launchMain(void* argument);
    static void handoffMain(void* argument);
    static void exitRequestMain(void* argument);

    void mark(HenPluginStage stage) { stage_.store(stage, std::memory_order_relaxed); }
    Result run();
    Result openProcessManager();
    Result checkExecutable(const char* path);
    Result preparePackage();
    bool replacesCreport();
    Result writePackage(u64 target_program, SignedPolicy& target_policy);
    Result stopOldProcess();
    Result waitForExit(bool* out_refused);
    Result sendExitRequest(u64 process, Handle control, bool takes_control);
    ExitRequestCall** findExitRequest(u64 process);
    void releaseExitRequest(ExitRequestCall** link, Handle* out_control);
    Result startNewProcess();
    Result startNewProcessOn(bool multicore, bool* out_retry);
    Result startProcess(u64 process);
    Result launchProcess(u64 program_id, bool signal_crash, u64* out_process);
    Result parkAndLaunch(GameMemory& memory, GameMount& mount, LaunchCall& call,
                         bool* out_launched);
    Result exchangeCodeMount(GameGate& gate, GameMount& mount, const LaunchCall& call);
    Result startThreadAndHandOff(HandoffCall** call, u64 process);
    static Result adoptPlugin(HandoffCall& call);
    static Result adoptHen(HandoffCall& call);
    Result handOff(u64 process, Handle broker_client, bool* out_adopted);
    bool abandonHandOff(HandoffCall& call, u64 process);
    Result terminate(u64 process);

    GameArm& game_;
    SmProxy& sm_proxy_;
    Handle fs_root_ = INVALID_HANDLE;
    Handle sm_session_ = INVALID_HANDLE;
    u64 program_id_ = 0;
    bool busy_ = false;
    Mode mode_ = Mode::Plugin;
    Thread thread_ = {};
    std::atomic<bool> finished_{false};
    /// Exit requests without an answer yet. Only the action's thread uses it.
    ExitRequestCall* exit_requests_ = nullptr;
    std::atomic<HenPluginStage> stage_{HenPluginStage_None};
    Outcome outcome_ = {};
    DonorOutcome donor_outcome_ = {};
    HostedAction hosted_action_ = {};
    char donor_executable_path_[128] = {};
    // Too large for the thread's stack.
    SignedPolicy policy_ = {};
    SignedPolicy multicore_policy_ = {};
    char executable_path_[FS_MAX_PATH] = {};
    char package_path_[FS_MAX_PATH] = {};
    char package_name_[FS_MAX_PATH] = {};
    ounce::DomainEntry before_[ounce::MaxDomainEntries] = {};
    ounce::DomainEntry after_[ounce::MaxDomainEntries] = {};
};
