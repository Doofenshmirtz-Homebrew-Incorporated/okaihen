// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <optional>
#include <switch.h>
#include "../../common/game_arm.h"
#include "../../libkaihen/include/kaihen/protocol.h"
#include "../../common/domain_mount.hpp"
#include "../../common/package.hpp"
#include "../../common/loader_gate.hpp"
#include "game_trace.hpp"
#include "donor_build.hpp"

using GameMemory = ounce::RetainedMemory<ounce::MemoryWriter::RoProcess>;
using GameGate = ounce::LoaderGate<ounce::MemoryWriter::RoProcess>;
using GamePackage = ounce::NativePackage<ounce::MemoryWriter::RoProcess>;
using GameMount = ounce::DomainMount<ounce::MemoryWriter::RoProcess>;

class GameArm {
  public:
    ~GameArm();

    Result configure(const HenGameConfig& config);
    Result adoptHandles0(const Handle handles[8]);
    Result adoptHandles1(const Handle handles[7]);
    /// False when pm:dmnt reports that the process no longer exists. Before
    /// HEN has the pm:dmnt session, every process counts as existing.
    bool processExists(u64 process_id);
    Result adoptLoaderRoot(Handle root);
    /// The Loader root that the bootstrap gave HEN, or INVALID_HANDLE before
    /// AdoptLoaderRoot. It stays GameArm's: a caller borrows it. Programs get
    /// clones (homebrew command 23), never the root itself. Every clone shares
    /// the system Loader's object, so a client's SetCurrentProcess on any of
    /// them would rebind it; libounce does not send it on the override.
    Handle loaderRoot() const { return loader_root_; }
    /// The FS process handle retained from the bootstrap's game-arm handles.
    /// HEN lends it only to the named theme plugin.
    Handle borrowFilesystemProcess() const { return filesystem_process_; }
    Result start(Handle filesystem_root, Handle bootstrap_process);
    Result setNextPackage(const HenNextPackage& next_package);
    void clearNextPackage();
    void armNextLaunch();
    /// [hbloader] override_key of kaiHEN's configuration: the HidNpadButton
    /// that, held at a game's launch, opens hbmenu (or suppresses it when
    /// @p inverted is true, matching Atmosphère's '!' prefix).
    void setOverrideButton(u64 button, bool inverted = false) {
        override_button_ = button;
        override_inverted_ = inverted;
    }
    /// Controls whether inverted override (!KEY) may auto-park Loader on HOME.
    /// HenServer clears this while boot plugins, reloads, donor launches or
    /// plugin actions need the Loader gate.
    void setInvertedArmAllowed(bool allowed) { inverted_arm_allowed_ = allowed; }
    /// Monotonic counter incremented each time an armed application exits.
    u32 completedExitCount() const { return completed_exits_; }
    /// The FS-owned table is published only after the built-in resident and
    /// its CodeFS hooks are installed. Zero means LayeredFS is not active.
    Result setLayeredFsBindingTable(u64 address);
    bool canInstallLayeredFs() const;
    Handle filesystemProcessHandle() const;
    u64 filesystemDomainTable() const;
    const ounce::RetainedMemoryConfig& memoryChannel() const;
    /// Gives a new HEN copies of everything the bootstrap gave this one, and
    /// starts its game arming.
    Result handOver(Service* hen) const;
    /// True when the Loader gate is free for PluginLauncher: game arming has
    /// not parked it, and is not recovering it or following a launch. That
    /// includes the time that hbmenu or a game runs.
    bool gateIsFree() const;
    /// Closes the package that the running program was started from, before
    /// a HEN reload. False while Loader still has it open.
    bool releasePackage();
    /// True while game arming holds Loader's requests. A launch that waits
    /// for Loader then keeps PM from answering, so the main loop, which has
    /// to let Loader go on, must not ask PM anything.
    bool holdsLoader() const;
    /// What PluginLauncher borrows to launch a plugin as HEN launches games.
    const ounce::LoaderGateConfig& gateConfig() const { return gate_config_; }
    const ounce::DomainMountConfig& mountConfig() const { return mount_config_; }
    Handle readerSession() const { return reader_session_; }
    /// Takes a session with a new RO, before game arming has used the old.
    Result replaceReaderSession(Handle session);
    bool started() const { return started_; }
    void step();
    HenGameStatus status() const;

  private:
    enum class InputChoice {
        Unknown,
        Released,
        Pressed,
    };

    enum class State {
        Inactive,
        OpenPackage,
        WaitForInput,
        ParkGate,
        WaitRequest,
        WaitProcess,
        CapturePolicy,
        BuildDonor,
        WaitExit,
        RecoveringGate,
        Fault,
    };

    Result openPackage();
    Result waitForInput();
    bool applicationRunning() const;
    bool overrideButtonHeld() const;
    Result parkGate();
    Result receiveGameMount();
    Result waitForProcess();
    Result capturePolicy();
    void cacheBoostedPolicy();
    Result buildDonor();
    void endDonorBuild();
    Result pollProcessExit();
    Result pollSwitch1Refusal();
    void endLaunch();
    void resetAfterFault();
    Result recoverFault();
    Result publishCodeFsDonor(u64 object);
    Result publishHomebrewProgram(u64 program_id);
    Result restoreGate(Result result, State on_success = State::WaitProcess);
    void resumeAfterRestore(State target);
    Result inspectGameRequest(const u8 request[ounce::LoaderRequestSize], bool& game_mount,
                              u64& title, u8& storage, u8& attributes) const;
    Result initializeInput();
    InputChoice sampleOverrideButton();
    void reapplyInputSettings();
    void fault(Result result);

    HenGameConfig configuration_ = {};
    ounce::RetainedMemoryConfig memory_config_ = {};
    ounce::LoaderGateConfig gate_config_ = {};
    ounce::DomainMountConfig mount_config_ = {};
    Handle monitor_ = INVALID_HANDLE;
    Handle reader_session_ = INVALID_HANDLE;
    Handle filesystem_process_ = INVALID_HANDLE;
    Handle filesystem_notifier_ = INVALID_HANDLE;
    Handle filesystem_root_ = INVALID_HANDLE;
    Handle loader_root_ = INVALID_HANDLE;
    u64 layeredfs_binding_table_ = 0;
    u64 published_donor_object_ = 0;
    u64 published_homebrew_program_ = 0;
    ounce::DomainMountConfig current_mount_ = {};
    std::optional<GameMemory> memory_;
    std::optional<GamePackage> policy_package_;
    std::optional<GamePackage> package_;
    std::optional<GameGate> gate_;
    std::optional<GameMount> mount_;
    ounce::DomainEntry first_ = {};
    ounce::DomainEntry code_ = {};
    ounce::DomainEntry before_step_[ounce::MaxDomainEntries] = {};
    u32 before_step_count_ = 0;
    alignas(16) u8 request_[ounce::LoaderRequestSize] = {};
    bool step_started_ = false;
    HenGameStatus status_ = {};
    GameTrace trace_ = {};
    State state_ = State::Inactive;
    bool first_closed_ = false;
    u64 second_mount_deadline_ = 0;
    bool input_ready_ = false;
    u64 override_button_ = HidNpadButton_R;
    bool override_inverted_ = false;
    bool inverted_arm_allowed_ = false;
    u32 completed_exits_ = 0;
    /// When the pad settings may be applied again (reapplyInputSettings).
    u64 input_reapply_tick_ = 0;
    bool input_reapplied_logged_ = false;
    u64 active_title_ = 0;
    u8 active_storage_ = 0;
    u8 active_attributes_ = 0;
    bool boost_policy_pending_ = false;
    bool configured_ = false;
    bool bootstrap_restore_pending_ = false;
    bool allow_bridge_process_ = false;
    bool handles0_ = false;
    bool handles1_ = false;
    bool started_ = false;
    bool policy_ready_ = false;
    bool capture_pending_ = false;
    /// This Switch 1 launch opened no donor, so its running process is to
    /// build the shared default donor.
    bool donor_build_pending_ = false;
    /// A default donor build has started in this HEN session; there is never
    /// a second one.
    bool donor_build_tried_ = false;
    std::optional<Switch1DonorBuild> donor_build_;
    /// When an armed Switch 1 launch was first seen without its code mount.
    u64 code_closed_tick_ = 0;
    /// When pollSwitch1Refusal next looks for that code mount.
    u64 refusal_next_tick_ = 0;
    u64 wait_process_tick_ = 0;
    u64 wait_request_tick_ = 0;
    u32 capture_attempts_ = 0;
    u64 capture_next_tick_ = 0;
    Result recovery_primary_result_ = 0;
    State recovery_target_ = State::Fault;
    Result last_restore_result_ = 0;
    u32 gate_failure_step_ = 0;
    bool next_package_set_ = false;
    u32 next_package_min_sysres_ = 0;
    char next_package_path_[HEN_NEXT_PACKAGE_PATH_SIZE] = {};
    bool auto_arm_pending_ = false;
    bool auto_armed_ = false;
};
