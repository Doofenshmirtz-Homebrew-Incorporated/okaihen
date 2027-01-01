// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>
#include "../../common/control.h"
#include "game_arm.hpp"
#include "settings.hpp"
#include "sm_proxy.hpp"
#include "layeredfs_controller.hpp"
#include "plugin_launcher.hpp"
#include "hen_reloader.hpp"
#include "ro_reloader.hpp"
#include "config.hpp"
#include "auto_erpt.hpp"
#include "../../common/plugin_host_protocol.h"
#include "../../libkaihen/source/cmif_server.hpp"

/// HEN's IPC server. It serves the mig:usr control port, on which the
/// bootstrap hands HEN its handles and configuration, and the homebrew
/// sessions that it creates for processes that RO initialized. Between
/// requests its loop advances LayeredFS (LayeredFsController) and game
/// arming.
class HenServer {
  public:
    HenServer();
    ~HenServer();
    HenServer(const HenServer&) = delete;
    HenServer& operator=(const HenServer&) = delete;

    /// Registers mig:usr.
    Result initialize();

    /// Serves requests until a kernel call fails, or a new HEN takes over.
    Result run();
    /// True when run() returned because a new HEN takes over. The process
    /// must then end without destroying this object.
    bool replaced() const { return exit_requested_; }

  private:
    static constexpr u32 MaxSessions = 16;
    /// The most handles a request can copy (HIPC's limit).
    static constexpr u32 MaxCopyHandles = 15;

    enum class SessionKind {
        Control,  ///< A session on mig:usr.
        Homebrew, ///< A session from CreateHomebrewSession.
    };

    struct SessionRef {
        SessionKind kind;
        u32 index;
    };

    /// The sessions that the loop waits on, and the ports before them while
    /// HEN has them.
    struct WaitList {
        Handle handles[2 + 2 * MaxSessions];
        SessionRef sessions[2 + 2 * MaxSessions]; ///< sessions[i] for handles[i], except the ports.
        s32 count;
        s32 port_index; ///< -1 once the port is released.
        s32 applet_port_index; ///< -1 until khen:usr is registered.
    };

    /// A request, copied out of the message buffer. Commands that make IPC
    /// calls of their own overwrite the buffer.
    struct ReceivedRequest {
        bool accepted;   ///< A valid CMIF request with inline data and copied handles only.
        u32 type;        ///< CmifCommandType
        u32 command_id;
        u32 num_copy_handles;
        Handle copy_handles[MaxCopyHandles];
        u8 data[ounce::MessageSize];
        size_t data_size;
    };

    /// What a command answers.
    struct CommandReply {
        Result result = MAKERESULT(Module_Libnx, LibnxError_BadInput);
        u8 data[sizeof(HenPluginName)] = {}; ///< The largest reply.
        size_t data_size = 0;
        /// A handle the reply copies to the client, or INVALID_HANDLE.
        Handle copy_handle = INVALID_HANDLE;
        /// The copied handle is a temporary of HEN's: close it once sent.
        bool close_copy_after_send = false;
        /// HEN keeps the handles that the request copied; otherwise they are closed.
        bool keeps_request_handles = false;

        template <typename T>
        void setData(const T& value) {
            static_assert(sizeof(T) <= sizeof(data));
            __builtin_memcpy(data, &value, sizeof(T));
            data_size = sizeof(T);
        }
    };

    struct PluginRecord {
        HenPluginName name = {};
        u64 process_id = 0;
        Handle control_session = INVALID_HANDLE;
    };

    /// A plugin's process, whether or not the plugin has a service. The ID
    /// is zero when findStartupPlugins could not tell which process it is.
    struct PluginProcess {
        HenPluginName name = {};
        u64 process_id = 0;
        /// It was asked to exit. Its service is no longer listed: a request
        /// to a plugin that is closing could block HEN. The control session
        /// is kept here until the process is gone, unless an exit request
        /// without an answer has it.
        bool closing = false;
        Handle closing_control = INVALID_HANDLE;
    };
    /// As many as the bootstrap records in plugin-status.txt (MaxStatusPlugins).
    static constexpr u32 MaxPluginProcesses = 2 * HEN_MAX_PLUGINS;

    // The loop
    void collectWaits(WaitList& waits) const;
    void stepBetweenRequests();
    void acceptSession(Handle port);
    Result serveSession(SessionRef session);
    Handle& sessionHandle(SessionRef session);
    void closeSession(SessionRef session);

    // Requests
    ReceivedRequest receiveRequest() const;
    CommandReply serveRequest(const ReceivedRequest& request, SessionRef session);
    void serveControlCommand(const ReceivedRequest& request, CommandReply& reply);
    void serveHomebrewCommand(const ReceivedRequest& request, u32 index, CommandReply& reply);

    // Control commands
    Result startGameArm(Handle bootstrap_process);
    Result createHomebrewSession(Handle copied_process, Handle* out_client);
    Result adoptFilesystemRoot(Handle copied_root);
    Result adoptServiceManager(Handle copied_session);
    Result adoptPlugin(const HenPluginRecord& plugin, Handle control_session);
    Result releaseControlPort();
    Result takeBootPlugins();

    // Homebrew commands
    Result getCurrentGameProcessHandle(Handle* out_process);
    Result getFilesystemProcess(Handle* out_process);
    Result openPlugin(const HenPluginName& name, Handle* out_session);
    void postOverlayToast(const char* title, const char* body, u32 style, u32 duration_ms);
    void syncOverlayNotificationSetting();
    void stepLaunchNotifications();
    void removePlugin(u32 index);
    Result addGameModules(const HenGameModuleFolder& folder, u32 session);
    void removeGameModules(u32 session);
    void publishGameModules();
    void publishApplication();
    void reapAppNotifies();
    static void appNotifyThread(void* argument);
    void removeExitedPlugins();

    // Plugin actions
    PluginRecord* findPluginHost();
    u32 pluginHostModuleCount();
    bool pluginHostModuleName(u32 index, HenPluginName* out);
    bool pluginHostModuleRunning(const HenPluginName& name, u64* out_pid);
    bool pluginHostHasNroFile(const char* name) const;
    Result beginHostedAction(const HenPluginActionRequest& request);
    void finishHostedAction(const PluginLauncher::HostedAction& action);
    void findStartupPlugins();
    Result readPluginStatus(char* text, u64* out_size);
    void addPluginProcess(const HenPluginName& name, u64 process_id);
    void removePluginProcess(const HenPluginName& name);
    PluginProcess* findPluginProcess(const HenPluginName& name);
    Result requestPluginAction(const HenPluginActionRequest& request);
    void stepPluginAction();
    void beginPluginAction();
    void finishPluginAction(const PluginLauncher::Outcome& outcome);
    HenPluginActionStatus pluginActionStatus() const;

    // HEN reloads, in the old HEN
    Result requestReload();
    Result requestReloadFromApplication(u32 index, Handle* out_client);
    bool withdrawReload();
    void closeReloadClient();
    void stepReload();
    Result beginReload();
    Result openOwnSession(Handle* out_client);
    /// PM may not answer while a plugin's launch or a reload holds Loader.
    bool launchesProcess() const {
        return launcher_.ownsGate() || reloader_.busy() || ro_reloader_.busy();
    }
    HenReloadStatus reloadStatus() const;
    HenLayeredFsStatus layeredFsStatus() const;
    HenApplicationLaunchStatus launchStatus() const;
    void writeReloadFile() const;
    void refreshPluginStatusFile() const;

    // HEN reloads, in the new HEN
    Result prepareTakeover(const HenReloadBegin& begin);
    Result adoptReloadClient(Handle session, Handle process);
    Result finishTakeover(const HenReloadFinish& finish);
    void stepTakeover();
    void beginRoReload();
    void stepRoReload();
    /// The old RO is gone and the new one does not answer.
    bool roLost() const {
        return reload_status_.phase == HenReloadPhase_Failed &&
            reload_status_.stage == HenReloadStage_ReplaceRo;
    }
    void continueTakeover();
    struct QueuedPlugin {
        HenPluginName name = {};
    };
    void findReloadPlugins();
    Result listReloadPlugins();
    u32 dropEndedPlugins(QueuedPlugin* out_names);
    void restartPlugins();
    void stepReloadPlugins();

    // Plugins that start at boot, when the bootstrap left them to HEN
    // (TakeBootPlugins). The reload's list and steps start them; their
    // outcomes go to /kaihen/plugin-status.txt, as the bootstrap writes it.
    void findBootPlugins();
    static void bootPluginMoveFailed(void* context, const char* name, Result rc);
    void recordBootPlugin(const char* name, const char* text, u32 stage, Result result);
    void recordBootPluginOutcome(const HenPluginName& name);
    void writeBootPluginStatus();
    Result requestDonorLaunch(const HenDonorLaunchRequest& request);
    void stepDonorLaunch();
    Result reloadConfig(HenConfigReloadResult* out);

    Handle port_ = INVALID_HANDLE;
    /// The khen:usr port for system programs (e.g. Setting) that cannot get
    /// a homebrew session through ldr:ro. Its sessions are served like
    /// homebrew sessions, without a process handle of their own.
    Handle applet_port_ = INVALID_HANDLE;
    Handle fs_root_ = INVALID_HANDLE;
    /// FS's SM session. Only the SM proxy uses it: programs get proxy
    /// sessions (GetServiceManager).
    Handle sm_session_ = INVALID_HANDLE;
    SmProxy sm_proxy_;
    HenSettings settings_;
    bool settings_ready_ = false;
    Handle sessions_[MaxSessions] = {};
    Handle homebrew_sessions_[MaxSessions] = {};
    Handle homebrew_processes_[MaxSessions] = {};
    PluginRecord plugins_[HEN_MAX_PLUGINS] = {};
    u32 plugin_count_ = 0;
    /// The folders whose modules games get, each until its homebrew session
    /// closes.
    struct GameModules {
        HenGameModuleFolder folder;
        u32 session; ///< Its index in homebrew_sessions_.
    };
    GameModules game_modules_[HEN_MAX_GAME_MODULE_FOLDERS] = {};
    u32 game_module_count_ = 0;
    /// The program ID that the plugins were last told (0 for the Home Menu),
    /// or PublishUnknown, which makes the next step tell every plugin.
    static constexpr u64 PublishUnknown = ~static_cast<u64>(0);
    u64 published_program_ = PublishUnknown;
    u64 application_next_poll_ = 0;
    struct AppNotifyCall;
    AppNotifyCall* abandoned_app_notifies_ = nullptr;
    HenStatus status_ = {};
    KaihenConfig config_ = {};
    GameArm game_ = {};
    /// Borrows game_ and sm_proxy_, so it is declared after them. The adopt
    /// commands also lend it fs_root_ and sm_session_.
    LayeredFsController layeredfs_;
    /// Borrows game_ and sm_proxy_ as well.
    PluginLauncher launcher_;
    PluginProcess processes_[MaxPluginProcesses] = {};
    u32 process_count_ = 0;
    bool startup_plugins_found_ = false;
    u32 startup_attempts_ = 0;
    u64 startup_next_attempt_ = 0;
    HenPluginActionRequest action_ = {};
    HenPluginActionStatus action_status_ = {};
    u64 action_deadline_ = 0;
    /// plugin-host's plugins when the hosted action began, for the list
    /// commands until it ends.
    HenPluginName hosted_modules_[PLUGIN_HOST_MAX_MODULES] = {};
    u32 hosted_module_count_ = 0;
    HenDonorLaunchRequest donor_request_ = {};
    HenDonorLaunchStatus donor_status_ = {};
    bool donor_waiting_ = false;
    u64 donor_deadline_ = 0;
    /// Borrows the members above it.
    HenReloader reloader_;
    RoReloader ro_reloader_;
    AutoErpt auto_erpt_;
    u32 last_erpt_game_exits_ = 0;
    u32 last_erpt_overlay_exits_ = 0;
    bool auto_erpt_boot_triggered_ = false;
    /// When to look for the report of a plugin that has exited, or zero.
    u64 erpt_check_at_ = 0;
    RoReloader::Outcome ro_outcome_ = {};
    HenReloadStatus reload_status_ = {};
    u64 reload_next_check_ = 0;
    bool exit_requested_ = false;
    /// The application that stays open during the reload, or zero. The old
    /// HEN also has the server end of its session with the new one, and the
    /// index of its session with this one. Once the application closes that
    /// session, the index is MaxSessions and its process handle, which the
    /// reloader's thread may still copy, is kept here.
    u64 reload_client_process_ = 0;
    Handle reload_client_session_ = INVALID_HANDLE;
    u32 reload_client_index_ = MaxSessions;
    Handle reload_client_handle_ = INVALID_HANDLE;
    /// What the status commands answer during a reload, whose thread changes
    /// LayeredFS's own.
    HenLayeredFsStatus reload_layeredfs_status_ = {};
    HenApplicationLaunchStatus reload_launch_status_ = {};
    /// The HEN that this one replaces, until it has exited.
    u64 old_hen_process_ = 0;
    bool takeover_finished_ = false;
    u64 takeover_deadline_ = 0;
    /// The old HEN left nothing in FS that its RO still has to undo.
    bool takeover_clean_ = false;
    /// The plugins to start after a reload or at boot, or null.
    QueuedPlugin* reload_plugins_ = nullptr;
    /// Why /kaihen/plugins could not be read, or zero.
    Result reload_list_result_ = 0;
    u32 reload_plugin_count_ = 0;
    u32 reload_plugin_next_ = 0;
    u32 reload_plugin_attempts_ = 0;
    bool reload_plugin_starting_ = false;
    /// reload_plugins_ holds the plugins that a failed reload stopped.
    bool restarting_plugins_ = false;
    /// The bootstrap left the boot plugins to HEN; they are listed once startup
    /// is over, and reload_plugins_ then holds them (boot_plugins_listed_).
    bool boot_plugins_taken_ = false;
    bool boot_plugins_listed_ = false;
    /// How long boot waits for LayeredFS before starting the plugins.
    u64 boot_layeredfs_deadline_ = 0;
    /// plugin-status.txt's text, built as the plugins are started.
    char* boot_status_ = nullptr;
    size_t boot_status_size_ = 0;
    bool boot_guard_armed_ = false;
    u64 boot_guard_clear_at_ = 0;
    u32 last_notified_launch_count_ = 0;
    bool layeredfs_notified_ = false;
    bool plugins_notified_ = false;
};
