// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include "codefs_identity.hpp"
#include "codefs_package.hpp"
#include "codefs_scan.hpp"
#include "sd_tree_scan.hpp"

namespace LayeredFs {

constexpr size_t CodeFsMaxFiles = 64;
constexpr size_t CodeFsModPathCapacity = 128;
constexpr size_t CodeFsMaxPatches = 64;
/// Horizon's Loader scans subsdk0..subsdk9 (10 slots total).
constexpr size_t CodeFsMaxExtraModules = 10;
/// Plugin-registered game module folders (HenHomebrewCommand_AddGameModules).
constexpr size_t CodeFsMaxModuleFolders = 4;
constexpr size_t CodeFsModuleFolderCapacity = 64;
constexpr size_t CodeFsModulePathCapacity = 192;
constexpr size_t CodeFsTextCapacity = 512;

/// Folders on SD whose core.nso and plugins/ games get, published by HEN
/// through CodeFsBindingTable::module_folders.
struct CodeFsModuleFolders {
    uint32_t sequence; ///< Odd while HEN writes the rest.
    uint32_t count;
    char paths[CodeFsMaxModuleFolders][CodeFsModuleFolderCapacity];
};

/// Bitmask of auto-injected LayeredFS module groups and per-game flags.
enum CodeFsModuleFlags : uint32_t {
    CodeFsModule_None             = 0,
    CodeFsModule_Attach           = 1u << 0, ///< /kaihen/bin/attach/subsdk (64-bit 01/04 titles)
    CodeFsModule_LibInject        = 1u << 1, ///< /kaihen/mangohud/subsdk9 (64-bit 01/04 titles)
    CodeFsModule_DropIn           = 1u << 2, ///< /kaihen/modules/*.nso (64-bit 01/04 titles)
    CodeFsModule_DisableLayeredFs = 1u << 3, ///< [game.<id>] layeredfs = 0: skip exefs/exefs.nsp/IPS mods
    CodeFsModule_Creport          = 1u << 4, ///< /kaihen/bin/creport/rtld (the system's creport only)
};

struct CodeFsPatchFile {
    char path[SdTreePathCapacity];
    uint64_t size;
};

/// One title's ExeFS view and what it was built from. loose_path is the
/// title's exefs folder and package_path its exefs.nsp beside it.
struct CodeFsMountWorkspace {
    CodeFsDirectoryEntry directory_entry;
    CodeFsScannedFile native_files[CodeFsMaxFiles];
    /// The exefs folder's files; a .stub file's name is cut to the name it
    /// hides.
    CodeFsScannedFile loose_files[CodeFsMaxFiles];
    CodeFsPackageFile package_files[CodeFsMaxFiles];
    CodeFsFileSpec native_specs[CodeFsMaxFiles];
    CodeFsFileSpec loose_specs[CodeFsMaxFiles];
    CodeFsFileSpec package_specs[CodeFsMaxFiles];
    const char* stub_names[CodeFsMaxFiles];
    CodeFsViewEntry view[CodeFsMaxFiles];
    CodeFsPatchFile patches[CodeFsMaxPatches];
    char loose_path[CodeFsModPathCapacity];
    /// For an R launch of a Switch 1 game (prepareCodeFsHomebrewMount): the
    /// SD file served as the game's rtld. Empty for a mod view.
    char rtld_path[CodeFsModPathCapacity];
    /// The SD paths of auto-injected modules (attach, plugin folders, libinject, /kaihen/modules/*.nso).
    char module_paths[CodeFsMaxExtraModules][CodeFsModulePathCapacity];
    uint64_t module_sizes[CodeFsMaxExtraModules];
    /// The mount's own copy of the binding table's module folders.
    CodeFsModuleFolders module_folders;
    /// Scratch buffer for reading a folder's exceptions.txt.
    char text[CodeFsTextCapacity];
    /// Scratch list for scanning /kaihen/modules without consuming worker stack.
    CodeFsScannedFile dropin_files[CodeFsMaxExtraModules];
    char package_path[CodeFsModPathCapacity];
    char patch_scan_path[SdTreePathCapacity];
    size_t module_count;
    size_t loose_count;
    size_t package_count;
    bool has_package;
    size_t patch_count;
    size_t native_count;
    size_t view_count;
    uint64_t program_id;
};

enum class CodeFsMountStatus {
    Ready,
    NativeOnly,
    InvalidInput,
};

struct CodeFsMountResult {
    CodeFsMountStatus status;
    CodeFsIdentityStatus identity_status;
    CodeFsScanResult scan;
    CodeFsViewResult view_result;
};

/// kaiHEN's attach module on the SD card, as the release installs it.
inline constexpr char AttachModulePath[] = "/kaihen/bin/attach/subsdk";
static_assert(sizeof(AttachModulePath) <= CodeFsModPathCapacity);
/// libinject subsdk host on the SD card (primary + legacy mangohud fallback).
inline constexpr char LibInjectModulePath[] = "/kaihen/libinject/subsdk9";
inline constexpr char LibInjectLegacyPath[] = "/kaihen/mangohud/subsdk9";
static_assert(sizeof(LibInjectModulePath) <= CodeFsModPathCapacity);
static_assert(sizeof(LibInjectLegacyPath) <= CodeFsModPathCapacity);
/// Drop-in global exlaunch NSO modules directory on the SD card.
inline constexpr char DropInModulesDir[] = "/kaihen/modules";
static_assert(sizeof(DropInModulesDir) <= CodeFsModPathCapacity);

/// creport's program ID. The system starts creport when a program crashes.
inline constexpr uint64_t CreportProgramId = 0x0400000000000036;
/// kaiHEN's creport on the SD card, as the release installs it.
inline constexpr char CreportPath[] = "/kaihen/bin/creport/rtld";
static_assert(sizeof(CreportPath) <= CodeFsModPathCapacity);
/// A file that HEN adds to a creport donor's package. The donor runs under
/// creport's program ID, but with its own code: it never gets CreportPath.
inline constexpr char DonorMarkerName[] = "kaihen.donor";

/// Prepare an ExeFS view for one *already qualified native* CodeFS object.
/// This function does not install a hook or publish the workspace to readers.
/// The caller owns its FS-heap allocation and must retain it for the object's
/// full lifetime. It must call the unhooked FS methods to avoid recursion.
/// @p module_flags is a bitmask of CodeFsModuleFlags (passing bool true sets
/// CodeFsModule_Attach for compatibility). With CodeFsModule_Creport, creport's
/// view gets kaiHEN's creport as its rtld, unless a mod brings its own.
CodeFsMountResult prepareCodeFsMount(void* native_filesystem,
                                     void* sd_filesystem,
                                     uint64_t requested_program_id,
                                     const CodeFsFileMethods& file_methods,
                                     const CodeFsDirectoryMethods& directory_methods,
                                     CodeFsMountWorkspace* workspace,
                                     uint32_t module_flags = CodeFsModule_None,
                                     const CodeFsModuleFolders* folders = nullptr);

/// nx-hbloader on the SD card, as the release installs it.
inline constexpr char HomebrewLoaderPath[] = "/kaihen/bin/game/main";

/// Prepares the view of an R launch of a Switch 1 game: the native ExeFS
/// with nx-hbloader as its rtld, without the game's mods. rtld runs first in
/// the new process, so the game starts in nx-hbloader, while Loader still
/// creates the process from the game's own signed main.npdm. A 32-bit game,
/// which cannot run nx-hbloader, or a missing nx-hbloader leaves the native
/// CodeFS (NativeOnly), and the game starts normally.
CodeFsMountResult prepareCodeFsHomebrewMount(
    void* native_filesystem, void* sd_filesystem,
    uint64_t requested_program_id, const CodeFsFileMethods& file_methods,
    const CodeFsDirectoryMethods& directory_methods,
    CodeFsMountWorkspace* workspace);

} // namespace LayeredFs
