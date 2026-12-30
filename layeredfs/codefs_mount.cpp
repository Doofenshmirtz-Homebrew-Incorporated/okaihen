// SPDX-License-Identifier: GPL-2.0-only
#include "codefs_mount.hpp"

#include "signed_policy.hpp"

#include "program_id.hpp"

namespace LayeredFs {
namespace {

constexpr char Hex[] = "0123456789abcdef";
constexpr char PathPrefix[] = "/kaihen/contents/";
constexpr char PathSuffix[] = "/exefs";
constexpr char PatchRoot[] = "/kaihen/exefs_patches";

struct PatchVisitorContext {
    CodeFsMountWorkspace* workspace;
};

bool isPatchName(const char* relative_path) {
    if (!relative_path || relative_path[0] != '/') return false;
    const char* filename = nullptr;
    for (const char* cursor = relative_path + 1; *cursor; cursor++) {
        if (*cursor == '/') {
            if (filename) return false;
            filename = cursor + 1;
        }
    }
    if (!filename || filename == relative_path + 1) return false;

    size_t length = 0;
    while (length <= 70 && filename[length]) length++;
    size_t extension = 0;
    if (length >= 6 && filename[length - 6] == '.' &&
        filename[length - 5] == 'i' && filename[length - 4] == 'p' &&
        filename[length - 3] == 's' && filename[length - 2] == '3' &&
        filename[length - 1] == '2') extension = 6;
    else if (length >= 4 && filename[length - 4] == '.' &&
             filename[length - 3] == 'i' && filename[length - 2] == 'p' &&
             filename[length - 1] == 's') extension = 4;
    const size_t digits = length - extension;
    if (!extension || digits < 2 || digits > 64 || (digits & 1))
        return false;
    for (size_t index = 0; index < digits; index++) {
        const char ch = filename[index];
        if (!((ch >= '0' && ch <= '9') ||
              (ch >= 'a' && ch <= 'f') ||
              (ch >= 'A' && ch <= 'F'))) return false;
    }
    return true;
}

bool recordPatch(void* context, const char* full_path,
                 const char* relative_path, uint64_t size) {
    if (!isPatchName(relative_path)) return true;
    auto& workspace = *static_cast<PatchVisitorContext*>(context)->workspace;
    if (workspace.patch_count == CodeFsMaxPatches) return false;
    CodeFsPatchFile& patch = workspace.patches[workspace.patch_count];
    size_t index = 0;
    while (index < sizeof(patch.path) && full_path[index]) {
        patch.path[index] = full_path[index];
        index++;
    }
    if (index == sizeof(patch.path)) return false;
    patch.path[index] = '\0';
    patch.size = size;
    workspace.patch_count++;
    return true;
}

void scanPatchRoot(void* sd_filesystem,
                   const CodeFsDirectoryMethods& methods,
                   CodeFsMountWorkspace* workspace) {
    PatchVisitorContext visitor = {workspace};
    const SdTreeScanResult scan = scanSdTree(
        sd_filesystem, PatchRoot, methods, &workspace->directory_entry,
        workspace->patch_scan_path, CodeFsMaxPatches * 4,
        recordPatch, &visitor);
    // A missing patch root is ordinary. A malformed or unreadable root
    // contributes no patches; the native CodeFS remains available.
    if (scan.status != SdTreeScanStatus::Success) workspace->patch_count = 0;
}

void formatFolderId(char* out, uint64_t program_id) {
    const uint64_t base_id = program_id & ~0xfffull;
    for (int shift = 60; shift >= 0; shift -= 4) *out++ = Hex[(base_id >> shift) & 0xf];
    *out = '\0';
}

bool formatLoosePath(char (&path)[CodeFsModPathCapacity], uint64_t program_id) {
    // Games clear their last three hex digits; system programs/applets keep
    // their full program ID (matching contentsFolderId in storage_bindings.cpp).
    if (!isModdableProgramId(program_id)) return false;
    const uint64_t base_id = (program_id & 0x00ffffffffffffffull) >= 0x10000
        ? (program_id & ~0xfffull)
        : program_id;
    size_t position = 0;
    for (size_t index = 0; PathPrefix[index]; index++) {
        path[position++] = PathPrefix[index];
    }
    for (int shift = 60; shift >= 0; shift -= 4) {
        path[position++] = Hex[(base_id >> shift) & 0xf];
    }
    for (size_t index = 0; PathSuffix[index]; index++) {
        path[position++] = PathSuffix[index];
    }
    path[position] = '\0';
    return true;
}

void makeSpecs(const CodeFsScannedFile* files, size_t count,
               CodeFsFileSpec* specs) {
    for (size_t index = 0; index < count; index++) {
        specs[index] = {files[index].name, files[index].size};
    }
}

/// The package path: the exefs folder's path followed by ".nsp".
bool formatPackagePath(const char (&loose_path)[CodeFsModPathCapacity],
                       char (&path)[CodeFsModPathCapacity]) {
    constexpr char Suffix[] = ".nsp";
    size_t position = 0;
    for (; loose_path[position]; position++) {
        path[position] = loose_path[position];
    }
    if (position + sizeof(Suffix) > CodeFsModPathCapacity) return false;
    for (size_t index = 0; index < sizeof(Suffix); index++) {
        path[position + index] = Suffix[index];
    }
    return true;
}

/// Splits the exefs folder's files into loose files and stubs. A stub's name
/// is cut in place to the name it hides ("subsdk9.stub" to "subsdk9").
void splitStubs(CodeFsMountWorkspace* workspace, size_t* loose_count,
                size_t* stub_count) {
    constexpr char Suffix[] = ".stub";
    constexpr size_t SuffixLength = sizeof(Suffix) - 1;
    *loose_count = 0;
    *stub_count = 0;
    for (size_t index = 0; index < workspace->loose_count; index++) {
        CodeFsScannedFile& file = workspace->loose_files[index];
        size_t length = 0;
        while (file.name[length]) length++;
        bool stub = length > SuffixLength;
        for (size_t position = 0; stub && position < SuffixLength; position++) {
            stub = file.name[length - SuffixLength + position] ==
                   Suffix[position];
        }
        if (stub) {
            file.name[length - SuffixLength] = '\0';
            workspace->stub_names[(*stub_count)++] = file.name;
        } else {
            workspace->loose_specs[(*loose_count)++] = {file.name, file.size};
        }
    }
}

/// True when the exefs folder has a main.npdm with the native ACID and ACI0.
bool hasLoosePolicy(void* native_filesystem, void* sd_filesystem,
                    const CodeFsFileMethods& methods,
                    const CodeFsMountWorkspace* workspace,
                    size_t loose_count) {
    constexpr char Name[] = "main.npdm";
    bool found = false;
    for (size_t index = 0; index < loose_count && !found; index++) {
        const char* name = workspace->loose_specs[index].name;
        size_t position = 0;
        while (position < sizeof(Name) && name[position] == Name[position] &&
               name[position])
            position++;
        found = position == sizeof(Name) - 1 && !name[position];
    }
    if (!found) return false;
    char path[CodeFsModPathCapacity + sizeof(Name) + 1];
    size_t used = 0;
    for (; used < CodeFsModPathCapacity - 1 && workspace->loose_path[used];
         used++)
        path[used] = workspace->loose_path[used];
    path[used++] = '/';
    for (size_t index = 0; index < sizeof(Name); index++)
        path[used++] = Name[index];
    return sameSignedCodeFsPolicy(native_filesystem, sd_filesystem, path,
                                  methods);
}

void makePackageSpecs(CodeFsMountWorkspace* workspace) {
    for (size_t index = 0; index < workspace->package_count; index++) {
        const CodeFsPackageFile& file = workspace->package_files[index];
        workspace->package_specs[index] = {file.name, file.size};
    }
}

void resetWorkspace(CodeFsMountWorkspace* workspace) {
    workspace->view_count = 0;
    workspace->module_count = 0;
    workspace->loose_count = 0;
    workspace->package_count = 0;
    workspace->has_package = false;
    workspace->patch_count = 0;
    workspace->native_count = 0;
    workspace->program_id = 0;
    workspace->rtld_path[0] = '\0';
    workspace->module_paths[0][0] = '\0';
}

/// True when a filename in /kaihen/modules is an enabled .nso module.
bool isDropInModuleName(const char* name) {
    if (!name || !name[0] || name[0] == '.') return false;
    size_t len = 0;
    while (len < CodeFsNameCapacity && name[len]) len++;
    if (len < 5) return false;
    const char c0 = name[len - 4];
    const char c1 = name[len - 3];
    const char c2 = name[len - 2];
    const char c3 = name[len - 1];
    return c0 == '.' &&
           (c1 == 'n' || c1 == 'N') &&
           (c2 == 's' || c2 == 'S') &&
           (c3 == 'o' || c3 == 'O');
}

/// Writes the SD path of the next shipped module into workspace->module_paths.
/// The caller counts it in module_count once the view has its entry.
bool setNextModulePath(CodeFsMountWorkspace* workspace, const char* dir_prefix,
                       const char* name_or_full) {
    if (workspace->module_count >= CodeFsMaxExtraModules) return false;
    char* dst = workspace->module_paths[workspace->module_count];
    size_t pos = 0;
    if (dir_prefix) {
        for (; dir_prefix[pos]; pos++) {
            if (pos + 2 >= CodeFsModulePathCapacity) return false;
            dst[pos] = dir_prefix[pos];
        }
        dst[pos++] = '/';
    }
    for (size_t i = 0; name_or_full[i]; i++) {
        if (pos + 1 >= CodeFsModulePathCapacity) return false;
        dst[pos++] = name_or_full[i];
    }
    dst[pos] = '\0';
    return true;
}

/// Appends one module path into workspace->module_paths and registers it in
/// the next free subsdk slot of the ExeFS view.
bool appendExtraModule(CodeFsMountWorkspace* workspace, size_t* view_count,
                       const char* dir_prefix, const char* name_or_full,
                       uint64_t size) {
    if (size == 0 || !setNextModulePath(workspace, dir_prefix, name_or_full))
        return false;
    if (!addCodeFsModule(workspace->view, CodeFsMaxFiles, view_count, size,
                         static_cast<uint32_t>(workspace->module_count))) {
        workspace->module_paths[workspace->module_count][0] = '\0';
        return false;
    }
    workspace->module_count++;
    return true;
}

/// Serves kaiHEN's creport as the view's rtld, unless the view has one.
void appendCreport(CodeFsMountWorkspace* workspace, size_t* view_count,
                   uint64_t size) {
    if (*view_count >= CodeFsMaxFiles ||
        findCodeFsViewEntry(workspace->view, *view_count, "/rtld") ||
        !setNextModulePath(workspace, nullptr, CreportPath))
        return;
    CodeFsViewEntry& entry = workspace->view[(*view_count)++];
    constexpr char Name[] = "rtld";
    for (size_t i = 0; i < sizeof(Name); i++) entry.name[i] = Name[i];
    entry.size = size;
    entry.source = CodeFsSource::Module;
    entry.source_index = static_cast<uint32_t>(workspace->module_count++);
}

/// Whether the mounted code is a donor package that HEN wrote.
bool hasDonorMarker(const CodeFsScannedFile* files, size_t count) {
    for (size_t i = 0; i < count; i++) {
        size_t p = 0;
        while (files[i].name[p] && files[i].name[p] == DonorMarkerName[p]) p++;
        if (!files[i].name[p] && !DonorMarkerName[p]) return true;
    }
    return false;
}

/// True when the title's loose exefs already carries a subsdk9 of identical
/// size (avoids double-loading libinject during migration from manual copy).
bool hasDuplicateLooseSubsdk9(const CodeFsMountWorkspace* workspace,
                              size_t loose_file_count, uint64_t libinject_size) {
    constexpr char Name[] = "subsdk9";
    for (size_t i = 0; i < loose_file_count; i++) {
        const CodeFsFileSpec& spec = workspace->loose_specs[i];
        if (spec.size != libinject_size) continue;
        size_t p = 0;
        while (p < sizeof(Name) && spec.name[p] == Name[p] && spec.name[p]) p++;
        if (p == sizeof(Name) - 1 && !spec.name[p]) return true;
    }
    return false;
}

/// The size of a file on SD, or false when it cannot be opened.
bool sdFileSize(void* sd_filesystem, const CodeFsFileMethods& methods,
                const char* path, uint64_t* size) {
    void* file = nullptr;
    CodeFsFileOutput output = {&file};
    if (methods.open(sd_filesystem, &output, path, 1) || !file)
        return false;
    int64_t signed_size = 0;
    const bool sized = !methods.get_size(file, &signed_size) && signed_size > 0;
    methods.release(file);
    *size = static_cast<uint64_t>(signed_size);
    return sized;
}

/// Lists a module on SD for the view, if the file is an NSO: Loader fails the
/// game's launch on anything else.
void listModule(void* sd_filesystem, const CodeFsFileMethods& methods,
                CodeFsMountWorkspace* workspace) {
    const size_t index = workspace->module_count;
    if (index >= CodeFsMaxExtraModules) return;
    void* file = nullptr;
    CodeFsFileOutput output = {&file};
    if (methods.open(sd_filesystem, &output, workspace->module_paths[index], 1) || !file)
        return;
    constexpr uint32_t NsoMagic = 0x304f534e; // "NSO0"
    uint32_t magic = 0;
    uint64_t count = 0;
    int64_t size = 0;
    const CodeFsFileBuffer buffer = {&magic, sizeof(magic)};
    if (!methods.get_size(file, &size) && size > 0x100 &&
        !methods.read(file, &count, 0, &buffer, sizeof(magic), 0) &&
        count == sizeof(magic) && magic == NsoMagic) {
        workspace->module_sizes[index] = static_cast<uint64_t>(size);
        workspace->module_count = index + 1;
    }
    methods.release(file);
}

/// Joins the parts to path. False when it does not fit.
template <size_t Count>
bool joinPath(char (&path)[CodeFsModulePathCapacity], const char* const (&parts)[Count]) {
    size_t used = 0;
    for (const char* part : parts) {
        for (; *part; part++) {
            if (used == CodeFsModulePathCapacity - 1) return false;
            path[used++] = *part;
        }
    }
    path[used] = '\0';
    return true;
}

/// What a folder's exceptions.txt says of a game.
enum class ModuleException {
    None,
    NoPlugins, ///< Only core.nso.
    NoModules,
};

/// Finds a game's lines in an exceptions.txt, which is read in pieces.
class ExceptionReader {
  public:
    explicit ExceptionReader(uint64_t program_id) : base_id_(program_id & ~0xfffull) {}

    ModuleException result() const { return result_; }

    void take(char c) {
        if (c == '\n' || c == '\r') {
            id_ = 0;
            digits_ = 0;
            has_x_ = false;
            ignored_ = false;
            return;
        }
        if (ignored_) return;
        const uint8_t byte = static_cast<uint8_t>(c);
        if (!digits_ && !has_x_) {
            if (c == 'X' || c == 'x') {
                has_x_ = true;
                return;
            }
            if (byte == 0xef || byte == 0xbb || byte == 0xbf) return; // a byte order mark
        }
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A') + 10;
        else {
            ignored_ = true;
            return;
        }
        id_ = id_ << 4 | digit;
        if (++digits_ < 16) return;
        ignored_ = true; // the rest of the line is the user's own note
        if ((id_ & ~0xfffull) != base_id_) return;
        if (has_x_) result_ = ModuleException::NoModules;
        else if (result_ == ModuleException::None) result_ = ModuleException::NoPlugins;
    }

  private:
    uint64_t base_id_;
    uint64_t id_ = 0;
    uint32_t digits_ = 0;
    bool has_x_ = false;
    bool ignored_ = false;
    ModuleException result_ = ModuleException::None;
};

/// A file that is missing or can't be read leaves no game out.
ModuleException readModuleException(void* sd_filesystem, const CodeFsFileMethods& methods,
                                    const char* path, uint64_t program_id,
                                    char (&text)[CodeFsTextCapacity]) {
    void* file = nullptr;
    CodeFsFileOutput output = {&file};
    if (methods.open(sd_filesystem, &output, path, 1) || !file)
        return ModuleException::None;
    ExceptionReader reader(program_id);
    const CodeFsFileBuffer buffer = {text, sizeof(text)};
    int64_t size = 0;
    if (methods.get_size(file, &size)) size = 0;
    for (int64_t offset = 0; offset < size;) {
        const int64_t wanted = size - offset < static_cast<int64_t>(sizeof(text))
            ? size - offset : static_cast<int64_t>(sizeof(text));
        uint64_t count = 0;
        if (methods.read(file, &count, offset, &buffer, wanted, 0) ||
            !count || count > static_cast<uint64_t>(wanted)) break;
        for (uint64_t index = 0; index < count; index++) reader.take(text[index]);
        offset += static_cast<int64_t>(count);
    }
    methods.release(file);
    return reader.result();
}

bool nameBefore(const char* left, const char* right) {
    while (*left && *left == *right) left++, right++;
    return static_cast<uint8_t>(*left) < static_cast<uint8_t>(*right);
}

/// Lists the modules in <folder>/plugins<subfolder> by name. Uses native_files,
/// which the native scan fills later.
void listPluginFolder(void* sd_filesystem, const CodeFsFileMethods& file_methods,
                      const CodeFsDirectoryMethods& directory_methods,
                      CodeFsMountWorkspace* workspace, const char* folder,
                      const char* subfolder) {
    if (workspace->module_count == CodeFsMaxExtraModules ||
        !joinPath(workspace->module_paths[workspace->module_count],
                  {folder, "/plugins", subfolder}))
        return;
    CodeFsScannedFile* const files = workspace->native_files;
    size_t count = 0;
    scanCodeFsDirectory(sd_filesystem, workspace->module_paths[workspace->module_count],
                        directory_methods, &workspace->directory_entry, files,
                        CodeFsMaxFiles, &count, true);
    const char* last = "";
    while (workspace->module_count < CodeFsMaxExtraModules) {
        const char* next = nullptr;
        for (size_t index = 0; index < count; index++) {
            const char* const name = files[index].name;
            if (isDropInModuleName(name) && nameBefore(last, name) &&
                (!next || nameBefore(name, next)))
                next = name;
        }
        if (!next) return;
        last = next;
        if (joinPath(workspace->module_paths[workspace->module_count],
                     {folder, "/plugins", subfolder, "/", next}))
            listModule(sd_filesystem, file_methods, workspace);
    }
}

/// Lists the modules of plugin-registered folders (AddGameModules).
void listRegisteredFolders(void* sd_filesystem, const CodeFsFileMethods& file_methods,
                           const CodeFsDirectoryMethods& directory_methods,
                           CodeFsMountWorkspace* workspace, const CodeFsModuleFolders* folders,
                           uint64_t program_id) {
    char game_folder[18] = {'/'};
    formatFolderId(game_folder + 1, program_id);
    for (size_t index = 0; folders && index < folders->count &&
         index < CodeFsMaxModuleFolders; index++) {
        const char* const folder = folders->paths[index];
        if (workspace->module_count == CodeFsMaxExtraModules) return;
        char (&path)[CodeFsModulePathCapacity] =
            workspace->module_paths[workspace->module_count];
        if (!joinPath(path, {folder, "/exceptions.txt"})) continue;
        const ModuleException exception = readModuleException(
            sd_filesystem, file_methods, path, program_id, workspace->text);
        if (exception == ModuleException::NoModules) continue;
        if (joinPath(path, {folder, "/core.nso"}))
            listModule(sd_filesystem, file_methods, workspace);
        if (exception == ModuleException::NoPlugins) continue;
        listPluginFolder(sd_filesystem, file_methods, directory_methods, workspace, folder, "");
        listPluginFolder(sd_filesystem, file_methods, directory_methods, workspace, folder,
                         game_folder);
    }
}

} // namespace

CodeFsMountResult prepareCodeFsHomebrewMount(
    void* native_filesystem, void* sd_filesystem,
    uint64_t requested_program_id, const CodeFsFileMethods& file_methods,
    const CodeFsDirectoryMethods& directory_methods,
    CodeFsMountWorkspace* workspace) {
    const CodeFsScanResult no_scan = {CodeFsScanStatus::InvalidInput, 0};
    if (!native_filesystem || !sd_filesystem || !workspace) {
        return {CodeFsMountStatus::InvalidInput,
                CodeFsIdentityStatus::InvalidInput, no_scan,
                CodeFsViewResult::InvalidInput};
    }
    resetWorkspace(workspace);

    const CodeFsIdentityResult identity = readCodeFsIdentity(
        native_filesystem, file_methods);
    if (identity.status != CodeFsIdentityStatus::Success) {
        return {CodeFsMountStatus::NativeOnly, identity.status, no_scan,
                CodeFsViewResult::InvalidInput};
    }
    if (identity.program_id != requested_program_id) {
        return {CodeFsMountStatus::NativeOnly,
                CodeFsIdentityStatus::RequestedProgramMismatch, no_scan,
                CodeFsViewResult::InvalidInput};
    }
    uint64_t loader_size = 0;
    if (!identity.is_64bit ||
        !sdFileSize(sd_filesystem, file_methods, HomebrewLoaderPath, &loader_size)) {
        return {CodeFsMountStatus::NativeOnly, identity.status, no_scan,
                CodeFsViewResult::InvalidInput};
    }
    workspace->program_id = identity.program_id;

    size_t native_count = 0;
    const CodeFsScanResult native_scan = scanCodeFsDirectory(
        native_filesystem, "/", directory_methods,
        &workspace->directory_entry, workspace->native_files,
        CodeFsMaxFiles, &native_count);
    if (native_scan.status != CodeFsScanStatus::Success) {
        return {CodeFsMountStatus::NativeOnly, identity.status, native_scan,
                CodeFsViewResult::InvalidInput};
    }

    // One loose file, rtld, opened from rtld_path (codefs_runtime.cpp).
    workspace->loose_specs[0] = {"rtld", loader_size};
    size_t position = 0;
    for (; HomebrewLoaderPath[position]; position++)
        workspace->rtld_path[position] = HomebrewLoaderPath[position];
    workspace->rtld_path[position] = '\0';
    makeSpecs(workspace->native_files, native_count, workspace->native_specs);
    const CodeFsViewSources sources = {
        workspace->native_specs, native_count,
        nullptr, 0, false,
        workspace->loose_specs, 1,
        nullptr, 0,
    };
    size_t view_count = 0;
    const CodeFsViewResult view_result = buildCodeFsView(
        sources, workspace->view, CodeFsMaxFiles, &view_count);
    if (view_result != CodeFsViewResult::Success) {
        workspace->rtld_path[0] = '\0';
        return {CodeFsMountStatus::NativeOnly, identity.status, native_scan,
                view_result};
    }
    workspace->native_count = native_count;
    workspace->view_count = view_count;
    return {CodeFsMountStatus::Ready, identity.status, native_scan,
            view_result};
}

CodeFsMountResult prepareCodeFsMount(void* native_filesystem,
                                     void* sd_filesystem,
                                     uint64_t requested_program_id,
                                     const CodeFsFileMethods& file_methods,
                                     const CodeFsDirectoryMethods& directory_methods,
                                     CodeFsMountWorkspace* workspace,
                                     uint32_t module_flags,
                                     const CodeFsModuleFolders* folders) {
    const CodeFsScanResult no_scan = {CodeFsScanStatus::InvalidInput, 0};
    if (!native_filesystem || !sd_filesystem || !workspace) {
        return {CodeFsMountStatus::InvalidInput,
                CodeFsIdentityStatus::InvalidInput, no_scan,
                CodeFsViewResult::InvalidInput};
    }

    resetWorkspace(workspace);
    if (!formatLoosePath(workspace->loose_path, requested_program_id) ||
        !formatPackagePath(workspace->loose_path, workspace->package_path)) {
        return {CodeFsMountStatus::NativeOnly,
                CodeFsIdentityStatus::NotChecked, no_scan,
                CodeFsViewResult::InvalidInput};
    }

    // The requested ID is only a path candidate. We read the signed policy
    // and compare its ID before publishing any replacement.
    size_t loose_count = 0;
    CodeFsScanResult loose_scan = {CodeFsScanStatus::OpenFailed, 0};
    size_t package_count = 0;
    if ((module_flags & CodeFsModule_DisableLayeredFs) == 0) {
        scanPatchRoot(sd_filesystem, directory_methods, workspace);
        loose_scan = scanCodeFsDirectory(
            sd_filesystem, workspace->loose_path, directory_methods,
            &workspace->directory_entry, workspace->loose_files,
            CodeFsMaxFiles, &loose_count);
        if (loose_scan.status != CodeFsScanStatus::Success) loose_count = 0;
        // A malformed package is ignored, as an absent one is.
        workspace->has_package = readCodeFsPackage(
            sd_filesystem, workspace->package_path, file_methods,
            workspace->package_files, CodeFsMaxFiles, &package_count) ==
            CodeFsPackageStatus::Success;
    } else {
        workspace->has_package = false;
    }
    const bool has_mods = loose_count || workspace->has_package || workspace->patch_count;

    // Auto-injected modules:
    //  - attach & plugin-registered folders (AddGameModules): any 64-bit game (01/04)
    //  - libinject & drop-in (/kaihen/modules/*.nso): any 64-bit game (01/04)
    uint64_t attach_size = 0;
    const bool allow_attach =
        (module_flags & CodeFsModule_Attach) != 0 &&
        isApplicationProgramId(requested_program_id);
    const bool want_attach =
        allow_attach &&
        sdFileSize(sd_filesystem, file_methods, AttachModulePath, &attach_size);
    if (allow_attach && folders && folders->count) {
        listRegisteredFolders(sd_filesystem, file_methods, directory_methods,
                              workspace, folders, requested_program_id);
    }
    const size_t registered_modules = workspace->module_count;
    uint64_t libinject_size = 0;
    const char* libinject_path = nullptr;
    if ((module_flags & CodeFsModule_LibInject) != 0) {
        if (sdFileSize(sd_filesystem, file_methods, LibInjectModulePath, &libinject_size)) {
            libinject_path = LibInjectModulePath;
        } else if (sdFileSize(sd_filesystem, file_methods, LibInjectLegacyPath, &libinject_size)) {
            libinject_path = LibInjectLegacyPath;
        }
    }
    const bool want_libinject = (libinject_path != nullptr);
    size_t dropin_count = 0;
    bool want_dropin = false;
    if ((module_flags & CodeFsModule_DropIn) != 0) {
        const CodeFsScanResult dropin_scan = scanCodeFsDirectory(
            sd_filesystem, DropInModulesDir, directory_methods,
            &workspace->directory_entry, workspace->dropin_files,
            CodeFsMaxExtraModules, &dropin_count);
        if (dropin_scan.status == CodeFsScanStatus::Success) {
            for (size_t i = 0; i < dropin_count; i++) {
                if (isDropInModuleName(workspace->dropin_files[i].name) &&
                    workspace->dropin_files[i].size > 0) {
                    want_dropin = true;
                    break;
                }
            }
        } else {
            dropin_count = 0;
        }
    }

    uint64_t creport_size = 0;
    bool want_creport =
        (module_flags & CodeFsModule_Creport) != 0 &&
        requested_program_id == CreportProgramId &&
        sdFileSize(sd_filesystem, file_methods, CreportPath, &creport_size);

    if (!has_mods && !want_attach && !registered_modules && !want_libinject &&
        !want_dropin && !want_creport) {
        return {CodeFsMountStatus::NativeOnly,
                CodeFsIdentityStatus::NotChecked, loose_scan,
                CodeFsViewResult::InvalidInput};
    }

    const CodeFsIdentityResult identity = readCodeFsIdentity(
        native_filesystem, file_methods);
    if (identity.status != CodeFsIdentityStatus::Success) {
        return {CodeFsMountStatus::NativeOnly, identity.status, loose_scan,
                CodeFsViewResult::InvalidInput};
    }
    if (identity.program_id != requested_program_id) {
        return {CodeFsMountStatus::NativeOnly,
                CodeFsIdentityStatus::RequestedProgramMismatch,
                loose_scan, CodeFsViewResult::InvalidInput};
    }
    workspace->program_id = identity.program_id;

    size_t native_count = 0;
    const CodeFsScanResult native_scan = scanCodeFsDirectory(
        native_filesystem, "/", directory_methods,
        &workspace->directory_entry, workspace->native_files,
        CodeFsMaxFiles, &native_count);
    if (native_scan.status != CodeFsScanStatus::Success) {
        return {CodeFsMountStatus::NativeOnly, identity.status, native_scan,
                CodeFsViewResult::InvalidInput};
    }

    if (hasDonorMarker(workspace->native_files, native_count))
        want_creport = false;

    workspace->loose_count = loose_count;
    workspace->package_count = workspace->has_package ? package_count : 0;
    size_t loose_file_count = 0;
    size_t stub_count = 0;
    splitStubs(workspace, &loose_file_count, &stub_count);
    makePackageSpecs(workspace);
    makeSpecs(workspace->native_files, native_count, workspace->native_specs);
    const CodeFsViewSources sources = {
        workspace->native_specs, native_count,
        workspace->package_specs, workspace->package_count,
        workspace->has_package,
        workspace->loose_specs, loose_file_count,
        workspace->stub_names, stub_count,
        hasLoosePolicy(native_filesystem, sd_filesystem, file_methods,
                       workspace, loose_file_count),
    };
    size_t view_count = 0;
    const CodeFsViewResult view_result = buildCodeFsView(
        sources, workspace->view, CodeFsMaxFiles, &view_count);
    if (view_result != CodeFsViewResult::Success) {
        return {CodeFsMountStatus::NativeOnly, identity.status, native_scan,
                view_result};
    }

    // Auto-injected modules are 64-bit AArch64 NSOs: a 32-bit game keeps its
    // own modules. Order: attach, plugin folders (AddGameModules), libinject,
    // /kaihen/modules/*.nso.
    size_t added_modules = 0;
    if (identity.is_64bit) {
        if (want_attach &&
            appendExtraModule(workspace, &view_count, nullptr,
                              AttachModulePath, attach_size)) {
            added_modules++;
        }
        for (size_t i = 0; i < registered_modules; i++) {
            if (addCodeFsModule(workspace->view, CodeFsMaxFiles, &view_count,
                                workspace->module_sizes[i],
                                static_cast<uint32_t>(i))) {
                added_modules++;
            }
        }
        if (want_libinject &&
            !hasDuplicateLooseSubsdk9(workspace, loose_file_count, libinject_size) &&
            appendExtraModule(workspace, &view_count, nullptr,
                              libinject_path, libinject_size)) {
            added_modules++;
        }
        if (want_dropin) {
            for (size_t i = 0; i < dropin_count; i++) {
                const CodeFsScannedFile& f = workspace->dropin_files[i];
                if (!isDropInModuleName(f.name) || f.size == 0) continue;
                if (appendExtraModule(workspace, &view_count, DropInModulesDir,
                                      f.name, f.size)) {
                    added_modules++;
                }
            }
        }
        if (want_creport) {
            const size_t before = view_count;
            appendCreport(workspace, &view_count, creport_size);
            if (view_count > before) added_modules++;
        }
    }

    if (added_modules == 0 && !has_mods) {
        return {CodeFsMountStatus::NativeOnly, identity.status, native_scan,
                view_result};
    }

    workspace->native_count = native_count;
    workspace->view_count = view_count;
    return {CodeFsMountStatus::Ready, identity.status, native_scan,
            view_result};
}

} // namespace LayeredFs
