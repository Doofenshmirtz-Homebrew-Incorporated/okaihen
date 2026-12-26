// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Plugin folder handling, shared by the bootstrap and HEN:
//
//   /kaihen/plugins/<name>/<name>.nso    plugin executable
//   /kaihen/plugins/<name>/<name>.nsp    package, written by kaiHEN
//   /kaihen/plugins/<name>/toolbox.json  optional settings
//
// The loader lists /kaihen/plugins and opens only these files, by exact
// name. Hidden entries (isHiddenPluginEntry) and any other files inside a
// plugin folder are never opened.

// Include only the FS headers, wrapped the same way <switch.h> does, so host
// tests do not need newlib or the rest of libnx.
extern "C" {
#include <switch/types.h>
#include <switch/result.h>
#include <switch/services/fs.h>
}
#include "../hen/source/plugin_image.hpp"

namespace ounce {

/// Opens the SD card through an FS root session owned by the caller.
Result openPluginSdCard(Handle fs_root, FsFileSystem* out);

/// Moves /kaihen/plugins/<name>.nso to /kaihen/plugins/<name>/<name>.nso,
/// creating the folder if needed. An existing <name>.nso in the folder is
/// replaced. Returns success without changes if there is no loose file.
Result movePluginIntoFolder(FsFileSystem* sd, const char* name);

/// Called for a plugin that could not be moved into its folder.
using PluginMoveFailed = void (*)(void* context, const char* name, Result rc);

/// Moves every loose <name>.nso in /kaihen/plugins into its folder.
/// Hidden files and layeredfs.nso are left alone.
void movePluginsIntoFolders(FsFileSystem* sd, PluginMoveFailed failed, void* context);

/// Reads /kaihen/plugins/<name>/toolbox.json, or returns the defaults.
PluginToolbox readPluginToolbox(FsFileSystem* sd, const char* name);

/// Whether any plugin folder's toolbox.json has "multicore": true. fs_root is
/// an FS root session owned by the caller.
bool hasMulticorePlugin(Handle fs_root);

/// Lists the plugin folders in start order and reads each toolbox.json.
/// Hidden folders and layeredfs are skipped. Returns the directory read
/// result; *count is valid either way.
Result listPluginFolders(FsFileSystem* sd, PluginFolder* list, u32 capacity, u32* count);

} // namespace ounce
