// SPDX-License-Identifier: MIT
// Which folder of /kaihen/saves/ holds a user's saves. Load-inator writes the list when it arms a
// native boot (nupSaveProfilesWriteMap in its save_profiles.c), one user per line:
//   <uid as 32 lowercase hex digits> <folder>
#pragma once

#include <stdbool.h>
#include <stddef.h>

#define SAVE_MAP_PATH "/kaihen/bin/game/next.saves"
#define SAVE_MAP_UID  32u

// Copies uid's folder to out. False if text does not list it, or if it does not fit.
static bool save_map_find(const char* text, const char* uid, char* out, size_t out_sz) {
    while (*text) {
        size_t i = 0;
        while (i < SAVE_MAP_UID && text[i] == uid[i]) i++;
        const bool found = i == SAVE_MAP_UID && text[i] == ' ';
        if (found) text += SAVE_MAP_UID + 1u;
        size_t n = 0;
        while (text[n] && text[n] != '\n') n++;
        if (found) {
            if (!n || n >= out_sz) return false;
            for (i = 0; i < n; i++) out[i] = text[i];
            out[n] = '\0';
            return true;
        }
        text += n;
        if (*text) text++;
    }
    return false;
}
