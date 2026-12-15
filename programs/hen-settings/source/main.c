// SPDX-License-Identifier: MIT
// hen-settings: kaiHEN's settings screen. Controls HEN's notification setting
// and tests kaiHEN's built-in VI2 global overlay & ovlloader API.
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <switch.h>
#include <kaihen.h>
#include <kaihen/overlay.h>

typedef struct {
    bool notifications;
} HenSettings;

typedef enum { CursorNotification, CursorTestToast, CursorToggleOvl, CursorCount } Cursor;

static Service g_hen = {};
static bool g_hen_ready = false;
static KaihenOverlayStatus g_ovl_status = {};
static bool g_ovl_ready = false;

static Result open_hen(void) {
    Service ro = {};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    rc = kaihenOpenHomebrewSession(&ro, &g_hen);
    if (R_SUCCEEDED(rc))
        g_hen_ready = true;
    return rc;
}

static void refresh_overlay_status(void) {
    g_ovl_ready = false;
    if (!g_hen_ready)
        return;
    Service ovl = {};
    if (R_SUCCEEDED(kaihenOverlayOpen(&g_hen, &ovl))) {
        if (R_SUCCEEDED(kaihenOverlayGetStatus(&ovl, &g_ovl_status)))
            g_ovl_ready = true;
        kaihenOverlayClose(&ovl);
    }
}

static Result load_settings(HenSettings* settings) {
    u8 enabled = 1;
    Result rc = henGetNotificationSetting(&g_hen, &enabled);
    if (R_SUCCEEDED(rc))
        settings->notifications = enabled != 0;
    return rc;
}

static Result save_settings(const HenSettings* settings) {
    return henSetNotificationSetting(&g_hen, settings->notifications ? 1 : 0);
}

static Result send_test_toast(void) {
    Service ovl = {};
    Result rc = kaihenOverlayOpen(&g_hen, &ovl);
    if (R_FAILED(rc))
        return rc;
    u32 toast_id = 0;
    rc = kaihenOverlayNotify(&ovl, "kaiHEN Settings", "Custom VI2 toast notification OK!",
                             KaihenOverlayToastStyle_Success, 3500, &toast_id);
    kaihenOverlayClose(&ovl);
    return rc;
}

static Result toggle_ovlloader(void) {
    Service ovl = {};
    Result rc = kaihenOverlayOpen(&g_hen, &ovl);
    if (R_FAILED(rc))
        return rc;
    u32 active = 0;
    rc = kaihenOverlaySetOvlVisible(&ovl, 2 /* toggle */, &active);
    kaihenOverlayClose(&ovl);
    return rc;
}

static void draw(const HenSettings* settings, Cursor cursor, Result last_result,
                 bool hen_ready, bool persisted) {
    consoleClear();
    printf("  kaiHEN Settings\n");
    printf("  ===============\n\n");
    printf("   %s Notifications: %s\n",
           cursor == CursorNotification ? ">" : " ",
           settings->notifications ? "ON" : "OFF");
    printf("   %s Send test toast notification\n",
           cursor == CursorTestToast ? ">" : " ");
    printf("   %s Toggle OvlLoader / Ultrahand\n\n",
           cursor == CursorToggleOvl ? ">" : " ");
    printf("  D-pad select   A open/toggle   B/+ exit\n\n");
    if (g_ovl_ready) {
        printf("  Overlay API v%u: VI2=%s  toasts=%u  apps=%u  ovl=%s\n",
               g_ovl_status.api_version,
               g_ovl_status.vi2_ready ? "READY" : "OFF",
               g_ovl_status.active_toast_count,
               g_ovl_status.registered_app_count,
               g_ovl_status.ovl_active ? "OPEN" : "IDLE");
    } else {
        printf("  Overlay daemon (kaihen-overlay): not connected\n");
    }
    if (!hen_ready)
        printf("  HEN is not available in this process.\n");
    else if (R_FAILED(last_result))
        printf("  last result: 0x%x\n", last_result);
    else
        printf("  %s\n", persisted ? "saved to /kaihen/config/hen-settings.json" : "not saved yet");
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    HenSettings settings = { .notifications = true };
    bool persisted = false;
    Result hen_result = open_hen();
    if (R_SUCCEEDED(hen_result)) {
        hen_result = load_settings(&settings);
        refresh_overlay_status();
    }

    Cursor cursor = CursorNotification;
    Result last_result = hen_result;
    bool dirty = true;

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (down & HidNpadButton_AnyUp) {
            cursor = (Cursor)((cursor + CursorCount - 1) % CursorCount);
            dirty = true;
        }
        if (down & HidNpadButton_AnyDown) {
            cursor = (Cursor)((cursor + 1) % CursorCount);
            dirty = true;
        }

        if ((down & HidNpadButton_A) && g_hen_ready) {
            if (cursor == CursorNotification) {
                settings.notifications = !settings.notifications;
                last_result = save_settings(&settings);
                if (R_SUCCEEDED(last_result))
                    persisted = true;
            } else if (cursor == CursorTestToast) {
                last_result = send_test_toast();
            } else if (cursor == CursorToggleOvl) {
                last_result = toggle_ovlloader();
            }
            refresh_overlay_status();
            dirty = true;
        }

        if (dirty) {
            draw(&settings, cursor, last_result, g_hen_ready, persisted);
            dirty = false;
        }
    }

    if (g_hen_ready)
        serviceClose(&g_hen);
    consoleExit(NULL);
    return 0;
}
