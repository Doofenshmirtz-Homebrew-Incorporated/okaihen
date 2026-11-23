// SPDX-License-Identifier: MIT
// hen-settings: kaiHEN's settings screen. It is a thin UI over HEN's own
// settings and notification commands; HEN persists the file and posts the
// notification, so there is one owner of both.
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <switch.h>
#include <kaihen.h>

/// The home menu's overlay queue renders fixed, localized messages selected
/// by an operation number. The test uses the play-time notice, a verified
/// displaying operation, to prove the transport end to end.
#define TEST_NOTIFICATION_MINUTES 1

typedef struct {
    bool notifications;
} HenSettings;

typedef enum { CursorNotification, CursorTest, CursorProbe, CursorAdraw } Cursor;

static Service g_hen = {};
static bool g_hen_ready = false;

/// The display services a HEN-owned toast overlay would need. The probe asks
/// HEN's SM proxy (which forwards through the retained FS SM session), so the
/// app's own homebrew policy does not decide the answer.
static const char* const kProbeServices[] = {
    "disp:s", "disp:ev", "vi2:m1", "vi2:m2", "vi2:v",
};
static Result g_probe_results[sizeof(kProbeServices) / sizeof(kProbeServices[0])];
static bool g_probe_ran = false;
static char g_adraw_text[128];
static HenAdrawProbeResult g_hen_adraw = {};
static bool g_hen_adraw_ran = false;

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

static Result send_test_notification(void) {
    HenNotification notification = {};
    notification.operation = HenNotificationOperation_PlayTimeNotice;
    notification.body_size = sizeof(u32);
    const u32 minutes = TEST_NOTIFICATION_MINUTES;
    __builtin_memcpy(notification.body, &minutes, sizeof(minutes));
    return henSendNotification(&g_hen, &notification);
}

/// Asks HEN to open adraw:a and create its applet sessions. HEN is the
/// background process that would own the overlay, so its result is the one
/// that matters; the app's own PID occupies its display resource slot.
static Result probe_adraw(void) {
    const Result rc = henProbeAdraw(&g_hen, &g_hen_adraw);
    g_hen_adraw_ran = R_SUCCEEDED(rc);
    snprintf(g_adraw_text, sizeof(g_adraw_text),
             "HEN adraw open 0x%08x root1 0x%08x root2 0x%08x",
             g_hen_adraw.open_result, g_hen_adraw.root1, g_hen_adraw.root2);
    return rc;
}

/// Looks up each display service through HEN's SM proxy. Command 1 is SM's
/// GetServiceHandle. The proxy forwards it through the FS SM session, exactly
/// as HEN's own notification sender looks up ovln:snd.
static Result probe_display_services(void) {
    Handle manager = INVALID_HANDLE;
    Result rc = henGetServiceManager(&g_hen, &manager);
    if (R_FAILED(rc))
        return rc;

    Service sm = {};
    serviceCreate(&sm, manager);
    for (unsigned index = 0; index < sizeof(kProbeServices) / sizeof(kProbeServices[0]); index++) {
        Handle service = INVALID_HANDLE;
        const SmServiceName name = smEncodeName(kProbeServices[index]);
        printf("   probing %s...\n", kProbeServices[index]);
        consoleUpdate(NULL);
        g_probe_results[index] = serviceDispatchIn(&sm, 1, name,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &service,
        );
        if (R_SUCCEEDED(g_probe_results[index]) && service != INVALID_HANDLE)
            svcCloseHandle(service);
        printf("   %-8s %s 0x%08x\n", kProbeServices[index],
               R_SUCCEEDED(g_probe_results[index]) ? "ok  " : "fail",
               g_probe_results[index]);
        consoleUpdate(NULL);
    }
    serviceClose(&sm);
    g_probe_ran = true;
    return 0;
}

static void draw(const HenSettings* settings, Cursor cursor, Result last_result,
                 bool hen_ready, bool persisted) {
    consoleClear();
    printf("  kaiHEN Settings\n");
    printf("  ===============\n\n");
    printf("   %s Notifications: %s\n",
           cursor == CursorNotification ? ">" : " ",
           settings->notifications ? "ON" : "OFF");
    printf("   %s Send test notification\n",
           cursor == CursorTest ? ">" : " ");
    printf("   %s Probe display services\n",
           cursor == CursorProbe ? ">" : " ");
    printf("   %s Probe adraw:a (HEN)\n\n",
           cursor == CursorAdraw ? ">" : " ");
    printf("  D-pad select   A open/toggle   B/+ exit\n\n");
    if (g_probe_ran) {
        printf("  Display lookups through HEN's FS SM session:\n");
        for (unsigned index = 0;
             index < sizeof(kProbeServices) / sizeof(kProbeServices[0]); index++) {
            printf("   %-8s %s 0x%08x\n", kProbeServices[index],
                   R_SUCCEEDED(g_probe_results[index]) ? "ok  " : "fail",
                   g_probe_results[index]);
        }
        printf("\n");
    }
    if (g_adraw_text[0])
        printf("  %s\n", g_adraw_text);
    if (!hen_ready)
        printf("  HEN is not available in this process.\n");
    else if (R_FAILED(last_result))
        printf("  last result: 0x%x\n", last_result);
    else
        printf("  %s\n", persisted ? "saved to /kaihen/hen-settings.json" : "not saved yet");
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
        persisted = R_SUCCEEDED(hen_result);
    }

    Cursor cursor = CursorNotification;
    Result result = hen_result;
    draw(&settings, cursor, result, g_hen_ready, persisted);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);

        if (down & HidNpadButton_Plus || down & HidNpadButton_B)
            break;

        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            int next = (int)cursor + ((down & HidNpadButton_Down) ? 1 : -1);
            if (next < 0)
                next = CursorAdraw;
            if (next > CursorAdraw)
                next = 0;
            cursor = (Cursor)next;
            draw(&settings, cursor, result, g_hen_ready, persisted);
            continue;
        }

        if (down & HidNpadButton_A) {
            if (!g_hen_ready)
                hen_result = open_hen();

            if (cursor == CursorNotification) {
                settings.notifications = !settings.notifications;
                result = g_hen_ready
                    ? save_settings(&settings)
                    : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
                persisted = R_SUCCEEDED(result);
            } else if (cursor == CursorTest) {
                result = g_hen_ready
                    ? send_test_notification()
                    : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
            } else if (cursor == CursorProbe) {
                printf("  Probing display services (may take a minute)...\n");
                consoleUpdate(NULL);
                result = g_hen_ready
                    ? probe_display_services()
                    : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
            } else {
                result = g_hen_ready
                    ? probe_adraw()
                    : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
            }
            draw(&settings, cursor, result, g_hen_ready, persisted);
        }
    }

    if (g_hen_ready)
        serviceClose(&g_hen);
    consoleExit(NULL);
    return 0;
}
