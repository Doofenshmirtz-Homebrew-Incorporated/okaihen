// SPDX-License-Identifier: GPL-2.0-only
#include "toast_manager.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace kaihen::overlay;

static void testToastLifecycle() {
    ToastManager mgr;
    assert(!mgr.hasVisibleContent());

    ToastRequest req{};
    req.style = ToastStyle::AppLaunch;
    req.duration_ms = 2000;
    std::strcpy(req.title, "Launching Game");
    std::strcpy(req.body, "0400000000001234");
    const uint32_t id = mgr.pushToast(req, 1000);
    assert(id != 0);
    assert(mgr.activeToastCount() == 1);
    assert(mgr.hasVisibleContent());

    mgr.tick(1110); // halfway through 220ms fade-in
    ActiveToast snap[4]{};
    assert(mgr.copyActiveToasts(snap, 4) == 1);
    assert(snap[0].id == id);
    assert(snap[0].alpha > 0.4f && snap[0].alpha < 0.6f);
    assert(snap[0].slide_t > 0.5f);

    mgr.tick(2000); // middle of lifetime
    assert(mgr.copyActiveToasts(snap, 4) == 1);
    assert(snap[0].alpha == 1.0f);
    assert(snap[0].slide_t == 1.0f);

    mgr.tick(3000); // expired
    assert(mgr.activeToastCount() == 0);
    assert(!mgr.hasVisibleContent());
}

static void testToastEvictionAndDismiss() {
    ToastManager mgr;
    for (size_t i = 0; i < kMaxToasts + 2; ++i) {
        ToastRequest req{};
        std::snprintf(req.title, sizeof(req.title), "Toast %zu", i);
        assert(mgr.pushToast(req, 100 + i) != 0);
    }
    assert(mgr.activeToastCount() == kMaxToasts);

    ActiveToast snap[kMaxToasts]{};
    mgr.copyActiveToasts(snap, kMaxToasts);
    assert(std::strcmp(snap[0].title, "Toast 2") == 0);

    mgr.dismissToast(snap[0].id);
    assert(mgr.activeToastCount() == kMaxToasts - 1);

    mgr.dismissToast(0); // dismiss all
    assert(mgr.activeToastCount() == 0);
}

static void testAppRegistrationAndBadges() {
    ToastManager mgr;
    const uint32_t h1 = mgr.registerApp("ftpd", "FTP Server", "192.168.1.42:5000",
                                        "", 0, 1u | 4u /* ShowBadge | NotifyOnRegister */, 500);
    assert(h1 != 0);
    assert(mgr.registeredAppCount() == 1);
    assert(mgr.activeToastCount() == 1); // NotifyOnRegister triggered a toast
    assert(mgr.hasVisibleContent());

    // Re-registering same id updates in place without duplicating handle or re-notifying.
    const uint32_t h1_again = mgr.registerApp("ftpd", "FTP Server v2", "Idle",
                                              "", 0, 1u | 4u, 600);
    assert(h1_again == h1);
    assert(mgr.registeredAppCount() == 1);
    assert(mgr.activeToastCount() == 1);

    AppRegistration badges[4]{};
    assert(mgr.copyVisibleBadges(badges, 4) == 1);
    assert(std::strcmp(badges[0].badge_text, "Idle") == 0);

    assert(mgr.updateAppStatus(h1, "Uploading 80%", 0, true));
    assert(mgr.copyVisibleBadges(badges, 4) == 1);
    assert(std::strcmp(badges[0].badge_text, "Uploading 80%") == 0);

    assert(mgr.updateAppStatus(h1, nullptr, 0, false));
    assert(mgr.copyVisibleBadges(badges, 4) == 0);

    assert(mgr.unregisterApp(h1));
    assert(mgr.registeredAppCount() == 0);
}

int main() {
    testToastLifecycle();
    testToastEvictionAndDismiss();
    testAppRegistrationAndBadges();
    std::puts("toast_manager_test: PASS");
    return 0;
}
