// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>
#include "../../libkaihen/include/kaihen/protocol.h"

class SmProxy;

/// Posts 128-byte notifications to the home menu's overlay queue through
/// nn::psc's ovln:snd service. HEN obtains ovln:snd through the retained FS
/// SM session, the same way it serves GetServiceHandle to homebrew, because
/// HEN's own (migration) policy does not list ovln:snd.
///
/// The sender is created lazily and reopened after a failed send. The queue
/// owns the notification after a successful send; HEN keeps no reference.
class NotificationSender {
  public:
    NotificationSender() = default;
    NotificationSender(const NotificationSender&) = delete;
    NotificationSender& operator=(const NotificationSender&) = delete;

    /// Sends one notification. body_size is clamped to sizeof(body); the
    /// rest of the body is zeroed so stale bytes never reach the overlay.
    Result send(SmProxy& sm, const HenNotification& notification);

  private:
    Result ensureSender(SmProxy& sm);
    void closeSender();

    Service sender_ = {};
    bool ready_ = false;
};
