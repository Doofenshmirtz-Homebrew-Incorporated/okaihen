// SPDX-License-Identifier: GPL-2.0-only
#include "notification.hpp"

#include <cstring>

#include "sm_proxy.hpp"

namespace {

/// The overlay receiver subscribes to this source name. psc stores at most
/// one receiver per source; "overlay" is the one the home menu uses.
constexpr char OverlaySource[16] = "overlay";
/// The sender's queue depth. One is enough for a notification, and matches
/// QuestSA's play-time producer.
constexpr u32 QueueCapacity = 1;

/// ovln:snd command 0: a 16-byte source identity and a queue capacity.
struct CreateSenderRequest {
    char source[sizeof(OverlaySource)];
    u32 capacity;
    u32 reserved;
};
static_assert(sizeof(CreateSenderRequest) == 24, "ovln:snd create layout");

/// Sender command 0: eight option bytes followed by the 128-byte payload.
/// Option byte 0 selects insertion order, byte 1 selects full-queue behavior;
/// zero is the reject-when-full default.
struct SendRequest {
    u8 options[8];
    u8 payload[128];
};
static_assert(sizeof(SendRequest) == 136, "ovln:snd send layout");

} // namespace

Result NotificationSender::ensureSender(SmProxy& sm) {
    if (ready_)
        return 0;

    Handle handle = INVALID_HANDLE;
    Result rc = sm.openService("ovln:snd", &handle);
    if (R_FAILED(rc))
        return rc;

    Service root = {};
    serviceCreate(&root, handle);
    CreateSenderRequest request = {};
    __builtin_memcpy(request.source, OverlaySource, sizeof(request.source));
    request.capacity = QueueCapacity;

    Service sender = {};
    rc = serviceDispatchIn(&root, 0, request,
        .out_num_objects = 1,
        .out_objects = &sender,
    );
    serviceClose(&root);
    if (R_FAILED(rc))
        return rc;

    sender_ = sender;
    ready_ = true;
    return 0;
}

void NotificationSender::closeSender() {
    if (ready_)
        serviceClose(&sender_);
    sender_ = {};
    ready_ = false;
}

Result NotificationSender::send(SmProxy& sm, const HenNotification& notification) {
    Result rc = ensureSender(sm);
    if (R_FAILED(rc))
        return rc;

    const u32 body_size = notification.body_size < sizeof(notification.body)
        ? notification.body_size : sizeof(notification.body);

    SendRequest request = {};
    request.payload[0] = static_cast<u8>(notification.operation);
    request.payload[1] = static_cast<u8>(notification.operation >> 8);
    request.payload[2] = static_cast<u8>(notification.operation >> 16);
    request.payload[3] = static_cast<u8>(notification.operation >> 24);
    request.payload[4] = static_cast<u8>(body_size);
    request.payload[5] = static_cast<u8>(body_size >> 8);
    request.payload[6] = static_cast<u8>(body_size >> 16);
    request.payload[7] = static_cast<u8>(body_size >> 24);
    __builtin_memcpy(request.payload + 8, notification.body, body_size);

    rc = serviceDispatchIn(&sender_, 0, request);
    if (R_FAILED(rc)) {
        // The sender session may have been closed by psc; reopen next time.
        closeSender();
    }
    return rc;
}
