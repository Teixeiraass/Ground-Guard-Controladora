#pragma once

#include <Arduino.h>

// Proof of possession for the owner's claim. A stable per-device secret,
// generated once from the hardware RNG and kept in NVS. The API only ever
// sees its SHA-256 (sent in the controller's self-registration); the token
// itself leaves the device only over BLE, in the provisioning response, and
// the app presents it in the authenticated claim. Without it, knowing the
// UID (the MAC) is not enough to claim the controller.
//
// Never rotated: the API pins the first hash it sees for a UID, so a new
// token would lock the controller out of being claimed.
namespace ClaimToken {
// 32 chars of [A-Za-z0-9_-] (192 bits). Call only with the radio up
// (Wi-Fi or BLE), which is when esp_random() is a true RNG. "" on failure.
String token();
// Lowercase hex SHA-256 of the token string, or "" on failure.
String hash();
}
