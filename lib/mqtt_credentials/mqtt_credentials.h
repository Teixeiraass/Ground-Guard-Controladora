#pragma once

#include <Arduino.h>

// Per-device broker password. Generated on the controller from the hardware
// RNG, kept in NVS and handed to the owner's app over BLE at provisioning;
// the app gives it to the API in the authenticated claim, and the API
// registers it on the broker (username = client id = device UID).
namespace MqttCredentials {
// Current password, generating one on first use.
String password();
// Replaces the password with a fresh one (each successful BLE provisioning,
// so a secret read during an earlier pairing window stops working).
String rotate();
}
