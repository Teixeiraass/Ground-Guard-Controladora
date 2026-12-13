#pragma once

#include <Arduino.h>

// The pairing code printed on the controller's label (as a QR code). It is
// the secret GG-BLE-1 builds the BLE session on: whoever has the label can
// pair, and nobody else can read or forge the exchange.
//
// 16 random bytes generated once from the hardware RNG and kept in NVS.
// Never rotated (the label is printed once), never sent over BLE, and only
// printed in answer to the `pairing-code` serial command: reaching the USB
// port is physical possession, which is what the code stands for.
namespace PairingCode {
constexpr size_t BYTES = 16;

// Copies the code into `out`, generating and storing it on first use. Call
// only with the radio up (Wi-Fi or BLE), which is when esp_fill_random() is
// a true RNG. False when it can't be read or stored.
bool raw(uint8_t out[BYTES]);

// "GG1:<UID>:<26 base32 chars>": what the label's QR code holds. "" on failure.
String label(const String& deviceUid);

// Answers the serial commands `pairing-code` (prints
// "PAIRING_LABEL GG1:<UID>:<code>") and `pairing-selftest` (runs the
// GG-BLE-1 reference vectors on this device). Call from loop().
void serviceSerial(const String& deviceUid);
}
