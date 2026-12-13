#pragma once

#include <Arduino.h>

// The controller announcing itself to the API: its UID, firmware version
// and the hash of its claim token. Returns the HTTP status (200 on
// success), or a negative HTTPClient error when the API wasn't reached.
namespace ApiRegistration {
int registerController(const String& deviceUid, const String& deviceName);
}
