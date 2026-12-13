#pragma once

#include <Arduino.h>
#include <functional>

// status: DOWNLOADING | FAILED | UP_TO_DATE (SUCCESS is reported after reboot)
using OtaReport = std::function<void(const char* status, const String& version, const char* error)>;
using OtaKeepAlive = std::function<void()>;

class OtaUpdater {
public:
    // First thing in setup(). A freshly installed image that keeps
    // rebooting before it can confirm itself is rolled back to the
    // previous slot, so a bad release can't brick the controller.
    static void guardBoot();

    // Once the new image is healthy (MQTT connected): returns the version
    // that was being installed and clears the pending flag, or "".
    static String takeConfirmedTarget();

    // Call from loop(): after 5 minutes up, the new image is considered
    // stable even without MQTT (e.g. router outage), which stops rollback.
    // The target is kept so SUCCESS is still reported once MQTT connects.
    static void confirmIfStable();

    // Returns the version that was rolled back on boot, or "".
    static String takeRolledBackTarget();

    // Fetches the manifest from the API, refuses anything that isn't newer
    // than every version this controller has run, downloads the image,
    // checks its SHA-256 and the release signature (version + hash + size)
    // and reboots into it. Only returns when nothing was installed.
    static void run(const String& expectedVersion, OtaReport report, OtaKeepAlive keepAlive);
};
