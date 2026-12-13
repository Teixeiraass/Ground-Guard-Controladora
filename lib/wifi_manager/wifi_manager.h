#pragma once

#include <Arduino.h>

class WifiManager {
public:
    void begin();
    void loop();
    bool isConnected() const;
    bool hasCredentials() const;
    String ssid() const;
    String password() const;

    // Provisioning is two-step so a bad network can never replace a working
    // one: tryCredentials() connects with the candidate network WITHOUT
    // storing it; then either commitCredentials() makes it permanent or
    // restoreCredentials() goes back to the network that was saved before.
    static bool areValid(const String& ssid, const String& password);
    bool tryCredentials(const String& ssid, const String& password, unsigned long timeoutMs);
    bool commitCredentials(const String& ssid, const String& password);
    void restoreCredentials();

private:
    bool hasSavedCredentials;
    String savedSsid;
    String savedPassword;
    unsigned long lastAttempt = 0;
    unsigned long connectionStartedAt = 0;

    void loadCredentials();
    void startConnection();
};
