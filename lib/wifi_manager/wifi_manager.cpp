#include "wifi_manager.h"

#include <Preferences.h>
#include <WiFi.h>

#include "status_led.h"
#include "watchdog.h"

namespace {
constexpr unsigned long WIFI_RETRY_INTERVAL_MS = 10000;
constexpr unsigned long WIFI_CONNECT_TIMEOUT_MS = 15000;
}

extern StatusLed statusLed;

void WifiManager::begin()
{
    WiFi.mode(WIFI_STA);
    loadCredentials();

    if (hasSavedCredentials) {
        statusLed.setState(StatusLedState::Connecting);
        startConnection();
    } else {
        Serial.println("Nenhuma rede Wi-Fi configurada.");
        statusLed.setState(StatusLedState::Provisioning);
    }
}

void WifiManager::loop()
{
    if (isConnected() || !hasSavedCredentials) {
        return;
    }

    const unsigned long now = millis();
    if (connectionStartedAt != 0 &&
        now - connectionStartedAt >= WIFI_CONNECT_TIMEOUT_MS) {
        Serial.println("Timeout ao conectar no Wi-Fi.");
        statusLed.setState(StatusLedState::Error);
        WiFi.disconnect();
        connectionStartedAt = 0;
    }

    if (connectionStartedAt == 0 &&
        now - lastAttempt >= WIFI_RETRY_INTERVAL_MS) {
        startConnection();
    }
}

bool WifiManager::isConnected() const
{
    return WiFi.status() == WL_CONNECTED;
}

bool WifiManager::hasCredentials() const
{
    return hasSavedCredentials;
}

String WifiManager::ssid() const
{
    return savedSsid;
}

String WifiManager::password() const
{
    return savedPassword;
}

bool WifiManager::areValid(const String& ssid, const String& password)
{
    // WPA2 limits: SSID 1..32 bytes, passphrase 8..63.
    return !ssid.isEmpty() && ssid.length() <= 32 &&
           password.length() >= 8 && password.length() <= 63;
}

bool WifiManager::tryCredentials(
    const String& candidateSsid,
    const String& candidatePassword,
    unsigned long timeoutMs)
{
    if (!areValid(candidateSsid, candidatePassword)) {
        return false;
    }

    Serial.println("Testando a rede Wi-Fi recebida antes de salvar.");
    statusLed.setState(StatusLedState::Connecting);
    WiFi.disconnect();
    delay(200);
    WiFi.begin(candidateSsid.c_str(), candidatePassword.c_str());

    const unsigned long startedAt = millis();
    while (millis() - startedAt < timeoutMs) {
        if (WiFi.status() == WL_CONNECTED) {
            // loop() must not time this connection out while it is still
            // uncommitted.
            connectionStartedAt = 0;
            return true;
        }
        Watchdog::feed();
        delay(100);
    }
    return false;
}

bool WifiManager::commitCredentials(const String& newSsid, const String& newPassword)
{
    if (!areValid(newSsid, newPassword)) {
        return false;
    }

    Preferences preferences;
    if (!preferences.begin("network", false)) {
        return false;
    }

    const bool saved = preferences.putString("ssid", newSsid) > 0 &&
                       preferences.putString("password", newPassword) > 0;
    if (!saved) {
        // Never leave a half-written pair behind: put the previous one back.
        if (hasSavedCredentials) {
            preferences.putString("ssid", savedSsid);
            preferences.putString("password", savedPassword);
        } else {
            preferences.remove("ssid");
            preferences.remove("password");
        }
    }
    preferences.end();

    if (!saved) {
        return false;
    }

    savedSsid = newSsid;
    savedPassword = newPassword;
    hasSavedCredentials = true;
    return true;
}

void WifiManager::restoreCredentials()
{
    WiFi.disconnect();
    connectionStartedAt = 0;
    if (hasSavedCredentials) {
        Serial.println("Voltando para a rede Wi-Fi salva anteriormente.");
        startConnection();
    } else {
        statusLed.setState(StatusLedState::Provisioning);
    }
}

void WifiManager::loadCredentials()
{
    Preferences preferences;
    // Read-write mode creates the namespace on the first boot.
    if (!preferences.begin("network", false)) {
        hasSavedCredentials = false;
        return;
    }

    savedSsid = preferences.isKey("ssid")
                    ? preferences.getString("ssid", "")
                    : "";
    savedPassword = preferences.isKey("password")
                        ? preferences.getString("password", "")
                        : "";
    preferences.end();
    hasSavedCredentials = !savedSsid.isEmpty();
}

void WifiManager::startConnection()
{
    lastAttempt = millis();
    connectionStartedAt = lastAttempt;
    Serial.printf("Conectando ao Wi-Fi: %s\n", savedSsid.c_str());
    statusLed.setState(StatusLedState::Connecting);
    WiFi.begin(savedSsid.c_str(), savedPassword.c_str());
}
