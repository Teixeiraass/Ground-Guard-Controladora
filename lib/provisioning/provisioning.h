#pragma once

#include <Arduino.h>
#include <atomic>

#include "secure_channel.h"

class WifiManager;

class Provisioning {
public:
    void begin();
    void loop();
    bool isRequired() const;
    bool isActive() const;
    void start(unsigned long durationMs = 0);
    void stop();
    String deviceUid() const;
    String deviceName() const;

    // Called from the BLE task with each chunk the app writes. Only touches
    // BLE-task state and hands complete lines to loop() through a queue.
    void receiveChunk(const uint8_t* data, size_t length);
    void resetReceiveBuffer();

    // True once after each successful provisioning (new Wi-Fi committed and
    // a new broker password issued), so the MQTT client can start over.
    bool takeCompleted();

private:
    bool active = false;
    // Set while loop() is testing a network: writes arriving then are
    // dropped instead of queueing a second attempt behind the first.
    std::atomic<bool> busy{false};
    bool completed = false;
    // GG-BLE-1 session with the connected app. Owned by loop().
    SecureChannel channel;
    // Connection the session belongs to (see connectionEpoch in the .cpp).
    uint32_t sessionEpoch = 0;
    String deviceUID;
    String deviceBLEName;
    unsigned long stopAt = 0;
    unsigned long wifiDownSince = 0;
    unsigned long lastRecoveryWindow = 0;

    void handleLine(const char* line, size_t length);
    void handlePayload(const String& payload);
    void respond(const char* status, const char* reason = nullptr);
    void sendLine(const String& line);
    void setReadableValue(bool idle);
    void keepWindowOpen();
    void offerRecoveryWindow();
    void initializeIdentity();
};
