#pragma once

#include <Arduino.h>

enum class StatusLedState {
    Starting,
    Provisioning,
    Connecting,
    WifiConnected,
    Ready,
    Error
};

class StatusLed {
public:
    void begin();
    void loop();
    void setState(StatusLedState newState);

private:
    StatusLedState state = StatusLedState::Starting;
    unsigned long lastTransitionAt = 0;
    bool blinkOn = false;

    void write(bool on);
};
