#include "status_led.h"

#include "config.h"

namespace {
constexpr unsigned long BLINK_INTERVAL_MS = 500;
}

void StatusLed::begin()
{
    pinMode(STATUS_LED_PIN, OUTPUT);
    digitalWrite(STATUS_LED_PIN, STATUS_LED_ACTIVE_LEVEL == HIGH ? LOW : HIGH);
    setState(StatusLedState::Starting);
}

void StatusLed::loop()
{
    const unsigned long now = millis();
    if (now - lastTransitionAt < BLINK_INTERVAL_MS) {
        return;
    }

    lastTransitionAt = now;
    blinkOn = !blinkOn;

    switch (state) {
    case StatusLedState::Starting:
    case StatusLedState::Provisioning:
    case StatusLedState::Connecting:
        write(blinkOn);
        break;
    case StatusLedState::WifiConnected:
    case StatusLedState::Ready:
        write(true);
        break;
    case StatusLedState::Error:
        write(blinkOn);
        break;
    }
}

void StatusLed::setState(StatusLedState newState)
{
    if (state == newState && lastTransitionAt != 0) {
        return;
    }

    state = newState;
    lastTransitionAt = millis();
    blinkOn = true;
    switch (state) {
    case StatusLedState::WifiConnected:
    case StatusLedState::Ready:
        write(true);
        break;
    default:
        write(true);
        break;
    }
}

void StatusLed::write(bool on)
{
    const uint8_t active = STATUS_LED_ACTIVE_LEVEL;
    const uint8_t inactive = active == HIGH ? LOW : HIGH;
    digitalWrite(STATUS_LED_PIN, on ? active : inactive);
}
