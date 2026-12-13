#include "mqtt_credentials.h"

#include <Preferences.h>
#include <esp_random.h>

namespace {
constexpr const char* NVS_NAMESPACE = "mqtt";
constexpr const char* NVS_KEY = "pw";
constexpr size_t SECRET_BYTES = 24;  // 48 hex chars, 192 bits

String generate()
{
    static const char digits[] = "0123456789abcdef";
    String out;
    out.reserve(SECRET_BYTES * 2);
    for (size_t i = 0; i < SECRET_BYTES; i += 4) {
        // esp_random() is a hardware RNG once the radio is up (Wi-Fi/BLE);
        // it falls back to a weaker source before that, which is why the
        // secret is only generated lazily, never in setup().
        const uint32_t word = esp_random();
        for (int b = 0; b < 4 && i + b < SECRET_BYTES; ++b) {
            const uint8_t byte = (word >> (8 * b)) & 0xFF;
            out += digits[byte >> 4];
            out += digits[byte & 0x0F];
        }
    }
    return out;
}

bool store(const String& value)
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return false;
    }
    const bool ok = prefs.putString(NVS_KEY, value) == value.length();
    prefs.end();
    return ok;
}
}

String MqttCredentials::password()
{
    Preferences prefs;
    String value;
    if (prefs.begin(NVS_NAMESPACE, true)) {
        value = prefs.isKey(NVS_KEY) ? prefs.getString(NVS_KEY, "") : "";
        prefs.end();
    }
    if (value.isEmpty()) {
        value = rotate();
    }
    return value;
}

String MqttCredentials::rotate()
{
    const String value = generate();
    if (!store(value)) {
        Serial.println("MQTT: nao foi possivel salvar a senha do broker na NVS.");
    }
    return value;
}
