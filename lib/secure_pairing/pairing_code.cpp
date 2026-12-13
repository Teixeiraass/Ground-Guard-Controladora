#include "pairing_code.h"

#include <Preferences.h>
#include <esp_random.h>

#include "gg_ble_core.h"

namespace {
constexpr const char* NVS_NAMESPACE = "pair";
constexpr const char* NVS_KEY = "pop";
constexpr size_t MAX_COMMAND_CHARS = 32;

char commandBuffer[MAX_COMMAND_CHARS + 1];
size_t commandLength = 0;
// The current line is too long to be a command: ignore it up to its end.
bool commandOverflow = false;

void runCommand(const char* command, const String& deviceUid)
{
    if (strcmp(command, "pairing-code") == 0) {
        const String label = PairingCode::label(deviceUid);
        if (label.isEmpty()) {
            Serial.println("PAIRING_LABEL_ERROR codigo de pareamento indisponivel");
        } else {
            Serial.printf("PAIRING_LABEL %s\n", label.c_str());
        }
    } else if (strcmp(command, "pairing-selftest") == 0) {
        if (ggble::selfTest()) {
            Serial.println("GG-BLE-1 self-test: PASS");
        } else {
            Serial.printf("GG-BLE-1 self-test: FAIL (%s)\n", ggble::selfTestFailure());
        }
    }
}
}

bool PairingCode::raw(uint8_t out[BYTES])
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return false;
    }

    bool ok = prefs.getBytesLength(NVS_KEY) == BYTES && prefs.getBytes(NVS_KEY, out, BYTES) == BYTES;
    if (!ok) {
        esp_fill_random(out, BYTES);
        // Not stored means not usable: a code that changes on the next boot
        // would no longer match the label.
        ok = prefs.putBytes(NVS_KEY, out, BYTES) == BYTES;
        if (!ok) {
            Serial.println("Pareamento: nao foi possivel salvar o codigo na NVS.");
            ggble::wipe(out, BYTES);
        }
    }
    prefs.end();
    return ok;
}

String PairingCode::label(const String& deviceUid)
{
    uint8_t code[BYTES];
    if (!raw(code)) {
        return "";
    }
    char text[ggble::POP_TEXT_CHARS + 1];
    ggble::base32Encode(code, sizeof(code), text);
    ggble::wipe(code, sizeof(code));

    String label = "GG1:" + deviceUid + ":" + text;
    ggble::wipe(text, sizeof(text));
    return label;
}

void PairingCode::serviceSerial(const String& deviceUid)
{
    while (Serial.available() > 0) {
        const char c = static_cast<char>(Serial.read());
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            commandBuffer[commandLength] = '\0';
            if (commandLength > 0 && !commandOverflow) {
                runCommand(commandBuffer, deviceUid);
            }
            commandLength = 0;
            commandOverflow = false;
        } else if (commandLength < MAX_COMMAND_CHARS) {
            commandBuffer[commandLength++] = c;
        } else {
            commandOverflow = true;
        }
    }
}
