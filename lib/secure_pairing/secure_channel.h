#pragma once

#include <Arduino.h>

#include "gg_ble_core.h"

// The controller's end of GG-BLE-1 at message level: it turns the lines the
// app writes into either a line to answer with or a decrypted payload, and
// encrypts what the controller has to say. It also keeps count of failed
// attempts, so guessing can't go on forever inside one pairing window.
//
// Not thread-safe: used from loop() only.
class SecureChannel {
public:
    enum class Result {
        Reply,    // `reply` holds a line to send back (hello or an error)
        Payload,  // `payload` holds the app's decrypted message
    };

    // A pairing window just opened: no session, no failures on record.
    void openWindow();
    // The client went away (or the window closed): forget the keys.
    void endSession();
    bool established() const;

    // Handles one line from the app (without the trailing newline).
    Result receive(const char* line, size_t length, String& reply, String& payload);

    // Encrypts a device message into the line to send. False when there is
    // no session: nothing is ever sent in the clear in its place.
    bool encrypt(const String& plaintext, String& line);

private:
    ggble::DeviceSession session;
    uint8_t failures = 0;
    unsigned long lockedAt = 0;

    bool locked();
    void noteFailure();
    Result acceptHello(const char* publicKey, const char* nonce, String& reply);
    Result openData(const char* sealedText, String& reply, String& payload);
};
