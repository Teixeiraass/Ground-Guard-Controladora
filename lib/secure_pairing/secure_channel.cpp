#include "secure_channel.h"

#include <ArduinoJson.h>

#include "config.h"
#include "pairing_code.h"

namespace {
constexpr uint8_t MAX_FAILURES = 5;
constexpr int PROTOCOL_VERSION = 1;

// Scratch space for one message at a time, kept off the loop task's stack.
uint8_t sealedBuffer[ggble::MAX_MESSAGE_BYTES];
uint8_t plainBuffer[ggble::MAX_MESSAGE_BYTES + 1];
char textBuffer[ggble::MAX_MESSAGE_BYTES * 4 / 3 + 8];

String errorLine(const char* reason)
{
    JsonDocument document;
    document["t"] = "error";
    document["reason"] = reason;
    String line;
    serializeJson(document, line);
    return line;
}

String base64(const uint8_t* data, size_t length)
{
    return ggble::base64Encode(data, length, textBuffer, sizeof(textBuffer)) > 0
               ? String(textBuffer)
               : String();
}
}

void SecureChannel::openWindow()
{
    endSession();
    failures = 0;
    lockedAt = 0;
}

void SecureChannel::endSession()
{
    session.reset();
    ggble::wipe(plainBuffer, sizeof(plainBuffer));
}

bool SecureChannel::established() const
{
    return session.established();
}

// After MAX_FAILURES the channel refuses everything until the window closes
// (openWindow() clears it). A window with no time limit, the one a
// controller without Wi-Fi keeps open, unlocks after PAIRING_WINDOW_MS
// instead: otherwise five bad messages from anyone in range would leave a
// new controller impossible to set up until it was power-cycled.
bool SecureChannel::locked()
{
    if (failures < MAX_FAILURES) {
        return false;
    }
    if (millis() - lockedAt >= PAIRING_WINDOW_MS) {
        failures = 0;
        return false;
    }
    return true;
}

void SecureChannel::noteFailure()
{
    endSession();
    if (failures < MAX_FAILURES && ++failures == MAX_FAILURES) {
        lockedAt = millis();
        Serial.println("Pareamento: muitas tentativas invalidas; BLE bloqueado nesta janela.");
    }
}

SecureChannel::Result SecureChannel::receive(const char* line, size_t length, String& reply,
                                             String& payload)
{
    reply = "";
    payload = "";

    if (locked()) {
        reply = errorLine("locked");
        return Result::Reply;
    }

    JsonDocument document;
    if (deserializeJson(document, line, length)) {
        noteFailure();
        reply = errorLine("bad_message");
        return Result::Reply;
    }

    const char* type = document["t"] | "";
    if (strcmp(type, "hello") == 0) {
        if ((document["v"] | 0) != PROTOCOL_VERSION) {
            noteFailure();
            reply = errorLine("bad_message");
            return Result::Reply;
        }
        return acceptHello(document["pk"] | "", document["n"] | "", reply);
    }
    if (strcmp(type, "data") == 0) {
        return openData(document["c"] | "", reply, payload);
    }

    noteFailure();
    reply = errorLine("bad_message");
    return Result::Reply;
}

SecureChannel::Result SecureChannel::acceptHello(const char* publicKey, const char* nonce,
                                                 String& reply)
{
    uint8_t appPublic[ggble::KEY_BYTES];
    uint8_t appNonce[ggble::NONCE_BYTES];
    if (!ggble::base64Decode(publicKey, strlen(publicKey), appPublic, sizeof(appPublic),
                             ggble::KEY_BYTES, nullptr) ||
        !ggble::base64Decode(nonce, strlen(nonce), appNonce, sizeof(appNonce),
                             ggble::NONCE_BYTES, nullptr)) {
        noteFailure();
        reply = errorLine("bad_message");
        return Result::Reply;
    }

    uint8_t code[PairingCode::BYTES];
    uint8_t devicePublic[ggble::KEY_BYTES];
    uint8_t deviceNonce[ggble::NONCE_BYTES];
    uint8_t mac[ggble::KEY_BYTES];
    const bool ok = PairingCode::raw(code) &&
                    session.accept(code, appPublic, appNonce, devicePublic, deviceNonce, mac);
    ggble::wipe(code, sizeof(code));
    if (!ok) {
        noteFailure();
        reply = errorLine("handshake_failed");
        return Result::Reply;
    }

    // The mac only proves this controller knows the pairing code. Whether
    // the app knows it too shows in its first encrypted message.
    JsonDocument hello;
    hello["t"] = "hello";
    hello["v"] = PROTOCOL_VERSION;
    hello["pk"] = base64(devicePublic, sizeof(devicePublic));
    hello["n"] = base64(deviceNonce, sizeof(deviceNonce));
    hello["mac"] = base64(mac, sizeof(mac));
    serializeJson(hello, reply);
    return Result::Reply;
}

SecureChannel::Result SecureChannel::openData(const char* sealedText, String& reply,
                                              String& payload)
{
    if (!session.established()) {
        noteFailure();
        reply = errorLine("bad_message");
        return Result::Reply;
    }

    size_t sealedLength = 0;
    if (!ggble::base64Decode(sealedText, strlen(sealedText), sealedBuffer, sizeof(sealedBuffer), 0,
                             &sealedLength) ||
        sealedLength < ggble::GCM_TAG_BYTES || !session.open(sealedBuffer, sealedLength, plainBuffer)) {
        // Wrong pairing code on the app's side, a replay or tampering.
        noteFailure();
        reply = errorLine("handshake_failed");
        return Result::Reply;
    }

    const size_t length = sealedLength - ggble::GCM_TAG_BYTES;
    plainBuffer[length] = '\0';
    payload = reinterpret_cast<const char*>(plainBuffer);
    ggble::wipe(plainBuffer, sizeof(plainBuffer));
    return Result::Payload;
}

bool SecureChannel::encrypt(const String& plaintext, String& line)
{
    line = "";
    const size_t length = plaintext.length();
    if (!session.established() || length + ggble::GCM_TAG_BYTES > sizeof(sealedBuffer)) {
        return false;
    }
    if (!session.seal(reinterpret_cast<const uint8_t*>(plaintext.c_str()), length, sealedBuffer)) {
        return false;
    }

    const String sealed = base64(sealedBuffer, length + ggble::GCM_TAG_BYTES);
    if (sealed.isEmpty()) {
        return false;
    }
    // Base64 needs no JSON escaping.
    line.reserve(sealed.length() + 20);
    line = "{\"t\":\"data\",\"c\":\"";
    line += sealed;
    line += "\"}";
    return true;
}
