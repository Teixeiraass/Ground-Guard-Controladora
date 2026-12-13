#include <string.h>

#include "gg_ble_core.h"
#include "gg_ble_primitives.h"

// Reference vectors for GG-BLE-1 (vectors.json, produced by the reference
// implementation). The app is tested against the same values, so a pass
// here means the controller and the app derive the same keys and read each
// other's messages. The keys below are test values, not secrets.
namespace ggble {

namespace {
constexpr char POP_HEX[] = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
constexpr char POP_TEXT[] = "B4PC2PCLLJUXRB4WUW2MHUXB6A";
constexpr char APP_PRIVATE_HEX[] = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4";
constexpr char DEVICE_PRIVATE_HEX[] = "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d";
constexpr char APP_PUBLIC_B64[] = "HJ/Yj0VgbZMqgMcYJK4VHRXXPnfeOOjgAIUuYU+ucBk=";
constexpr char DEVICE_PUBLIC_B64[] = "/2P+V7+/Q/o/VjYosUmvcE09tiU2nEmYNlA0empx4A4=";
constexpr char APP_NONCE_B64[] = "AAECAwQFBgcICQoLDA0ODw==";
constexpr char DEVICE_NONCE_B64[] = "8PHy8/T19vf4+fr7/P3+/w==";
constexpr char SHARED_HEX[] = "739311d35d8d3c41da4062c799a6c748808a31343facaaa7aa7e311908c1846e";
constexpr char KEY_A2D_HEX[] = "ff434957da36557b69c22e01b06ac194116375285a2854112959afb147a4aa2b";
constexpr char KEY_D2A_HEX[] = "0c15f5501c7acb2311292ba6cd75fbf79aa19f5e3af0aea6de4376d891cc17c7";
constexpr char KEY_CONFIRM_HEX[] = "9f5367852f3c86ce963ebd1fec1521c125ae8c213c1721f27a004e29a214b6e8";
constexpr char DEVICE_MAC_B64[] = "F5BJpG5MlAPjxuoDGUpfOrfQO1U4CSwPgM6HZHyee0E=";
constexpr char A2D_0_PLAIN[] = "{\"ssid\":\"Casa\",\"password\":\"senha-do-wifi\"}";
constexpr char A2D_0_SEALED_B64[] = "QZBDzPYqADxhl9eXxnl0pQpYDbNIEabuJKJzFfm9RIZRcpyuCa/j7tcrUZONs3efILpIzFHUba+yOg==";
constexpr char D2A_0_PLAIN[] = "{\"status\":\"connecting\"}";
constexpr char D2A_0_SEALED_B64[] = "aYUzlKkKYCkJ6hmilnuACdSWxzU3ZEpAbTncQJNw8c32C7M/7uew";
constexpr char D2A_1_PLAIN[] = "{\"status\":\"saved\",\"mqtt_password\":\"f3b1c9d27a5e48c0b6d1e2f3a4b5c6d7\",\"claim_token\":\"kT9xLm2Qw7Zr4Yb8Nc3Vd6Hs1Jf5Gp0A\"}";
constexpr char D2A_1_SEALED_B64[] =
    "d6IEn17KZ1zjDshdtzl2eF/03Nt5+5UOG6HDh+6/CsU9Z4GvO+74XrZsGvMSR70qWWo4JLuUmx6vx1VKCiR/jGfjh1W+EOwpahd6L/CA/aXQMWVatum2/yIdpNHz9egR3NYcBbfKFyI2UGGcdS4hvEVcMexE1CswYvMaOoq3IB+HFq01ooc=";

const char* failure = nullptr;

bool fail(const char* step)
{
    failure = step;
    return false;
}

int hexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

bool fromHex(const char* hex, uint8_t* out, size_t length)
{
    if (strlen(hex) != length * 2) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        const int high = hexValue(hex[2 * i]);
        const int low = hexValue(hex[2 * i + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        out[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

bool fromBase64(const char* text, uint8_t* out, size_t capacity, size_t expected,
                size_t* length = nullptr)
{
    return base64Decode(text, strlen(text), out, capacity, expected, length);
}

bool matchesBase64(const uint8_t* data, size_t length, const char* expected)
{
    char encoded[MAX_MESSAGE_BYTES];
    return base64Encode(data, length, encoded, sizeof(encoded)) == strlen(expected) &&
           strcmp(encoded, expected) == 0;
}
}  // namespace

const char* selfTestFailure()
{
    return failure;
}

bool selfTest()
{
    failure = nullptr;

    uint8_t pop[POP_BYTES];
    uint8_t appPrivate[KEY_BYTES];
    uint8_t devicePrivate[KEY_BYTES];
    uint8_t appPublic[KEY_BYTES];
    uint8_t appNonce[NONCE_BYTES];
    uint8_t deviceNonce[NONCE_BYTES];
    uint8_t expected[KEY_BYTES];
    if (!fromHex(POP_HEX, pop, sizeof(pop)) ||
        !fromHex(APP_PRIVATE_HEX, appPrivate, sizeof(appPrivate)) ||
        !fromHex(DEVICE_PRIVATE_HEX, devicePrivate, sizeof(devicePrivate)) ||
        !fromBase64(APP_PUBLIC_B64, appPublic, sizeof(appPublic), KEY_BYTES) ||
        !fromBase64(APP_NONCE_B64, appNonce, sizeof(appNonce), NONCE_BYTES) ||
        !fromBase64(DEVICE_NONCE_B64, deviceNonce, sizeof(deviceNonce), NONCE_BYTES)) {
        return fail("decoding the vectors");
    }

    // Encodings.
    char popText[POP_TEXT_CHARS + 1];
    base32Encode(pop, sizeof(pop), popText);
    if (strcmp(popText, POP_TEXT) != 0) {
        return fail("base32 of the pairing code");
    }

    // X25519: public keys and the shared secret, from both ends.
    uint8_t computed[KEY_BYTES];
    if (!prim::x25519Public(appPrivate, computed) ||
        !equalConstantTime(computed, appPublic, KEY_BYTES)) {
        return fail("X25519 public key (app)");
    }
    uint8_t devicePublic[KEY_BYTES];
    if (!prim::x25519Public(devicePrivate, devicePublic) ||
        !matchesBase64(devicePublic, KEY_BYTES, DEVICE_PUBLIC_B64)) {
        return fail("X25519 public key (device)");
    }
    uint8_t shared[KEY_BYTES];
    if (!fromHex(SHARED_HEX, expected, KEY_BYTES) ||
        !prim::x25519Shared(devicePrivate, appPublic, shared) ||
        !equalConstantTime(shared, expected, KEY_BYTES)) {
        return fail("X25519 shared secret (device side)");
    }
    if (!prim::x25519Shared(appPrivate, devicePublic, computed) ||
        !equalConstantTime(computed, expected, KEY_BYTES)) {
        return fail("X25519 shared secret (app side)");
    }

    // Key schedule.
    SessionKeys keys;
    if (!deriveKeys(shared, pop, appPublic, devicePublic, appNonce, deviceNonce, keys)) {
        return fail("key derivation");
    }
    if (!fromHex(KEY_A2D_HEX, expected, KEY_BYTES) ||
        !equalConstantTime(keys.appToDevice, expected, KEY_BYTES)) {
        return fail("app-to-device key");
    }
    if (!fromHex(KEY_D2A_HEX, expected, KEY_BYTES) ||
        !equalConstantTime(keys.deviceToApp, expected, KEY_BYTES)) {
        return fail("device-to-app key");
    }
    if (!fromHex(KEY_CONFIRM_HEX, expected, KEY_BYTES) ||
        !equalConstantTime(keys.confirm, expected, KEY_BYTES)) {
        return fail("confirmation key");
    }

    // The whole device side, as the firmware runs it.
    DeviceSession session;
    uint8_t sessionPublic[KEY_BYTES];
    uint8_t mac[KEY_BYTES];
    if (!session.acceptWith(pop, appPublic, appNonce, devicePrivate, deviceNonce, sessionPublic,
                            mac) ||
        !equalConstantTime(sessionPublic, devicePublic, KEY_BYTES) ||
        !matchesBase64(mac, KEY_BYTES, DEVICE_MAC_B64)) {
        return fail("device hello (public key and confirmation)");
    }

    uint8_t sealed[MAX_MESSAGE_BYTES];
    uint8_t plain[MAX_MESSAGE_BYTES];
    size_t sealedLength = 0;

    if (!fromBase64(A2D_0_SEALED_B64, sealed, sizeof(sealed), 0, &sealedLength) ||
        !session.open(sealed, sealedLength, plain) ||
        sealedLength - GCM_TAG_BYTES != strlen(A2D_0_PLAIN) ||
        memcmp(plain, A2D_0_PLAIN, strlen(A2D_0_PLAIN)) != 0) {
        return fail("decrypting the app's first message");
    }

    if (!session.seal(reinterpret_cast<const uint8_t*>(D2A_0_PLAIN), strlen(D2A_0_PLAIN), sealed) ||
        !matchesBase64(sealed, strlen(D2A_0_PLAIN) + GCM_TAG_BYTES, D2A_0_SEALED_B64)) {
        return fail("encrypting the device's first message");
    }
    if (!session.seal(reinterpret_cast<const uint8_t*>(D2A_1_PLAIN), strlen(D2A_1_PLAIN), sealed) ||
        !matchesBase64(sealed, strlen(D2A_1_PLAIN) + GCM_TAG_BYTES, D2A_1_SEALED_B64)) {
        return fail("encrypting the device's second message (counter 1)");
    }

    // What must be refused.
    if (!fromBase64(A2D_0_SEALED_B64, sealed, sizeof(sealed), 0, &sealedLength)) {
        return fail("decoding the vectors");
    }
    if (session.open(sealed, sealedLength, plain)) {
        return fail("a replayed message was accepted");
    }
    if (session.established()) {
        return fail("the session survived a failed decryption");
    }

    DeviceSession tampering;
    if (!tampering.acceptWith(pop, appPublic, appNonce, devicePrivate, deviceNonce, sessionPublic,
                              mac)) {
        return fail("second session");
    }
    sealed[0] ^= 0x01;
    if (tampering.open(sealed, sealedLength, plain)) {
        return fail("a tampered message was accepted");
    }

    // A different pairing code must give a different confirmation and
    // refuse the app's message.
    uint8_t otherPop[POP_BYTES];
    memcpy(otherPop, pop, sizeof(pop));
    otherPop[0] ^= 0x80;
    DeviceSession wrongCode;
    uint8_t otherMac[KEY_BYTES];
    sealed[0] ^= 0x01;
    if (!wrongCode.acceptWith(otherPop, appPublic, appNonce, devicePrivate, deviceNonce,
                              sessionPublic, otherMac) ||
        equalConstantTime(otherMac, mac, KEY_BYTES) ||
        wrongCode.open(sealed, sealedLength, plain)) {
        return fail("a wrong pairing code was not told apart");
    }

    // A low-order point (all zeros) as the peer's public key.
    uint8_t zeroPoint[KEY_BYTES] = {0};
    DeviceSession lowOrder;
    if (lowOrder.acceptWith(pop, zeroPoint, appNonce, devicePrivate, deviceNonce, sessionPublic,
                            otherMac)) {
        return fail("an all-zero public key was accepted");
    }

    return true;
}

}  // namespace ggble
