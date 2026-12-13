#include "gg_ble_core.h"

#include <string.h>

#include "gg_ble_primitives.h"

namespace ggble {

namespace {
constexpr char INFO_PREFIX[] = "gg-ble-v1";
constexpr size_t INFO_PREFIX_BYTES = sizeof(INFO_PREFIX) - 1;
constexpr size_t INFO_BYTES = INFO_PREFIX_BYTES + 2 * KEY_BYTES + 2 * NONCE_BYTES;
constexpr size_t OKM_BYTES = 3 * KEY_BYTES;
constexpr char CONFIRM_LABEL[] = "device";
constexpr char AAD_APP_TO_DEVICE[] = "gg-ble-v1:a2d";
constexpr char AAD_DEVICE_TO_APP[] = "gg-ble-v1:d2a";
constexpr size_t AAD_BYTES = sizeof(AAD_APP_TO_DEVICE) - 1;
constexpr size_t GCM_NONCE_BYTES = 12;

constexpr char BASE64_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char BASE32_ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// HKDF-Expand (RFC 5869) with HMAC-SHA256. The ESP32 Arduino mbedtls build
// has no HKDF module, so it is spelled out here.
bool hkdfExpand(const uint8_t prk[KEY_BYTES], const uint8_t* info, size_t infoLength,
                uint8_t* okm, size_t okmLength)
{
    uint8_t block[KEY_BYTES];
    uint8_t input[KEY_BYTES + INFO_BYTES + 1];
    if (infoLength > INFO_BYTES || okmLength > 255 * KEY_BYTES) {
        return false;
    }

    size_t produced = 0;
    size_t previous = 0;
    uint8_t counter = 1;
    bool ok = true;
    while (produced < okmLength) {
        memcpy(input, block, previous);
        memcpy(input + previous, info, infoLength);
        input[previous + infoLength] = counter;
        if (!prim::hmacSha256(prk, KEY_BYTES, input, previous + infoLength + 1, block)) {
            ok = false;
            break;
        }
        const size_t take =
            okmLength - produced < KEY_BYTES ? okmLength - produced : KEY_BYTES;
        memcpy(okm + produced, block, take);
        produced += take;
        previous = KEY_BYTES;
        ++counter;
    }
    wipe(block, sizeof(block));
    wipe(input, sizeof(input));
    return ok;
}

void gcmNonce(uint64_t counter, uint8_t nonce[GCM_NONCE_BYTES])
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; ++i) {
        nonce[4 + i] = static_cast<uint8_t>(counter >> (56 - 8 * i));
    }
}

const uint8_t* aadFor(Direction direction)
{
    return reinterpret_cast<const uint8_t*>(
        direction == Direction::AppToDevice ? AAD_APP_TO_DEVICE : AAD_DEVICE_TO_APP);
}

int base64Value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
}  // namespace

bool deriveKeys(const uint8_t shared[KEY_BYTES], const uint8_t pop[POP_BYTES],
                const uint8_t appPublic[KEY_BYTES], const uint8_t devicePublic[KEY_BYTES],
                const uint8_t appNonce[NONCE_BYTES], const uint8_t deviceNonce[NONCE_BYTES],
                SessionKeys& keys)
{
    // HKDF-Extract: PRK = HMAC(salt = pairing code, ikm = shared secret).
    uint8_t prk[KEY_BYTES];
    if (!prim::hmacSha256(pop, POP_BYTES, shared, KEY_BYTES, prk)) {
        return false;
    }

    uint8_t info[INFO_BYTES];
    size_t offset = 0;
    memcpy(info + offset, INFO_PREFIX, INFO_PREFIX_BYTES);
    offset += INFO_PREFIX_BYTES;
    memcpy(info + offset, appPublic, KEY_BYTES);
    offset += KEY_BYTES;
    memcpy(info + offset, devicePublic, KEY_BYTES);
    offset += KEY_BYTES;
    memcpy(info + offset, appNonce, NONCE_BYTES);
    offset += NONCE_BYTES;
    memcpy(info + offset, deviceNonce, NONCE_BYTES);

    uint8_t okm[OKM_BYTES];
    const bool ok = hkdfExpand(prk, info, sizeof(info), okm, sizeof(okm));
    if (ok) {
        memcpy(keys.appToDevice, okm, KEY_BYTES);
        memcpy(keys.deviceToApp, okm + KEY_BYTES, KEY_BYTES);
        memcpy(keys.confirm, okm + 2 * KEY_BYTES, KEY_BYTES);
    }
    wipe(prk, sizeof(prk));
    wipe(okm, sizeof(okm));
    return ok;
}

bool deviceConfirmation(const uint8_t confirmKey[KEY_BYTES], uint8_t mac[KEY_BYTES])
{
    return prim::hmacSha256(confirmKey, KEY_BYTES,
                            reinterpret_cast<const uint8_t*>(CONFIRM_LABEL),
                            sizeof(CONFIRM_LABEL) - 1, mac);
}

bool sealMessage(const uint8_t key[KEY_BYTES], Direction direction, uint64_t counter,
                 const uint8_t* plaintext, size_t length, uint8_t* out)
{
    uint8_t nonce[GCM_NONCE_BYTES];
    gcmNonce(counter, nonce);
    return prim::aesGcmSeal(key, nonce, aadFor(direction), AAD_BYTES, plaintext, length, out);
}

bool openMessage(const uint8_t key[KEY_BYTES], Direction direction, uint64_t counter,
                 const uint8_t* sealed, size_t sealedLength, uint8_t* out)
{
    if (sealedLength < GCM_TAG_BYTES) {
        return false;
    }
    uint8_t nonce[GCM_NONCE_BYTES];
    gcmNonce(counter, nonce);
    return prim::aesGcmOpen(key, nonce, aadFor(direction), AAD_BYTES, sealed, sealedLength, out);
}

bool DeviceSession::accept(const uint8_t pop[POP_BYTES], const uint8_t appPublic[KEY_BYTES],
                           const uint8_t appNonce[NONCE_BYTES], uint8_t devicePublic[KEY_BYTES],
                           uint8_t deviceNonce[NONCE_BYTES], uint8_t mac[KEY_BYTES])
{
    // Fresh key and nonce per handshake: a recorded session can't be
    // replayed against the controller, nor decrypted later.
    uint8_t devicePrivate[KEY_BYTES];
    prim::randomBytes(devicePrivate, sizeof(devicePrivate));
    prim::randomBytes(deviceNonce, NONCE_BYTES);
    const bool ok =
        acceptWith(pop, appPublic, appNonce, devicePrivate, deviceNonce, devicePublic, mac);
    wipe(devicePrivate, sizeof(devicePrivate));
    return ok;
}

bool DeviceSession::acceptWith(const uint8_t pop[POP_BYTES],
                               const uint8_t appPublic[KEY_BYTES],
                               const uint8_t appNonce[NONCE_BYTES],
                               const uint8_t devicePrivate[KEY_BYTES],
                               const uint8_t deviceNonce[NONCE_BYTES],
                               uint8_t devicePublic[KEY_BYTES], uint8_t mac[KEY_BYTES])
{
    reset();

    uint8_t shared[KEY_BYTES];
    bool ok = prim::x25519Public(devicePrivate, devicePublic) &&
              prim::x25519Shared(devicePrivate, appPublic, shared);
    if (ok) {
        // An all-zero result means the peer sent a low-order point: the
        // "shared" secret would be known to anyone.
        uint8_t accumulator = 0;
        for (size_t i = 0; i < KEY_BYTES; ++i) {
            accumulator |= shared[i];
        }
        ok = accumulator != 0;
    }
    ok = ok && deriveKeys(shared, pop, appPublic, devicePublic, appNonce, deviceNonce, keys) &&
         deviceConfirmation(keys.confirm, mac);
    wipe(shared, sizeof(shared));

    if (!ok) {
        reset();
        return false;
    }
    ready = true;
    return true;
}

bool DeviceSession::open(const uint8_t* sealed, size_t sealedLength, uint8_t* out)
{
    if (!ready || !openMessage(keys.appToDevice, Direction::AppToDevice, receiveCounter, sealed,
                               sealedLength, out)) {
        reset();
        return false;
    }
    ++receiveCounter;
    return true;
}

bool DeviceSession::seal(const uint8_t* plaintext, size_t length, uint8_t* out)
{
    if (!ready ||
        !sealMessage(keys.deviceToApp, Direction::DeviceToApp, sendCounter, plaintext, length, out)) {
        return false;
    }
    ++sendCounter;
    return true;
}

void DeviceSession::reset()
{
    wipe(&keys, sizeof(keys));
    receiveCounter = 0;
    sendCounter = 0;
    ready = false;
}

size_t base64Encode(const uint8_t* data, size_t length, char* out, size_t capacity)
{
    const size_t needed = 4 * ((length + 2) / 3);
    if (capacity < needed + 1) {
        return 0;
    }
    size_t o = 0;
    for (size_t i = 0; i < length; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = i + 1 < length ? data[i + 1] : 0;
        const uint32_t b2 = i + 2 < length ? data[i + 2] : 0;
        const uint32_t chunk = (b0 << 16) | (b1 << 8) | b2;
        out[o++] = BASE64_ALPHABET[(chunk >> 18) & 0x3F];
        out[o++] = BASE64_ALPHABET[(chunk >> 12) & 0x3F];
        out[o++] = i + 1 < length ? BASE64_ALPHABET[(chunk >> 6) & 0x3F] : '=';
        out[o++] = i + 2 < length ? BASE64_ALPHABET[chunk & 0x3F] : '=';
    }
    out[o] = '\0';
    return o;
}

bool base64Decode(const char* text, size_t textLength, uint8_t* out, size_t capacity,
                  size_t expectedLength, size_t* decodedLength)
{
    if (textLength == 0 || textLength % 4 != 0) {
        return false;
    }
    size_t padding = 0;
    if (text[textLength - 1] == '=') ++padding;
    if (text[textLength - 2] == '=') ++padding;

    const size_t length = textLength / 4 * 3 - padding;
    if (length > capacity || (expectedLength != 0 && length != expectedLength)) {
        return false;
    }

    size_t o = 0;
    for (size_t i = 0; i < textLength; i += 4) {
        uint32_t chunk = 0;
        for (size_t j = 0; j < 4; ++j) {
            const char c = text[i + j];
            const bool isPadding = c == '=' && i + j >= textLength - padding;
            const int value = isPadding ? 0 : base64Value(c);
            if (value < 0) {
                return false;
            }
            chunk = (chunk << 6) | static_cast<uint32_t>(value);
        }
        if (o < length) out[o++] = static_cast<uint8_t>(chunk >> 16);
        if (o < length) out[o++] = static_cast<uint8_t>(chunk >> 8);
        if (o < length) out[o++] = static_cast<uint8_t>(chunk);
    }
    if (decodedLength != nullptr) {
        *decodedLength = length;
    }
    return true;
}

void base32Encode(const uint8_t* data, size_t length, char* out)
{
    size_t o = 0;
    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < length; ++i) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            out[o++] = BASE32_ALPHABET[(buffer >> (bits - 5)) & 0x1F];
            bits -= 5;
        }
    }
    if (bits > 0) {
        out[o++] = BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1F];
    }
    out[o] = '\0';
}

bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t length)
{
    uint8_t difference = 0;
    for (size_t i = 0; i < length; ++i) {
        difference |= a[i] ^ b[i];
    }
    return difference == 0;
}

void wipe(void* data, size_t length)
{
    volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
    while (length-- > 0) {
        *p++ = 0;
    }
}

}  // namespace ggble
