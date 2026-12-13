#pragma once

#include <stddef.h>
#include <stdint.h>

// GG-BLE-1: the encrypted, authenticated session the app and the controller
// set up over BLE before any Wi-Fi credential is exchanged.
//
// Both ends derive the session keys from an ephemeral X25519 exchange AND
// the pairing code printed on the controller's label. Someone listening
// can't read anything; a device that doesn't know the code can't produce
// the confirmation the app checks (so a fake controller is recognised), and
// an app that doesn't know it can't produce a message the controller
// accepts (so nobody in range can provision a controller that isn't theirs).
//
// Plain C++ with no Arduino dependency: see test/host for the same code
// checked against the reference vectors on a computer.
namespace ggble {

constexpr size_t KEY_BYTES = 32;
constexpr size_t NONCE_BYTES = 16;
constexpr size_t POP_BYTES = 16;
constexpr size_t POP_TEXT_CHARS = 26;  // base32, no padding
constexpr size_t GCM_TAG_BYTES = 16;
constexpr size_t MAX_MESSAGE_BYTES = 512;

enum class Direction { AppToDevice, DeviceToApp };

struct SessionKeys {
    uint8_t appToDevice[KEY_BYTES];
    uint8_t deviceToApp[KEY_BYTES];
    uint8_t confirm[KEY_BYTES];
};

// PRK = HKDF-Extract(salt = pairing code, ikm = shared); the three keys are
// HKDF-Expand(PRK, "gg-ble-v1" || app_pk || dev_pk || app_nonce || dev_nonce).
bool deriveKeys(const uint8_t shared[KEY_BYTES], const uint8_t pop[POP_BYTES],
                const uint8_t appPublic[KEY_BYTES], const uint8_t devicePublic[KEY_BYTES],
                const uint8_t appNonce[NONCE_BYTES], const uint8_t deviceNonce[NONCE_BYTES],
                SessionKeys& keys);

// What the device sends to prove it knows the pairing code.
bool deviceConfirmation(const uint8_t confirmKey[KEY_BYTES], uint8_t mac[KEY_BYTES]);

// AES-256-GCM with the direction's key, nonce = 4 zero bytes || counter
// (big-endian), AAD = "gg-ble-v1:a2d" or "gg-ble-v1:d2a".
bool sealMessage(const uint8_t key[KEY_BYTES], Direction direction, uint64_t counter,
                 const uint8_t* plaintext, size_t length, uint8_t* out);
bool openMessage(const uint8_t key[KEY_BYTES], Direction direction, uint64_t counter,
                 const uint8_t* sealed, size_t sealedLength, uint8_t* out);

// The controller's side of one session.
class DeviceSession {
public:
    // Answers the app's hello: generates the ephemeral key and nonce,
    // derives the keys and returns what goes in the device's hello.
    bool accept(const uint8_t pop[POP_BYTES], const uint8_t appPublic[KEY_BYTES],
                const uint8_t appNonce[NONCE_BYTES], uint8_t devicePublic[KEY_BYTES],
                uint8_t deviceNonce[NONCE_BYTES], uint8_t mac[KEY_BYTES]);
    // Same, with the ephemeral key and nonce given (reference vectors).
    bool acceptWith(const uint8_t pop[POP_BYTES], const uint8_t appPublic[KEY_BYTES],
                    const uint8_t appNonce[NONCE_BYTES], const uint8_t devicePrivate[KEY_BYTES],
                    const uint8_t deviceNonce[NONCE_BYTES], uint8_t devicePublic[KEY_BYTES],
                    uint8_t mac[KEY_BYTES]);

    bool established() const { return ready; }

    // Decrypts the next app message. Any failure (wrong key, replay,
    // reordering, tampering) ends the session.
    bool open(const uint8_t* sealed, size_t sealedLength, uint8_t* out);
    // Encrypts the next device message into ciphertext || tag.
    bool seal(const uint8_t* plaintext, size_t length, uint8_t* out);

    // Forgets the keys.
    void reset();

private:
    SessionKeys keys;
    uint64_t receiveCounter = 0;
    uint64_t sendCounter = 0;
    bool ready = false;
};

// Text encodings used on the wire and on the label.
// Standard base64 with padding. Returns the encoded length (no terminator
// counted) or 0 when `capacity` (which must fit the terminator) is too small.
size_t base64Encode(const uint8_t* data, size_t length, char* out, size_t capacity);
// Returns false on malformed input or when the result isn't exactly
// `expectedLength` bytes (pass 0 to accept any length up to `capacity`).
bool base64Decode(const char* text, size_t textLength, uint8_t* out, size_t capacity,
                  size_t expectedLength, size_t* decodedLength);
// RFC 4648 base32, uppercase, no padding. `out` needs ceil(length*8/5)+1.
void base32Encode(const uint8_t* data, size_t length, char* out);

// Constant-time comparison.
bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t length);
// Overwrites memory in a way the compiler won't remove.
void wipe(void* data, size_t length);

// Runs the reference vectors through this implementation and the primitives
// underneath it. True when every value matches; otherwise selfTestFailure()
// names the first step that didn't.
bool selfTest();
const char* selfTestFailure();

}  // namespace ggble
