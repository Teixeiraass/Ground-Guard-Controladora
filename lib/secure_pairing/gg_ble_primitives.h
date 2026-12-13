#pragma once

#include <stddef.h>
#include <stdint.h>

// The cryptographic primitives GG-BLE-1 is built from. The protocol logic
// (gg_ble_core) only talks to this interface, so the same logic runs on the
// controller (mbedtls, gg_ble_primitives_mbedtls.cpp) and in the host test
// (test/host, OpenSSL), where it is checked against the reference vectors.
namespace ggble {
namespace prim {

constexpr size_t KEY_BYTES = 32;
constexpr size_t GCM_TAG_BYTES = 16;
constexpr size_t GCM_NONCE_BYTES = 12;

// X25519 (RFC 7748). The private key is clamped internally.
bool x25519Public(const uint8_t privateKey[KEY_BYTES], uint8_t publicKey[KEY_BYTES]);
bool x25519Shared(const uint8_t privateKey[KEY_BYTES], const uint8_t peerPublic[KEY_BYTES],
                  uint8_t shared[KEY_BYTES]);

bool hmacSha256(const uint8_t* key, size_t keyLength, const uint8_t* message,
                size_t messageLength, uint8_t out[KEY_BYTES]);

// AES-256-GCM. `out` receives ciphertext followed by the 16-byte tag
// (length + GCM_TAG_BYTES bytes).
bool aesGcmSeal(const uint8_t key[KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                const uint8_t* aad, size_t aadLength, const uint8_t* plaintext,
                size_t length, uint8_t* out);
// `sealed` is ciphertext followed by the tag; `out` receives
// sealedLength - GCM_TAG_BYTES bytes. False when authentication fails.
bool aesGcmOpen(const uint8_t key[KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                const uint8_t* aad, size_t aadLength, const uint8_t* sealed,
                size_t sealedLength, uint8_t* out);

// Cryptographically secure random bytes.
void randomBytes(uint8_t* out, size_t length);

}  // namespace prim
}  // namespace ggble
