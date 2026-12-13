// GG-BLE-1 primitives on OpenSSL, for the host test only. The controller
// uses lib/secure_pairing/gg_ble_primitives_mbedtls.cpp.
#include "gg_ble_primitives.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace ggble {
namespace prim {

bool x25519Public(const uint8_t privateKey[KEY_BYTES], uint8_t publicKey[KEY_BYTES])
{
    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, privateKey, KEY_BYTES);
    if (key == nullptr) {
        return false;
    }
    size_t length = KEY_BYTES;
    const bool ok = EVP_PKEY_get_raw_public_key(key, publicKey, &length) == 1 && length == KEY_BYTES;
    EVP_PKEY_free(key);
    return ok;
}

bool x25519Shared(const uint8_t privateKey[KEY_BYTES], const uint8_t peerPublic[KEY_BYTES],
                  uint8_t shared[KEY_BYTES])
{
    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, privateKey, KEY_BYTES);
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peerPublic, KEY_BYTES);
    EVP_PKEY_CTX* ctx = key != nullptr ? EVP_PKEY_CTX_new(key, nullptr) : nullptr;
    size_t length = KEY_BYTES;
    const bool ok = ctx != nullptr && peer != nullptr && EVP_PKEY_derive_init(ctx) == 1 &&
                    EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
                    EVP_PKEY_derive(ctx, shared, &length) == 1 && length == KEY_BYTES;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
    return ok;
}

bool hmacSha256(const uint8_t* key, size_t keyLength, const uint8_t* message,
                size_t messageLength, uint8_t out[KEY_BYTES])
{
    unsigned int length = 0;
    return HMAC(EVP_sha256(), key, static_cast<int>(keyLength), message, messageLength, out,
                &length) != nullptr &&
           length == KEY_BYTES;
}

bool aesGcmSeal(const uint8_t key[KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                const uint8_t* aad, size_t aadLength, const uint8_t* plaintext,
                size_t length, uint8_t* out)
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int written = 0;
    int finalLength = 0;
    const bool ok =
        ctx != nullptr && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, nullptr, &written, aad, static_cast<int>(aadLength)) == 1 &&
        EVP_EncryptUpdate(ctx, out, &written, plaintext, static_cast<int>(length)) == 1 &&
        EVP_EncryptFinal_ex(ctx, out + written, &finalLength) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_BYTES, out + length) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool aesGcmOpen(const uint8_t key[KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                const uint8_t* aad, size_t aadLength, const uint8_t* sealed,
                size_t sealedLength, uint8_t* out)
{
    if (sealedLength < GCM_TAG_BYTES) {
        return false;
    }
    const size_t length = sealedLength - GCM_TAG_BYTES;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int written = 0;
    int finalLength = 0;
    const bool ok =
        ctx != nullptr && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, nullptr, &written, aad, static_cast<int>(aadLength)) == 1 &&
        EVP_DecryptUpdate(ctx, out, &written, sealed, static_cast<int>(length)) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_BYTES,
                            const_cast<uint8_t*>(sealed + length)) == 1 &&
        EVP_DecryptFinal_ex(ctx, out + written, &finalLength) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

void randomBytes(uint8_t* out, size_t length)
{
    RAND_bytes(out, static_cast<int>(length));
}

}  // namespace prim
}  // namespace ggble
