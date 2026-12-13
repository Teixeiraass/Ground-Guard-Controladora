// GG-BLE-1 primitives on mbedtls, as shipped with the ESP32 Arduino core.
// Built only for the controller; the host test brings its own backend.
#if defined(ARDUINO)

#include "gg_ble_primitives.h"

#include <string.h>

#include <esp_random.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>

namespace ggble {
namespace prim {

namespace {
// mbedtls blinds the scalar multiplication with this.
int rng(void*, unsigned char* out, size_t length)
{
    esp_fill_random(out, length);
    return 0;
}

// RFC 7748 clamping, then little-endian into an mbedtls integer.
int loadPrivateKey(mbedtls_mpi* d, const uint8_t privateKey[KEY_BYTES])
{
    uint8_t clamped[KEY_BYTES];
    memcpy(clamped, privateKey, KEY_BYTES);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    const int result = mbedtls_mpi_read_binary_le(d, clamped, KEY_BYTES);
    mbedtls_platform_zeroize(clamped, sizeof(clamped));
    return result;
}

bool gcmSetKey(mbedtls_gcm_context* ctx, const uint8_t key[KEY_BYTES])
{
    mbedtls_gcm_init(ctx);
    return mbedtls_gcm_setkey(ctx, MBEDTLS_CIPHER_ID_AES, key, KEY_BYTES * 8) == 0;
}
}  // namespace

bool x25519Public(const uint8_t privateKey[KEY_BYTES], uint8_t publicKey[KEY_BYTES])
{
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);

    size_t written = 0;
    const bool ok =
        mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        loadPrivateKey(&d, privateKey) == 0 &&
        mbedtls_ecp_mul(&group, &q, &d, &group.G, rng, nullptr) == 0 &&
        mbedtls_ecp_point_write_binary(&group, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &written,
                                       publicKey, KEY_BYTES) == 0 &&
        written == KEY_BYTES;

    mbedtls_ecp_point_free(&q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    return ok;
}

bool x25519Shared(const uint8_t privateKey[KEY_BYTES], const uint8_t peerPublic[KEY_BYTES],
                  uint8_t shared[KEY_BYTES])
{
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_mpi z;
    mbedtls_ecp_point peer;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&peer);

    // A low-order peer point makes compute_shared fail (zero result).
    const bool ok =
        mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        loadPrivateKey(&d, privateKey) == 0 &&
        mbedtls_ecp_point_read_binary(&group, &peer, peerPublic, KEY_BYTES) == 0 &&
        mbedtls_ecdh_compute_shared(&group, &z, &peer, &d, rng, nullptr) == 0 &&
        mbedtls_mpi_write_binary_le(&z, shared, KEY_BYTES) == 0;

    mbedtls_ecp_point_free(&peer);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    return ok;
}

bool hmacSha256(const uint8_t* key, size_t keyLength, const uint8_t* message,
                size_t messageLength, uint8_t out[KEY_BYTES])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keyLength,
                           message, messageLength, out) == 0;
}

bool aesGcmSeal(const uint8_t key[KEY_BYTES], const uint8_t nonce[GCM_NONCE_BYTES],
                const uint8_t* aad, size_t aadLength, const uint8_t* plaintext,
                size_t length, uint8_t* out)
{
    mbedtls_gcm_context ctx;
    const bool ok = gcmSetKey(&ctx, key) &&
                    mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, length, nonce,
                                              GCM_NONCE_BYTES, aad, aadLength, plaintext, out,
                                              GCM_TAG_BYTES, out + length) == 0;
    mbedtls_gcm_free(&ctx);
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
    mbedtls_gcm_context ctx;
    const bool ok = gcmSetKey(&ctx, key) &&
                    mbedtls_gcm_auth_decrypt(&ctx, length, nonce, GCM_NONCE_BYTES, aad, aadLength,
                                             sealed + length, GCM_TAG_BYTES, sealed, out) == 0;
    mbedtls_gcm_free(&ctx);
    return ok;
}

void randomBytes(uint8_t* out, size_t length)
{
    esp_fill_random(out, length);
}

}  // namespace prim
}  // namespace ggble

#endif  // ARDUINO
