#include "claim_token.h"

#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/md.h>

namespace {
constexpr const char* NVS_NAMESPACE = "claim";
constexpr const char* NVS_KEY = "token";
constexpr size_t TOKEN_BYTES = 24;  // 32 base64url chars, no padding
constexpr size_t TOKEN_CHARS = 32;

String generate()
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint8_t raw[TOKEN_BYTES];
    esp_fill_random(raw, sizeof(raw));

    String out;
    out.reserve(TOKEN_CHARS);
    for (size_t i = 0; i < TOKEN_BYTES; i += 3) {
        const uint32_t chunk = (static_cast<uint32_t>(raw[i]) << 16) |
                               (static_cast<uint32_t>(raw[i + 1]) << 8) |
                               raw[i + 2];
        out += alphabet[(chunk >> 18) & 0x3F];
        out += alphabet[(chunk >> 12) & 0x3F];
        out += alphabet[(chunk >> 6) & 0x3F];
        out += alphabet[chunk & 0x3F];
    }
    memset(raw, 0, sizeof(raw));
    return out;
}

bool isWellFormed(const String& value)
{
    if (value.length() != TOKEN_CHARS) {
        return false;
    }
    for (size_t i = 0; i < value.length(); ++i) {
        const char c = value[i];
        if (!isAlphaNumeric(c) && c != '-' && c != '_') {
            return false;
        }
    }
    return true;
}
}

String ClaimToken::token()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return "";
    }
    String value = prefs.isKey(NVS_KEY) ? prefs.getString(NVS_KEY, "") : "";
    if (!isWellFormed(value)) {
        value = generate();
        // Not stored means not usable: a token that changes on the next
        // boot would no longer match the hash the API pinned.
        if (prefs.putString(NVS_KEY, value) != value.length()) {
            Serial.println("Claim: nao foi possivel salvar o token na NVS.");
            value = "";
        }
    }
    prefs.end();
    return value;
}

String ClaimToken::hash()
{
    const String value = token();
    if (value.isEmpty()) {
        return "";
    }

    uint8_t digest[32];
    if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                   reinterpret_cast<const unsigned char*>(value.c_str()),
                   value.length(), digest) != 0) {
        return "";
    }

    static const char digits[] = "0123456789abcdef";
    String out;
    out.reserve(sizeof(digest) * 2);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        out += digits[digest[i] >> 4];
        out += digits[digest[i] & 0x0F];
    }
    return out;
}
