#include "api_client.h"

#include <WiFiClient.h>
#include <WiFiClientSecure.h>

#include "api_root_ca.h"
#include "config.h"

namespace {
constexpr char HTTPS_PREFIX[] = "https://";
constexpr uint32_t TLS_HANDSHAKE_TIMEOUT_S = 15;

constexpr bool startsWith(const char* text, const char* prefix)
{
    return *prefix == '\0' || (*text == *prefix && startsWith(text + 1, prefix + 1));
}

constexpr bool API_USES_TLS = startsWith(API_BASE_URL, HTTPS_PREFIX);

#ifdef REQUIRE_HTTPS_API
static_assert(API_USES_TLS,
              "REQUIRE_HTTPS_API: API_BASE_URL must start with https:// "
              "(set GG_API_BASE_URL for the production environment)");
#endif

// One connection at a time, from loop(): registration and OTA never overlap.
WiFiClientSecure secureClient;
WiFiClient plainClient;
bool secureClientReady = false;
}

bool ApiClient::usesTls()
{
    return API_USES_TLS;
}

bool ApiClient::begin(HTTPClient& http, const String& path)
{
    const String url = String(API_BASE_URL) + path;
    if (!API_USES_TLS) {
        return http.begin(plainClient, url);
    }

    if (!secureClientReady) {
        // The certificate must chain to one of the pinned roots and match
        // the host name. Never setInsecure(): a failed check is a failed
        // request.
        secureClient.setCACert(API_ROOT_CA_CERTS);
        secureClient.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);
        secureClientReady = true;
    }
    return http.begin(secureClient, url);
}
