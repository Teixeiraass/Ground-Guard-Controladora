#include "api_registration.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>

#include "api_client.h"
#include "claim_token.h"
#include "config.h"

namespace {
constexpr uint32_t HTTP_TIMEOUT_MS = 8000;
}

int ApiRegistration::registerController(const String& deviceUid, const String& deviceName)
{
    // Without the hash the API can't tell the real controller from someone
    // who only knows its UID, so there is nothing useful to register.
    const String claimHash = ClaimToken::hash();
    if (claimHash.isEmpty()) {
        Serial.println("Registro na API cancelado: token de posse indisponivel.");
        return -1;
    }

    HTTPClient http;
    http.setTimeout(HTTP_TIMEOUT_MS);
    if (!ApiClient::begin(http, "/api/v1/controller-devices/register")) {
        Serial.println("Registro na API cancelado: conexao nao pode ser preparada.");
        return -1;
    }
    http.addHeader("Content-Type", "application/json");

    JsonDocument document;
    document["device_uid"] = deviceUid;
    document["name"] = deviceName;
    document["firmware_version"] = FIRMWARE_VERSION;
    document["firmware_build"] = FIRMWARE_BUILD;
    document["claim_hash"] = claimHash;

    String body;
    serializeJson(document, body);

    const int statusCode = http.POST(body);
    Serial.printf("Registro na API: device_uid=%s resultado=%d\n",
                  deviceUid.c_str(), statusCode);
    if (statusCode == 409) {
        Serial.println("Registro na API: este UID ja tem outro token de posse registrado.");
    }
    http.end();
    return statusCode;
}
