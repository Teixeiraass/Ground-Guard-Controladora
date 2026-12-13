#include "ota_updater.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <Update.h>
#include <WiFi.h>
#include <esp_ota_ops.h>
#include <esp_system.h>
#include <mbedtls/base64.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>

#include "api_client.h"
#include "config.h"
#include "firmware_signing_key.h"
#include "watchdog.h"

namespace {
constexpr const char* NVS_NAMESPACE = "ota";
constexpr uint8_t MAX_UNCONFIRMED_BOOTS = 3;
constexpr uint32_t HTTP_TIMEOUT_MS = 15000;
constexpr unsigned long STALL_TIMEOUT_MS = 20000;
constexpr unsigned long STABLE_UPTIME_MS = 5UL * 60UL * 1000UL;
constexpr size_t CHUNK_SIZE = 2048;
constexpr size_t MAX_SIGNATURE_LEN = 80;  // DER ECDSA P-256 is at most 72 bytes
constexpr const char* FIRMWARE_PATH_PREFIX = "/api/v1/firmware/";

// Static: keeps 2 KB off the loop task's 8 KB stack.
uint8_t downloadBuffer[CHUNK_SIZE];

// Avoids touching NVS on every loop() once nothing is pending.
bool stabilityChecked = false;

String toHex(const uint8_t* bytes, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    String out;
    out.reserve(length * 2);
    for (size_t i = 0; i < length; ++i) {
        out += digits[bytes[i] >> 4];
        out += digits[bytes[i] & 0x0F];
    }
    return out;
}

void markPending(const String& version)
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return;
    }
    prefs.putBool("pending", true);
    prefs.putString("target", version);
    prefs.putUChar("boots", 0);
    prefs.end();
}

void clearPending()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return;
    }
    prefs.putBool("pending", false);
    prefs.putUChar("boots", 0);
    prefs.remove("target");
    prefs.end();
}

// Only crashes count towards rollback; a normal power cycle or a router
// outage must never send a healthy image back to the previous one.
bool isCrashReset(esp_reset_reason_t reason)
{
    return reason == ESP_RST_PANIC || reason == ESP_RST_INT_WDT ||
           reason == ESP_RST_TASK_WDT || reason == ESP_RST_WDT;
}

// Strict MAJOR.MINOR.PATCH, digits only. Anything else is not a version we
// would ever publish, so it is rejected rather than guessed at.
bool parseVersion(const String& text, uint32_t out[3])
{
    size_t part = 0;
    uint32_t value = 0;
    size_t digits = 0;
    for (size_t i = 0; i <= text.length(); ++i) {
        const char c = i < text.length() ? text[i] : '.';
        if (c >= '0' && c <= '9') {
            if (++digits > 6) {
                return false;
            }
            value = value * 10 + static_cast<uint32_t>(c - '0');
            continue;
        }
        if (c != '.' || digits == 0 || part >= 3) {
            return false;
        }
        out[part++] = value;
        value = 0;
        digits = 0;
    }
    return part == 3;
}

// <0, 0, >0 like strcmp. Both must already be valid versions.
int compareVersions(const uint32_t a[3], const uint32_t b[3])
{
    for (size_t i = 0; i < 3; ++i) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

// Highest version this controller has ever run successfully. It only goes
// up, so an old (validly signed) release can't be installed again even
// after a USB flash put an older FIRMWARE_VERSION on the board.
String readMinVersion()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, true)) {
        return "";
    }
    const String value = prefs.isKey("min_ver") ? prefs.getString("min_ver", "") : "";
    prefs.end();
    return value;
}

void raiseMinVersion(const String& version)
{
    uint32_t candidate[3];
    if (!parseVersion(version, candidate)) {
        return;
    }
    const String stored = readMinVersion();
    uint32_t current[3];
    if (parseVersion(stored, current) && compareVersions(candidate, current) <= 0) {
        return;
    }
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return;
    }
    prefs.putString("min_ver", version);
    prefs.end();
}

// What the release signature covers. Signing the version and size together
// with the image hash is what stops a manifest from pairing a new version
// number with an old signed image (a downgrade), or lying about the size.
// Must match the API byte for byte:
//   "ground-guard-firmware-v1\n{version}\n{sha256 hex}\n{size}\n"
bool manifestDigest(const String& version, const String& sha256Hex, int size, uint8_t out[32])
{
    String canonical;
    canonical.reserve(128);
    canonical += "ground-guard-firmware-v1\n";
    canonical += version;
    canonical += '\n';
    canonical += sha256Hex;
    canonical += '\n';
    canonical += String(size);
    canonical += '\n';
    return mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                      reinterpret_cast<const unsigned char*>(canonical.c_str()),
                      canonical.length(), out) == 0;
}

// The manifest's sha256 travels over the same channel as the image, so by
// itself it only catches corruption. The signature is what proves the
// release (this version, this image, this size) came from us: verified
// against the public key compiled into this firmware.
bool verifySignature(const uint8_t* digest, const String& signatureB64)
{
    uint8_t signature[MAX_SIGNATURE_LEN];
    size_t signatureLen = 0;
    if (mbedtls_base64_decode(signature, sizeof(signature), &signatureLen,
                              reinterpret_cast<const unsigned char*>(signatureB64.c_str()),
                              signatureB64.length()) != 0) {
        return false;
    }

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    bool valid = false;
    if (mbedtls_pk_parse_public_key(
            &pk,
            reinterpret_cast<const unsigned char*>(FIRMWARE_SIGNING_PUBLIC_KEY),
            sizeof(FIRMWARE_SIGNING_PUBLIC_KEY)) == 0) {
        valid = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, digest, 32,
                                  signature, signatureLen) == 0;
    }
    mbedtls_pk_free(&pk);
    return valid;
}
}

void OtaUpdater::guardBoot()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return;
    }
    if (!prefs.getBool("pending", false)) {
        prefs.end();
        stabilityChecked = true;
        // Not on trial, so this image is one that works.
        raiseMinVersion(FIRMWARE_VERSION);
        return;
    }

    const esp_reset_reason_t reason = esp_reset_reason();
    if (!isCrashReset(reason)) {
        Serial.printf("OTA: imagem nova ainda nao confirmada (reset=%d, nao conta)\n", reason);
        prefs.end();
        return;
    }

    const uint8_t boots = prefs.getUChar("boots", 0) + 1;
    prefs.putUChar("boots", boots);
    Serial.printf("OTA: imagem nova travou (reset=%d, %u de %u)\n",
                  reason, boots, MAX_UNCONFIRMED_BOOTS);

    if (boots < MAX_UNCONFIRMED_BOOTS) {
        prefs.end();
        return;
    }

    // With two OTA slots, the "next" slot from the running one is the
    // image that was running before this update.
    const esp_partition_t* running = esp_ota_get_running_partition();
    const esp_partition_t* previous = esp_ota_get_next_update_partition(running);
    const String target = prefs.isKey("target") ? prefs.getString("target", "") : "";

    prefs.putBool("pending", false);
    prefs.putUChar("boots", 0);
    prefs.remove("target");

    if (previous != nullptr && esp_ota_set_boot_partition(previous) == ESP_OK) {
        prefs.putString("rolled_back", target);
        prefs.end();
        Serial.println("OTA: imagem nova falhou repetidamente; voltando para a anterior.");
        delay(200);
        ESP.restart();
    }

    prefs.end();
    Serial.println("OTA: rollback indisponivel; mantendo a imagem atual.");
}

void OtaUpdater::confirmIfStable()
{
    if (stabilityChecked || millis() < STABLE_UPTIME_MS) {
        return;
    }
    stabilityChecked = true;

    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return;
    }
    if (prefs.getBool("pending", false)) {
        // Stop rollback but keep "target" for the SUCCESS report.
        prefs.putBool("pending", false);
        prefs.putUChar("boots", 0);
        Serial.println("OTA: imagem nova estavel por 5 minutos; confirmada.");
        esp_ota_mark_app_valid_cancel_rollback();
        prefs.end();
        raiseMinVersion(FIRMWARE_VERSION);
        return;
    }
    prefs.end();
}

String OtaUpdater::takeConfirmedTarget()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return "";
    }
    // "target" outlives "pending" when confirmIfStable() ran first.
    const String target = prefs.isKey("target") ? prefs.getString("target", "") : "";
    if (target.isEmpty()) {
        prefs.end();
        return "";
    }
    prefs.putBool("pending", false);
    prefs.putUChar("boots", 0);
    prefs.remove("target");
    prefs.end();
    stabilityChecked = true;

    esp_ota_mark_app_valid_cancel_rollback();
    raiseMinVersion(FIRMWARE_VERSION);
    return target;
}

String OtaUpdater::takeRolledBackTarget()
{
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) {
        return "";
    }
    const String target = prefs.isKey("rolled_back") ? prefs.getString("rolled_back", "") : "";
    if (!target.isEmpty()) {
        prefs.remove("rolled_back");
    }
    prefs.end();
    return target;
}

void OtaUpdater::run(const String& expectedVersion, OtaReport report, OtaKeepAlive keepAlive)
{
    HTTPClient http;
    http.setTimeout(HTTP_TIMEOUT_MS);

    // 1. Manifest: what to install and how to verify it.
    if (!ApiClient::begin(http, "/api/v1/firmware/manifest")) {
        report("FAILED", expectedVersion, "manifest_unavailable");
        return;
    }
    const int manifestCode = http.GET();
    if (manifestCode != HTTP_CODE_OK) {
        Serial.printf("OTA: manifesto indisponivel (%d)\n", manifestCode);
        http.end();
        report("FAILED", expectedVersion, "manifest_unavailable");
        return;
    }

    JsonDocument manifest;
    const DeserializationError parseError = deserializeJson(manifest, http.getString());
    http.end();
    if (parseError) {
        report("FAILED", expectedVersion, "invalid_manifest");
        return;
    }

    const String version = manifest["version"] | "";
    const String signature = manifest["signature"] | "";
    const String path = manifest["path"] | "";
    const int size = manifest["size"] | 0;

    String sha256 = manifest["sha256"] | "";
    sha256.toLowerCase();

    uint32_t offered[3];
    uint32_t running[3];
    if (!parseVersion(version, offered) || !parseVersion(FIRMWARE_VERSION, running) ||
        sha256.length() != 64 || size <= 0) {
        report("FAILED", expectedVersion, "invalid_manifest");
        return;
    }
    if (version == FIRMWARE_VERSION) {
        report("UP_TO_DATE", version, nullptr);
        return;
    }
    if (!expectedVersion.isEmpty() && version != expectedVersion) {
        report("FAILED", expectedVersion, "version_mismatch");
        return;
    }
    // Updates only ever go forward: newer than what is running AND newer
    // than anything this controller has run before. The version is part of
    // what the signature covers (checked after the download), so it can't
    // be faked to slip an old image past this.
    uint32_t minimum[3];
    const bool hasMinimum = parseVersion(readMinVersion(), minimum);
    if (compareVersions(offered, running) <= 0 ||
        (hasMinimum && compareVersions(offered, minimum) <= 0)) {
        report("FAILED", version, "downgrade_rejected");
        return;
    }
    // Fail closed: an unsigned image is never installed.
    if (signature.isEmpty()) {
        report("FAILED", version, "missing_signature");
        return;
    }
    // Only ever download from the configured API host.
    if (!path.startsWith(FIRMWARE_PATH_PREFIX)) {
        report("FAILED", version, "invalid_download_path");
        return;
    }

    // 2. Download straight into the inactive OTA slot, hashing as we go.
    report("DOWNLOADING", version, nullptr);
    Serial.printf("OTA: baixando versao %s (%d bytes)\n", version.c_str(), size);

    if (!ApiClient::begin(http, path)) {
        report("FAILED", version, "download_failed");
        return;
    }
    const int downloadCode = http.GET();
    if (downloadCode != HTTP_CODE_OK) {
        http.end();
        report("FAILED", version, "download_failed");
        return;
    }
    if (http.getSize() != size) {
        http.end();
        report("FAILED", version, "size_mismatch");
        return;
    }
    if (!Update.begin(size, U_FLASH)) {
        http.end();
        report("FAILED", version, "no_space");
        return;
    }

    mbedtls_md_context_t hashCtx;
    mbedtls_md_init(&hashCtx);
    mbedtls_md_setup(&hashCtx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
    mbedtls_md_starts(&hashCtx);

    WiFiClient* stream = http.getStreamPtr();
    int remaining = size;
    unsigned long lastData = millis();
    bool writeError = false;

    while (remaining > 0 && http.connected()) {
        const size_t available = stream->available();
        if (available == 0) {
            if (millis() - lastData > STALL_TIMEOUT_MS) {
                break;
            }
            keepAlive();
            Watchdog::feed();
            delay(5);
            continue;
        }

        const size_t toRead = min(min(available, CHUNK_SIZE), (size_t)remaining);
        const int read = stream->readBytes(downloadBuffer, toRead);
        if (read <= 0) {
            continue;
        }
        mbedtls_md_update(&hashCtx, downloadBuffer, read);
        if (Update.write(downloadBuffer, read) != (size_t)read) {
            writeError = true;
            break;
        }
        remaining -= read;
        lastData = millis();
        keepAlive();
        // Fed only while bytes arrive or the stall timer runs: a download
        // that truly hangs still ends in STALL_TIMEOUT_MS, then a reset.
        Watchdog::feed();
    }
    http.end();

    uint8_t digest[32];
    mbedtls_md_finish(&hashCtx, digest);
    mbedtls_md_free(&hashCtx);

    if (writeError || remaining > 0) {
        Update.abort();
        report("FAILED", version, writeError ? "flash_write_failed" : "download_incomplete");
        return;
    }

    // 3. Never boot an image whose hash doesn't match the manifest...
    if (toHex(digest, sizeof(digest)) != sha256) {
        Update.abort();
        report("FAILED", version, "sha256_mismatch");
        return;
    }

    // ...nor a release (version + that hash + that size) we didn't sign.
    uint8_t signedDigest[32];
    if (!manifestDigest(version, sha256, size, signedDigest) ||
        !verifySignature(signedDigest, signature)) {
        Update.abort();
        report("FAILED", version, "invalid_signature");
        return;
    }

    // Pending is recorded before end() switches the boot partition, so a
    // power loss in between still leaves the new image guarded by rollback.
    markPending(version);
    if (!Update.end()) {
        clearPending();
        report("FAILED", version, Update.errorString());
        return;
    }

    Serial.printf("OTA: versao %s gravada; reiniciando.\n", version.c_str());
    delay(500);
    ESP.restart();
}
