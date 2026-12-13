#include "mqtt_client.h"

#include <ArduinoJson.h>
#include <Preferences.h>

#include "api_registration.h"
#include "config.h"
#include "mqtt_credentials.h"
#include "ota_updater.h"
#include "provisioning.h"
#include "status_led.h"
#include "wifi_manager.h"

extern StatusLed statusLed;

namespace {
constexpr unsigned long STATE_HEARTBEAT_INTERVAL_MS = 30000;
constexpr unsigned long TELEMETRY_INTERVAL_MS = 30000;
// A TLS handshake blocks for a second or more; don't retry every loop().
constexpr unsigned long RECONNECT_INTERVAL_MS = 5000;
// Refusals in a row before the controller assumes the broker doesn't know
// its password (never claimed with it, or the claim failed) and reopens BLE
// so the owner can pair it again.
constexpr uint8_t AUTH_FAILURES_BEFORE_PAIRING = 3;

String normalizeDeviceUid(const String& value)
{
    String normalized = value;
    normalized.replace(":", "");
    normalized.replace(" ", "");
    normalized.toUpperCase();
    return normalized;
}
}

MqttClient* MqttClient::instance = nullptr;

MqttClient::MqttClient(
    Client& networkClient,
    WifiManager& wifiManager,
    Provisioning& provisioningManager)
    : client(networkClient), wifi(wifiManager), provisioning(provisioningManager)
{
    instance = this;
}

void MqttClient::begin()
{
    // This is the firmware device identity, not the OS Bluetooth identity.
    deviceUID = normalizeDeviceUid(WiFi.macAddress());
    Serial.printf("device_uid=%s\n", deviceUID.c_str());
    pinMode(IRRIGATION_LED_PIN, OUTPUT);
    Preferences preferences;
    if (preferences.begin("irrigation", true)) {
        irrigationActive = preferences.getBool("active", false);
        preferences.end();
    }
    setIrrigationState(irrigationActive);
    client.setServer(MQTT_HOST, MQTT_PORT);
    client.setCallback(callback);
}

void MqttClient::loop()
{
    if (provisioning.takeCompleted()) {
        // The broker password just changed and only starts working once the
        // owner's claim reaches the API. Start counting refusals from zero,
        // let the recovery window be offered again, and give the claim a
        // moment before the next login attempt.
        authFailures = 0;
        authPairingOffered = false;
        lastReconnectAttempt = millis();
    }

    // Before the connectivity checks: the limit matters most when the
    // controller is offline and a STOP can't reach it.
    enforceIrrigationLimit();

    if (!wifi.isConnected()) {
        if (lastWifiConnected) {
            Serial.printf("Wi-Fi status=OFFLINE device_uid=%s\n", deviceUID.c_str());
        }
        if (client.connected()) {
            publishState(false);
            client.disconnect();
            Serial.println("MQTT desconectado: Wi-Fi indisponivel.");
        }
        lastWifiConnected = false;
        lastMqttConnected = false;
        if (provisioning.isRequired()) {
            statusLed.setState(StatusLedState::Provisioning);
        } else {
            statusLed.setState(StatusLedState::Connecting);
        }
        return;
    }

    if (!lastWifiConnected) {
        Serial.printf("Wi-Fi status=ONLINE device_uid=%s ip=%s ssid=%s\n",
                      deviceUID.c_str(), WiFi.localIP().toString().c_str(),
                      WiFi.SSID().c_str());
        lastWifiConnected = true;
        statusLed.setState(StatusLedState::WifiConnected);
        registerController();
        // BLE stays closed on reconnects: an open window lets anyone nearby
        // rewrite the Wi-Fi credentials. Re-pairing needs PAIRING_START.
        if (provisioning.isRequired() && !provisioning.isActive()) {
            provisioning.start(PAIRING_WINDOW_MS);
        }
    }

    reconnect();
    client.loop();
    OtaUpdater::confirmIfStable();

    const bool mqttConnected = client.connected();
    if (mqttConnected && otaRequested && !otaRunning) {
        otaRequested = false;
        otaRunning = true;
        startOtaUpdate(otaRequestedVersion);
        otaRunning = false;
    }

    if (mqttConnected && !lastMqttConnected) {
        publishState(true);
        publishTelemetry();
        reportOtaBootResult();
        lastState = millis();
        lastTelemetry = millis();
    }

    if (mqttConnected && millis() - lastState >= STATE_HEARTBEAT_INTERVAL_MS) {
        lastState = millis();
        publishState(true);
    }

    if (mqttConnected && millis() - lastTelemetry >= TELEMETRY_INTERVAL_MS) {
        lastTelemetry = millis();
        publishTelemetry();
    }

    lastMqttConnected = mqttConnected;
}

void MqttClient::registerController()
{
    ApiRegistration::registerController(deviceUID, provisioning.deviceName());
}

void MqttClient::reconnect()
{
    if (client.connected()) {
        return;
    }
    if (lastReconnectAttempt != 0 && millis() - lastReconnectAttempt < RECONNECT_INTERVAL_MS) {
        return;
    }
    lastReconnectAttempt = millis();

    const String stateTopic = topic("state");
    const char* willPayload =
        "{\"status\":\"OFFLINE\",\"is_online\":false,\"is_irrigating\":false}";
    // username = client id = UID: the broker pins this password to that id.
    // Until the owner's claim registers the password, the broker refuses
    // the login (state 5) and this keeps retrying.
    const String password = MqttCredentials::password();
    const bool connected = client.connect(
        deviceUID.c_str(),
        deviceUID.c_str(),
        password.c_str(),
        stateTopic.c_str(),
        1,
        true,
        willPayload);

    if (!connected) {
        const int state = client.state();
        Serial.printf("MQTT status=OFFLINE erro=%d device_uid=%s\n",
                      state, deviceUID.c_str());
        statusLed.setState(StatusLedState::Error);

        if (state == MQTT_CONNECT_BAD_CREDENTIALS || state == MQTT_CONNECT_UNAUTHORIZED) {
            if (authFailures < 255) {
                ++authFailures;
            }
            // PAIRING_START can't reach a controller the broker refuses, so
            // this is the only way back. Once per boot: a window that keeps
            // reopening would leave the Wi-Fi settings writable indefinitely.
            if (authFailures >= AUTH_FAILURES_BEFORE_PAIRING && !authPairingOffered &&
                !provisioning.isActive()) {
                authPairingOffered = true;
                Serial.println("MQTT: broker recusou a senha; abrindo BLE para reparear pelo app.");
                provisioning.start(PAIRING_WINDOW_MS);
            }
        }
        return;
    }
    authFailures = 0;

    const String commandsTopic = topic("commands");
    const bool subscribed = client.subscribe(commandsTopic.c_str());
    Serial.printf("MQTT status=ONLINE device_uid=%s assinatura=%s [%s]\n",
                  deviceUID.c_str(), commandsTopic.c_str(),
                  subscribed ? "OK" : "ERRO");
    statusLed.setState(subscribed ? StatusLedState::Ready : StatusLedState::Error);
}

void MqttClient::callback(char* receivedTopic, byte* payload, unsigned int length)
{
    if (instance == nullptr) {
        return;
    }

    String message;
    message.reserve(length);
    for (unsigned int index = 0; index < length; ++index) {
        message += static_cast<char>(payload[index]);
    }
    instance->handleCommand(String(receivedTopic), message);
}

void MqttClient::handleCommand(const String& payload)
{
    handleCommand(topic("commands"), payload);
}

void MqttClient::handleCommand(
    const String& commandTopic,
    const String& payload)
{
    Serial.printf("MQTT recebido: device_uid=%s topic=%s payload=%s\n",
                  deviceUID.c_str(), commandTopic.c_str(), payload.c_str());

    JsonDocument document;
    const DeserializationError error = deserializeJson(document, payload);
    const String commandId = document["command_id"] | "";
    const String action = document["action"] | "";

    if (error || commandId.isEmpty()) {
        publishAck(commandId, "FAILED", "invalid_payload");
        return;
    }

    Serial.printf("MQTT comando: command_id=%s action=%s\n",
                  commandId.c_str(), action.c_str());

    // keepAlive() pumps MQTT during the download; nothing but STATUS may
    // run then (no BLE start, no irrigation right before the reboot).
    if (otaRunning && action != "STATUS") {
        publishAck(commandId, "FAILED", "ota_in_progress");
        return;
    }

    if (action == "PAIRING_START") {
        provisioning.start(PAIRING_WINDOW_MS);
        publishAck(commandId, "SUCCESS");
        return;
    }

    // No command ack: progress is reported as OTA events (DOWNLOADING,
    // FAILED, and SUCCESS after the reboot). The update itself runs from
    // loop(), never inside this MQTT callback.
    if (action == "OTA_UPDATE") {
        if (!otaRunning) {
            otaRequested = true;
            otaRequestedVersion = document["data"]["version"] | "";
        }
        return;
    }

    if (action == "STATUS") {
        publishState(client.connected());
        publishAck(commandId, "SUCCESS");
        return;
    }

    if (action == "START" || action == "STOP") {
        setIrrigationState(action == "START");
        publishState(true);
        publishAck(commandId, "SUCCESS");
        return;
    }

    if (action == "CONFIGURE_CONTROLLER") {
        const String controllerUuid = document["data"]["controller_uuid"] | "";
        const String timezone = document["data"]["timezone"] | "";
        if (!isValidUuid(controllerUuid) || timezone.isEmpty()) {
            publishAck(commandId, "FAILED", "invalid_configuration");
            return;
        }

        Preferences preferences;
        if (!preferences.begin("controller", false)) {
            publishAck(commandId, "FAILED", "configuration_storage_error");
            return;
        }

        const String lastCommandId = preferences.getString("last_cmd", "");
        if (lastCommandId == commandId) {
            preferences.end();
            Serial.printf("CONFIGURE_CONTROLLER duplicado: command_id=%s\n",
                          commandId.c_str());
            publishAck(commandId, "SUCCESS");
            return;
        }
        preferences.end();

        if (!applyControllerConfiguration(controllerUuid, timezone, commandId)) {
            publishAck(commandId, "FAILED", "configuration_storage_error");
            return;
        }
        publishAck(commandId, "SUCCESS");
        return;
    }

    publishAck(commandId, "FAILED", "invalid_command");
}

void MqttClient::publishAck(
    const String& commandId,
    const char* status,
    const char* error)
{
    JsonDocument document;
    document["command_id"] = commandId;
    document["status"] = status;
    if (error != nullptr) {
        document["error"] = error;
    }

    String payload;
    serializeJson(document, payload);
    publish(topic("events"), payload);
}

void MqttClient::publishOtaEvent(const char* status, const String& version, const char* error)
{
    JsonDocument document;
    document["ota_status"] = status;
    document["version"] = version;
    if (error != nullptr) {
        document["error"] = error;
    }

    String payload;
    serializeJson(document, payload);
    publish(topic("events"), payload);
}

void MqttClient::reportOtaBootResult()
{
    // Reaching MQTT is the proof that the new image works.
    const String confirmed = OtaUpdater::takeConfirmedTarget();
    if (!confirmed.isEmpty()) {
        if (confirmed == FIRMWARE_VERSION) {
            publishOtaEvent("SUCCESS", FIRMWARE_VERSION);
        } else {
            // The uploaded release wasn't built with the version it was
            // published as; report it so the API doesn't retry forever.
            publishOtaEvent("FAILED", confirmed, "installed_version_mismatch");
        }
    }

    const String rolledBack = OtaUpdater::takeRolledBackTarget();
    if (!rolledBack.isEmpty()) {
        publishOtaEvent("FAILED", rolledBack, "rolled_back");
    }
}

void MqttClient::startOtaUpdate(const String& version)
{
    if (irrigationActive) {
        publishOtaEvent("FAILED", version, "irrigating");
        return;
    }

    statusLed.setState(StatusLedState::Connecting);
    OtaUpdater::run(
        version,
        [this](const char* status, const String& reportedVersion, const char* error) {
            publishOtaEvent(status, reportedVersion, error);
        },
        [this]() { client.loop(); });

    // Only reached when nothing was installed.
    statusLed.setState(client.connected() ? StatusLedState::Ready : StatusLedState::Error);
}

void MqttClient::publishState(bool online)
{
    JsonDocument document;
    document["status"] = online ? "ONLINE" : "OFFLINE";
    document["is_online"] = online;
    document["is_irrigating"] = irrigationActive;

    String payload;
    serializeJson(document, payload);
    publish(topic("state"), payload, true);
}

// A lost STOP (the subscription is QoS 0) or a long outage must not leave
// the valve open indefinitely. The clock restarts on reboot, since the
// elapsed time isn't known then.
void MqttClient::enforceIrrigationLimit()
{
    if (!irrigationActive || millis() - irrigationStartedAt < MAX_IRRIGATION_MS) {
        return;
    }
    Serial.println("Irrigacao desligada pelo limite maximo de tempo.");
    setIrrigationState(false);
    if (client.connected()) {
        publishState(true);
    }
}

void MqttClient::setIrrigationState(bool active)
{
    irrigationActive = active;
    irrigationStartedAt = millis();
    const uint8_t on = IRRIGATION_LED_ACTIVE_LEVEL;
    const uint8_t off = on == HIGH ? LOW : HIGH;
    digitalWrite(IRRIGATION_LED_PIN, active ? on : off);

    Preferences preferences;
    if (!preferences.begin("irrigation", false)) {
        Serial.println("Nao foi possivel abrir preferencias da irrigacao.");
        return;
    }
    preferences.putBool("active", active);
    preferences.end();
    Serial.printf("Irrigacao %s; LED GPIO%d=%s\n",
                  active ? "ATIVA" : "INATIVA",
                  IRRIGATION_LED_PIN,
                  active ? "ON" : "OFF");
}

void MqttClient::publishTelemetry()
{
    JsonDocument document;
    document["status"] = client.connected() ? "ONLINE" : "OFFLINE";
    document["ip_address"] = WiFi.localIP().toString();
    document["wifi_ssid"] = WiFi.SSID();
    document["provisioning_required"] = provisioning.isRequired();
    document["firmware_version"] = FIRMWARE_VERSION;
    document["firmware_build"] = FIRMWARE_BUILD;

    String payload;
    serializeJson(document, payload);
    publish(topic("telemetry"), payload);
}

bool MqttClient::applyControllerConfiguration(
    const String& controllerUuid,
    const String& timezone,
    const String& commandId)
{
    Preferences preferences;
    if (!preferences.begin("controller", false)) {
        return false;
    }

    const bool saved =
        preferences.putString("uuid", controllerUuid) > 0 &&
        preferences.putString("timezone", timezone) > 0 &&
        preferences.putString("last_cmd", commandId) > 0;
    preferences.end();

    if (saved) {
        Serial.printf(
            "CONFIGURE_CONTROLLER aplicado: controller_uuid=%s timezone=%s\n",
            controllerUuid.c_str(), timezone.c_str());
    }
    return saved;
}

bool MqttClient::isValidUuid(const String& value) const
{
    if (value.length() != 36) {
        return false;
    }

    for (unsigned int index = 0; index < value.length(); ++index) {
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (value[index] != '-') {
                return false;
            }
        } else if (!isHexadecimalDigit(value[index])) {
            return false;
        }
    }
    return true;
}

bool MqttClient::publish(
    const String& mqttTopic,
    const String& payload,
    bool retained)
{
    if (!client.connected()) {
        Serial.printf("MQTT publicacao ignorada: desconectado topic=%s\n",
                      mqttTopic.c_str());
        return false;
    }

    const bool published =
        client.publish(mqttTopic.c_str(), payload.c_str(), retained);
    Serial.printf(
        "MQTT enviando: device_uid=%s topic=%s payload=%s retained=%s resultado=%s\n",
        deviceUID.c_str(), mqttTopic.c_str(), payload.c_str(),
        retained ? "true" : "false", published ? "OK" : "ERRO");
    return published;
}

String MqttClient::topic(const char* suffix) const
{
    return String(MQTT_TOPIC_PREFIX) + "/devices/" + deviceUID + "/" + suffix;
}
