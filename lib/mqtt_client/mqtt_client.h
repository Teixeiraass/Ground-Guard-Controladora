#pragma once

#include <Arduino.h>
#include <PubSubClient.h>
#include <WiFi.h>

class Provisioning;
class WifiManager;

class MqttClient {
public:
    MqttClient(Client& networkClient, WifiManager& wifi, Provisioning& provisioning);
    void begin();
    void loop();

private:
    PubSubClient client;
    WifiManager& wifi;
    Provisioning& provisioning;
    String deviceUID;
    unsigned long lastTelemetry = 0;
    unsigned long lastState = 0;
    bool lastMqttConnected = false;
    bool lastWifiConnected = false;
    unsigned long lastReconnectAttempt = 0;
    uint8_t authFailures = 0;
    bool authPairingOffered = false;
    bool irrigationActive = false;
    unsigned long irrigationStartedAt = 0;
    bool otaRequested = false;
    bool otaRunning = false;
    String otaRequestedVersion;

    static MqttClient* instance;
    void reconnect();
    void registerController();
    static void callback(char* topic, byte* payload, unsigned int length);
    void handleCommand(const String& payload);
    void handleCommand(const String& commandTopic, const String& payload);
    void publishAck(const String& commandId, const char* status, const char* error = nullptr);
    void publishState(bool online);
    void publishTelemetry();
    void publishOtaEvent(const char* status, const String& version, const char* error = nullptr);
    void reportOtaBootResult();
    void startOtaUpdate(const String& version);
    void setIrrigationState(bool active);
    void enforceIrrigationLimit();
    bool applyControllerConfiguration(
        const String& controllerUuid,
        const String& timezone,
        const String& commandId);
    bool isValidUuid(const String& value) const;
    bool publish(const String& mqttTopic, const String& payload, bool retained = false);
    String topic(const char* suffix) const;
};
