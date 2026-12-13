#include "provisioning.h"

#include <ArduinoJson.h>
#include <BLE2902.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <WiFi.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>

#include "api_registration.h"
#include "claim_token.h"
#include "config.h"
#include "mqtt_credentials.h"
#include "pairing_code.h"
#include "status_led.h"
#include "wifi_manager.h"
#include "watchdog.h"

extern WifiManager wifi;
extern StatusLed statusLed;

namespace {
// GG-BLE-1 framing: every message is one line of JSON ending in '\n',
// possibly split over several writes or notifications. A line is at most
// MAX_LINE_BYTES; a chunk at most MAX_CHUNK_BYTES.
constexpr size_t MAX_LINE_BYTES = ggble::MAX_MESSAGE_BYTES;
constexpr size_t MAX_CHUNK_BYTES = 150;
// ATT notifications carry at most MTU - 3 bytes; 23 is the default MTU.
constexpr size_t ATT_HEADER_BYTES = 3;
constexpr size_t MIN_CHUNK_BYTES = 23 - ATT_HEADER_BYTES;
constexpr unsigned long CHUNK_INTERVAL_MS = 20;
// How long the candidate network gets to connect before it is rejected.
constexpr unsigned long WIFI_TEST_TIMEOUT_MS = 20000;
constexpr uint8_t REGISTER_ATTEMPTS = 3;
// After the final answer the window only needs to outlive the notification.
constexpr unsigned long CLOSE_AFTER_SAVED_MS = 3000;
// Saved Wi-Fi that stays unreachable this long reopens BLE (see
// offerRecoveryWindow), at most once per RECOVERY_WINDOW_INTERVAL_MS.
constexpr unsigned long WIFI_DOWN_BEFORE_RECOVERY_MS = 10UL * 60UL * 1000UL;
constexpr unsigned long RECOVERY_WINDOW_INTERVAL_MS = 30UL * 60UL * 1000UL;

struct ProvisioningMessage {
    // Connection the line arrived on (connectionEpoch at the time).
    uint32_t epoch;
    uint16_t length;
    char data[MAX_LINE_BYTES + 1];
};

Provisioning* instance = nullptr;
BLEServer* bleServer = nullptr;
BLECharacteristic* provisioningCharacteristic = nullptr;

// BLE task -> loop(). One slot: a line that arrives while another is still
// waiting is dropped, never appended to it.
QueueHandle_t payloadQueue = nullptr;

// Bumped by the BLE task on every connect and disconnect. loop() compares
// it with the epoch its session was set up on: a session never outlives
// the connection it was negotiated over, and nothing is sent to a client
// other than the one that asked.
std::atomic<uint32_t> connectionEpoch{0};
std::atomic<uint16_t> connectionId{0};

// Owned by the BLE task only (written from GATT callbacks).
char receiveBuffer[MAX_LINE_BYTES + 1];
size_t receiveLength = 0;
// Static so the 500-byte message doesn't sit on the BLE task's stack.
ProvisioningMessage outgoing;

class ServerCallbacks final : public BLEServerCallbacks {
    void onConnect(BLEServer*, esp_ble_gatts_cb_param_t* param) override
    {
        connectionId = param->connect.conn_id;
        ++connectionEpoch;
        // A previous client's half-sent line must not prefix this one's.
        if (instance != nullptr) {
            instance->resetReceiveBuffer();
        }
    }

    void onDisconnect(BLEServer*) override
    {
        ++connectionEpoch;
        if (instance == nullptr) {
            return;
        }
        instance->resetReceiveBuffer();
        if (instance->isActive()) {
            BLEDevice::startAdvertising();
        }
    }
};

class ProvisioningCallbacks final : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic* characteristic) override
    {
        if (instance == nullptr) {
            return;
        }
        const std::string value = characteristic->getValue();
        // The stack keeps the written bytes as the characteristic's value;
        // what a client can read back is only ever "ready" or "busy".
        characteristic->setValue("{\"status\":\"busy\"}");
        instance->receiveChunk(
            reinterpret_cast<const uint8_t*>(value.data()), value.length());
    }
};
}

void Provisioning::begin()
{
    instance = this;
    if (payloadQueue == nullptr) {
        payloadQueue = xQueueCreate(1, sizeof(ProvisioningMessage));
    }
    initializeIdentity();

#ifdef GG_BLE_SELFTEST
    // Build with -DGG_BLE_SELFTEST to check, on this hardware, that the
    // pairing crypto matches the reference vectors the app is tested with.
    // The `pairing-selftest` serial command does the same on any build.
    if (ggble::selfTest()) {
        Serial.println("GG-BLE-1 self-test: PASS");
    } else {
        Serial.printf("GG-BLE-1 self-test: FAIL (%s)\n", ggble::selfTestFailure());
    }
#endif

    if (isRequired()) {
        start();
    }
}

void Provisioning::loop()
{
    PairingCode::serviceSerial(deviceUID);

    // The client the session was negotiated with is gone: forget the keys.
    const uint32_t epoch = connectionEpoch.load();
    if (epoch != sessionEpoch) {
        channel.endSession();
        sessionEpoch = epoch;
        if (active && !completed) {
            setReadableValue(true);
        }
    }

    // Static: keeps the message off the loop task's stack.
    static ProvisioningMessage incoming;
    if (payloadQueue != nullptr && xQueueReceive(payloadQueue, &incoming, 0) == pdTRUE) {
        // A line from a connection that has already ended is dropped: its
        // answer would go to someone else.
        if (incoming.epoch == sessionEpoch) {
            busy = true;
            handleLine(incoming.data, incoming.length);
            busy = false;
        }
        memset(&incoming, 0, sizeof(incoming));
    }

    if (active && stopAt != 0 && millis() >= stopAt) {
        stopAt = 0;
        stop();
    }

    offerRecoveryWindow();
}

// Saved Wi-Fi that can no longer be reached (router replaced, password
// changed) would otherwise strand the controller: PAIRING_START travels
// over MQTT, which needs that Wi-Fi. Reopening BLE is safe to do unattended
// because a new network is only accepted after the controller connects to
// it and reaches the API, and the claim still needs the owner's account.
void Provisioning::offerRecoveryWindow()
{
    if (!wifi.hasCredentials() || wifi.isConnected()) {
        wifiDownSince = 0;
        return;
    }

    const unsigned long now = millis();
    if (wifiDownSince == 0) {
        wifiDownSince = now | 1;
        return;
    }
    if (active || busy || now - wifiDownSince < WIFI_DOWN_BEFORE_RECOVERY_MS) {
        return;
    }
    if (lastRecoveryWindow != 0 && now - lastRecoveryWindow < RECOVERY_WINDOW_INTERVAL_MS) {
        return;
    }

    lastRecoveryWindow = now | 1;
    Serial.println("Wi-Fi salvo inacessivel ha 10 minutos; abrindo BLE para reconfigurar.");
    start(PAIRING_WINDOW_MS);
}

bool Provisioning::isRequired() const
{
    return !wifi.hasCredentials();
}

bool Provisioning::isActive() const
{
    return active;
}

void Provisioning::start(unsigned long durationMs)
{
    if (active) {
        return;
    }

    resetReceiveBuffer();
    if (payloadQueue != nullptr) {
        xQueueReset(payloadQueue);
    }

    channel.openWindow();
    sessionEpoch = connectionEpoch.load();

    BLEDevice::init(deviceBLEName.c_str());
    // Fewer, larger chunks when the phone agrees to it. Nothing depends on
    // it: messages are split to whatever the connection allows.
    BLEDevice::setMTU(247);
    bleServer = BLEDevice::createServer();
    bleServer->setCallbacks(new ServerCallbacks());

    BLEService* service = bleServer->createService(PROVISIONING_SERVICE_UUID);
    provisioningCharacteristic = service->createCharacteristic(
        PROVISIONING_CHARACTERISTIC_UUID,
        BLECharacteristic::PROPERTY_WRITE |
            BLECharacteristic::PROPERTY_READ |
            BLECharacteristic::PROPERTY_NOTIFY);
    provisioningCharacteristic->addDescriptor(new BLE2902());
    provisioningCharacteristic->setCallbacks(new ProvisioningCallbacks());
    setReadableValue(true);
    service->start();

    BLEAdvertising* advertising = BLEDevice::getAdvertising();
    advertising->addServiceUUID(PROVISIONING_SERVICE_UUID);
    advertising->setScanResponse(true);
    BLEDevice::startAdvertising();
    active = true;
    stopAt = durationMs > 0 ? millis() + durationMs : 0;
    Serial.println("BLE de provisionamento ativo.");
    statusLed.setState(StatusLedState::Provisioning);
}

void Provisioning::stop()
{
    if (!active) {
        return;
    }
    BLEDevice::stopAdvertising();
    BLEDevice::deinit(true);
    provisioningCharacteristic = nullptr;
    bleServer = nullptr;
    channel.endSession();
    active = false;
    Serial.println("BLE de provisionamento desativado.");
    statusLed.setState(StatusLedState::Connecting);
}

String Provisioning::deviceUid() const
{
    return deviceUID;
}

String Provisioning::deviceName() const
{
    return deviceBLEName;
}

void Provisioning::resetReceiveBuffer()
{
    receiveLength = 0;
    memset(receiveBuffer, 0, sizeof(receiveBuffer));
}

bool Provisioning::takeCompleted()
{
    const bool value = completed;
    completed = false;
    return value;
}

void Provisioning::receiveChunk(const uint8_t* data, size_t length)
{
    // Runs on the BLE task. loop() is busy testing a network: ignore.
    if (busy || payloadQueue == nullptr) {
        return;
    }

    for (size_t i = 0; i < length; ++i) {
        const char c = static_cast<char>(data[i]);
        if (c != '\n') {
            if (receiveLength >= MAX_LINE_BYTES) {
                // Never grows past the cap: an endless or oversized line is
                // dropped whole instead of eating the heap.
                resetReceiveBuffer();
                Serial.println("Mensagem BLE descartada: maior que o limite.");
                return;
            }
            receiveBuffer[receiveLength++] = c;
            continue;
        }

        if (receiveLength > 0) {
            // A complete line: loop() decrypts, validates and answers.
            outgoing.epoch = connectionEpoch.load();
            outgoing.length = static_cast<uint16_t>(receiveLength);
            memcpy(outgoing.data, receiveBuffer, receiveLength);
            outgoing.data[receiveLength] = '\0';
            xQueueSend(payloadQueue, &outgoing, 0);
            memset(&outgoing, 0, sizeof(outgoing));
        }
        resetReceiveBuffer();
    }
}

// What a client reads from the characteristic is never a secret: "ready"
// (with "sec":1, which tells the app this firmware speaks GG-BLE-1) while
// idle, "busy" otherwise.
void Provisioning::setReadableValue(bool idle)
{
    if (provisioningCharacteristic == nullptr) {
        return;
    }
    if (!idle) {
        provisioningCharacteristic->setValue("{\"status\":\"busy\"}");
        return;
    }
    JsonDocument ready;
    ready["status"] = "ready";
    ready["device_uid"] = deviceUID;
    ready["firmware_version"] = FIRMWARE_VERSION;
    ready["firmware_build"] = FIRMWARE_BUILD;
    ready["sec"] = 1;
    String payload;
    serializeJson(ready, payload);
    provisioningCharacteristic->setValue(payload.c_str());
}

// Sends one line as notifications of at most MAX_CHUNK_BYTES (less when the
// connection's MTU is smaller), ending with the newline the app waits for.
void Provisioning::sendLine(const String& line)
{
    if (provisioningCharacteristic == nullptr || bleServer == nullptr ||
        connectionEpoch.load() != sessionEpoch) {
        return;
    }

    size_t chunkBytes = MAX_CHUNK_BYTES;
    const uint16_t mtu = bleServer->getPeerMTU(connectionId.load());
    if (mtu > ATT_HEADER_BYTES && mtu - ATT_HEADER_BYTES < chunkBytes) {
        chunkBytes = mtu - ATT_HEADER_BYTES;
    }
    if (chunkBytes < MIN_CHUNK_BYTES) {
        chunkBytes = MIN_CHUNK_BYTES;
    }

    const String framed = line + "\n";
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(framed.c_str());
    for (size_t offset = 0; offset < framed.length(); offset += chunkBytes) {
        const size_t remaining = framed.length() - offset;
        const size_t size = remaining < chunkBytes ? remaining : chunkBytes;
        provisioningCharacteristic->setValue(const_cast<uint8_t*>(bytes + offset), size);
        provisioningCharacteristic->notify();
        delay(CHUNK_INTERVAL_MS);
    }
    // notify() copied each chunk into the stack; don't leave the last one
    // as the readable value.
    setReadableValue(false);
}

void Provisioning::handleLine(const char* line, size_t length)
{
    String reply;
    String payload;
    if (channel.receive(line, length, reply, payload) == SecureChannel::Result::Reply) {
        sendLine(reply);
        setReadableValue(true);
        return;
    }

    // Only reachable with a message the session key authenticated: the app
    // on the other end knows this controller's pairing code.
    handlePayload(payload);
    if (!completed) {
        setReadableValue(true);
    }
}

// Every answer about the provisioning itself goes encrypted, or not at all.
void Provisioning::respond(const char* status, const char* reason)
{
    JsonDocument response;
    response["status"] = status;
    if (reason != nullptr) {
        response["reason"] = reason;
    }
    String plaintext;
    serializeJson(response, plaintext);

    String line;
    if (channel.encrypt(plaintext, line)) {
        sendLine(line);
    }
}

void Provisioning::keepWindowOpen()
{
    // A failed attempt gets a fresh window to try again; an untimed window
    // (no Wi-Fi configured yet) simply stays open.
    if (stopAt != 0) {
        stopAt = millis() + PAIRING_WINDOW_MS;
    }
}

void Provisioning::handlePayload(const String& payload)
{
    JsonDocument document;
    const DeserializationError error = deserializeJson(document, payload);
    const String ssid = document["ssid"] | "";
    const String password = document["password"] | "";

    Serial.printf("Credenciais Wi-Fi recebidas por BLE cifrado: ssid=%s, password=%s\n",
                  ssid.isEmpty() ? "ausente" : "presente",
                  password.isEmpty() ? "vazia" : "presente");

    const char* errorReason = nullptr;
    if (error) {
        errorReason = "invalid_json";
    } else if (ssid.isEmpty()) {
        errorReason = "missing_wifi_ssid";
    } else if (password.isEmpty()) {
        errorReason = "missing_wifi_password";
    } else if (!WifiManager::areValid(ssid, password)) {
        errorReason = "invalid_wifi_credentials";
    }

    if (errorReason != nullptr) {
        Serial.printf("Payload BLE invalido: %s.\n", errorReason);
        statusLed.setState(StatusLedState::Error);
        respond("error", errorReason);
        keepWindowOpen();
        return;
    }

    // Nothing is stored yet. The new network replaces the saved one only
    // after the controller has connected to it AND reached the API through
    // it; otherwise anyone in BLE range during a pairing window could park
    // the controller on a network that doesn't exist, for good.
    respond("connecting");
    if (stopAt != 0) {
        // The test below can outlast what is left of a timed window.
        stopAt = millis() + PAIRING_WINDOW_MS;
    }

    if (!wifi.tryCredentials(ssid, password, WIFI_TEST_TIMEOUT_MS)) {
        Serial.println("Provisionamento recusado: nao conectou na rede informada.");
        wifi.restoreCredentials();
        statusLed.setState(StatusLedState::Error);
        respond("error", "wifi_failed");
        keepWindowOpen();
        return;
    }

    // The API pins the hash of this controller's claim token; the owner's
    // claim (which follows the "saved" answer) is refused until it has it.
    bool registered = false;
    for (uint8_t attempt = 0; attempt < REGISTER_ATTEMPTS && !registered; ++attempt) {
        if (attempt > 0) {
            delay(1000);
        }
        // Each attempt may block for the whole HTTP timeout.
        Watchdog::feed();
        registered = ApiRegistration::registerController(deviceUID, deviceBLEName) == 200;
    }
    const String claimToken = registered ? ClaimToken::token() : "";
    if (!registered || claimToken.isEmpty()) {
        Serial.println("Provisionamento recusado: API inacessivel pela rede informada.");
        wifi.restoreCredentials();
        statusLed.setState(StatusLedState::Error);
        respond("error", "api_unreachable");
        keepWindowOpen();
        return;
    }

    if (!wifi.commitCredentials(ssid, password)) {
        Serial.println("Nao foi possivel salvar as credenciais Wi-Fi.");
        wifi.restoreCredentials();
        statusLed.setState(StatusLedState::Error);
        respond("error", "storage_failed");
        keepWindowOpen();
        return;
    }

    // New broker password on every successful provisioning, and only then:
    // it leaves the device in this response alone, encrypted for the app
    // that proved it has the pairing code and just set a working Wi-Fi,
    // which hands it to the API in the owner's claim.
    const String mqttPassword = MqttCredentials::rotate();

    // The app already knows the UID (it is on the label it scanned).
    JsonDocument saved;
    saved["status"] = "saved";
    saved["mqtt_password"] = mqttPassword;
    saved["claim_token"] = claimToken;
    String savedPlaintext;
    serializeJson(saved, savedPlaintext);
    String savedLine;
    if (channel.encrypt(savedPlaintext, savedLine)) {
        sendLine(savedLine);
    }

    completed = true;
    stopAt = millis() + CLOSE_AFTER_SAVED_MS;
    statusLed.setState(StatusLedState::WifiConnected);
    Serial.println("Provisionamento Wi-Fi concluido.");
}

void Provisioning::initializeIdentity()
{
    deviceUID = WiFi.macAddress();
    deviceUID.replace(":", "");
    deviceUID.toUpperCase();
    deviceBLEName = String(PROVISIONING_DEVICE_NAME_PREFIX) + deviceUID;
    Serial.printf("Identidade da controladora: %s (%s)\n",
                  deviceUID.c_str(), deviceBLEName.c_str());
}
