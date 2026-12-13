#include <Arduino.h>
#include <WiFiClientSecure.h>

#include "mqtt_ca.h"
#include "mqtt_client.h"
#include "ota_updater.h"
#include "provisioning.h"
#include "status_led.h"
#include "wifi_manager.h"
#include "watchdog.h"

StatusLed statusLed;
WifiManager wifi;
Provisioning provisioning;
// TLS to the broker, verified against the CA compiled in (mqtt_ca.h, from
// scripts/mqtt-dev-certs.sh in the API repo).
WiFiClientSecure mqttTransport;
MqttClient mqtt(mqttTransport, wifi, provisioning);

void setup()
{
    Serial.begin(115200);
    delay(200);

    OtaUpdater::guardBoot();

    mqttTransport.setCACert(MQTT_CA_CERT);
    mqttTransport.setHandshakeTimeout(15);

    statusLed.begin();
    wifi.begin();
    provisioning.begin();
    mqtt.begin();

    // Last: setup itself (Wi-Fi, BLE stack) is allowed to take its time.
    Watchdog::begin();
}

void loop()
{
    wifi.loop();
    provisioning.loop();
    mqtt.loop();
    statusLed.loop();
    Watchdog::feed();
    delay(10);
}
