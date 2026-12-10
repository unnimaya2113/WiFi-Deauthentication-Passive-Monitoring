
#include <WiFi.h>
#include <esp_wifi.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

// ACT 2.4 GHz Wi-Fi channel
#define WIFI_CHANNEL 9

// How many detected events can wait in the queue.
#define EVENT_QUEUE_LENGTH 32

struct DeauthEvent {
  uint32_t uptime;
  uint8_t source[6];
  uint8_t destination[6];
  uint8_t bssid[6];
  uint16_t reason;
  int8_t rssi;
};

QueueHandle_t eventQueue = nullptr;
uint32_t totalEvents = 0;
unsigned long lastStatus = 0;

void printMac(const uint8_t *mac) {
  for (int i = 0; i < 6; i++) {
    if (i > 0) Serial.print(":");
    if (mac[i] < 16) Serial.print("0");
    Serial.print(mac[i], HEX);
  }
}

void promiscuousCallback(
  void *buffer,
  wifi_promiscuous_pkt_type_t packetType
) {
  if (packetType != WIFI_PKT_MGMT || eventQueue == nullptr) {
    return;
  }

  const wifi_promiscuous_pkt_t *packet =
    (const wifi_promiscuous_pkt_t *)buffer;

  const uint8_t *frame = packet->payload;
  uint16_t length = packet->rx_ctrl.sig_len;

  if (length < 26) {
    return;
  }

  uint16_t frameControl =
    (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);

  // Deauthentication management subtype
  if ((frameControl & 0x00FC) != 0x00C0) {
    return;
  }

  DeauthEvent event;
  event.uptime = millis();

  memcpy(event.destination, frame + 4, 6);
  memcpy(event.source, frame + 10, 6);
  memcpy(event.bssid, frame + 16, 6);

  event.reason =
    (uint16_t)frame[24] | ((uint16_t)frame[25] << 8);

  event.rssi = packet->rx_ctrl.rssi;

  xQueueSend(eventQueue, &event, 0);
}

void printEvent(const DeauthEvent &event) {
  Serial.print("DEAUTH,");
  Serial.print(event.uptime);
  Serial.print(",");

  printMac(event.source);
  Serial.print(",");

  printMac(event.destination);
  Serial.print(",");

  printMac(event.bssid);
  Serial.print(",");

  Serial.print(event.reason);
  Serial.print(",");

  Serial.println(event.rssi);
}

void setup() {
  Serial.begin(115200);
  delay(1500);

  Serial.println();
  Serial.println("STARTING_PASSIVE_MONITOR");

  eventQueue = xQueueCreate(
    EVENT_QUEUE_LENGTH,
    sizeof(DeauthEvent)
  );

  if (eventQueue == nullptr) {
    Serial.println("ERROR: Could not create event queue");
    while (true) delay(1000);
  }

  WiFi.mode(WIFI_STA);
  delay(500);

  esp_err_t result;

  result = esp_wifi_set_promiscuous(false);
  if (result != ESP_OK) {
    Serial.printf("ERROR: Disable promiscuous: %d\n", result);
    while (true) delay(1000);
  }

  result = esp_wifi_set_channel(
    WIFI_CHANNEL,
    WIFI_SECOND_CHAN_NONE
  );

  if (result != ESP_OK) {
    Serial.printf("ERROR: Set channel: %d\n", result);
    while (true) delay(1000);
  }

  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;

  result = esp_wifi_set_promiscuous_filter(&filter);
  if (result != ESP_OK) {
    Serial.printf("ERROR: Set filter: %d\n", result);
    while (true) delay(1000);
  }

  result = esp_wifi_set_promiscuous_rx_cb(
    &promiscuousCallback
  );

  if (result != ESP_OK) {
    Serial.printf("ERROR: Set callback: %d\n", result);
    while (true) delay(1000);
  }

  result = esp_wifi_set_promiscuous(true);
  if (result != ESP_OK) {
    Serial.printf("ERROR: Enable monitor: %d\n", result);
    while (true) delay(1000);
  }

  Serial.printf("READY,CHANNEL,%d,BAUD,115200\n", WIFI_CHANNEL);
  Serial.println("PASSIVE_MONITORING_ACTIVE");
}

void loop() {
  DeauthEvent event;

  while (xQueueReceive(eventQueue, &event, 0) == pdTRUE) {
    totalEvents++;
    printEvent(event);
  }

  if (millis() - lastStatus >= 5000) {
    lastStatus = millis();

    Serial.print("STATUS,");
    Serial.print(millis());
    Serial.print(",");
    Serial.println(totalEvents);
  }

  delay(10);
}
