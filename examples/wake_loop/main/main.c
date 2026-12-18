/*
 * yngest example: the wake loop of a sleeping ESP32 sensor.
 * Endpoints, device root, claim code and Wi-Fi credentials come from the yngest_cfg
 * partition, so this one build runs on any board. menuconfig values are the fallback.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: CC0-1.0
 */
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "esp_attr.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "nvs_flash.h"
#include "yngest.h"

static const char *TAG = "wake_loop";

extern const char root_start[] asm("_binary_device_root_crt_start");

RTC_DATA_ATTR static uint32_t s_wakes;
RTC_DATA_ATTR static uint32_t s_interval_s;

static EventGroupHandle_t s_wifi;
#define WIFI_UP BIT0

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(s_wifi, WIFI_UP);
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = data;
        ESP_LOGI(TAG, "Wi-Fi up, address " IPSTR, IP2STR(&ev->ip_info.ip));
        xEventGroupSetBits(s_wifi, WIFI_UP);
    }
}

static bool wifi_connect(uint32_t timeout_ms)
{
    wifi_config_t wc = {0};
    if (yngest_provisioning_get("wifi_ssid", (char *)wc.sta.ssid, sizeof(wc.sta.ssid)) != ESP_OK) {
        strlcpy((char *)wc.sta.ssid, CONFIG_WAKE_LOOP_WIFI_SSID, sizeof(wc.sta.ssid));
    }
    if (yngest_provisioning_get("wifi_pass", (char *)wc.sta.password, sizeof(wc.sta.password)) != ESP_OK) {
        strlcpy((char *)wc.sta.password, CONFIG_WAKE_LOOP_WIFI_PASSWORD, sizeof(wc.sta.password));
    }
    if (wc.sta.ssid[0] == '\0') {
        ESP_LOGE(TAG, "no Wi-Fi SSID: write wifi_ssid into the yngest_cfg partition or set it in menuconfig");
        return false;
    }
    s_wifi = xEventGroupCreate();
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_wifi, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "connecting to Wi-Fi %s", (char *)wc.sta.ssid);
    return xEventGroupWaitBits(s_wifi, WIFI_UP, pdFALSE, pdFALSE, pdMS_TO_TICKS(timeout_ms)) & WIFI_UP;
}

/* The app applies desired settings and reports them back, so the delta becomes empty. */
static void on_desired(const char *desired_json, void *ctx)
{
    ESP_LOGI(TAG, "desired: %s", desired_json);
    cJSON *d = cJSON_Parse(desired_json);
    const cJSON *wi = cJSON_GetObjectItemCaseSensitive(d, "wake_interval_s");
    if (cJSON_IsNumber(wi) && wi->valuedouble >= 10) {
        s_interval_s = (uint32_t)wi->valuedouble;
        char rep[48];
        snprintf(rep, sizeof(rep), "{\"wake_interval_s\":%u}", (unsigned)s_interval_s);
        yngest_report(rep);
    }
    cJSON_Delete(d);
}

static void sleep_now(void)
{
    uint32_t s = s_interval_s ? s_interval_s : CONFIG_YNGEST_WAKE_INTERVAL_S;
    uint32_t refused_wait = yngest_refused_wait_s();
    if (refused_wait > 0) {
        s = refused_wait; /* refused: no point waking before the next try is due */
    }
    ESP_LOGI(TAG, "sleeping for %u s", (unsigned)s);
    yngest_before_sleep();
    esp_deep_sleep((uint64_t)s * 1000000ULL);
}

void app_main(void)
{
    /* A wake that hangs ends after 150 s at the latest, so the board never waits for a reset. */
    ESP_ERROR_CHECK(yngest_guard_start(150));
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* Never erase silently: the device key lives here. */
        ESP_LOGE(TAG, "NVS needs an erase (%s); that would delete the device identity", esp_err_to_name(err));
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_wakes++;

    const yngest_config_t cfg = {
        .mqtt_endpoint = CONFIG_YNGEST_MQTT_ENDPOINT,
        .device_endpoint = CONFIG_YNGEST_DEVICE_ENDPOINT,
        .claim_code = CONFIG_YNGEST_CLAIM_CODE,
        .fw_version = NULL, /* the version in the image: version.txt, PROJECT_VER */
        .root_ca_pem = strstr(root_start, "BEGIN CERTIFICATE") ? root_start : NULL,
        .wake_interval_s = s_interval_s ? s_interval_s : CONFIG_YNGEST_WAKE_INTERVAL_S,
    };
    if (yngest_init(&cfg) != ESP_OK) {
        ESP_LOGE(TAG, "yngest not configured, see the log above");
        sleep_now();
    }
    yngest_on_desired(on_desired, NULL);

    /* Refused by yngest (revoked or deleted) and the next try is not due: stay offline. */
    if (yngest_refused_wait_s() > 0) {
        ESP_LOGW(TAG, "refused by yngest, next try in %u s", (unsigned)yngest_refused_wait_s());
        sleep_now();
    }

    yngest_step("wifi"); /* if the device ever crashes, the report shows the last steps */
    if (!wifi_connect(20000)) {
        ESP_LOGW(TAG, "no Wi-Fi, %u readings stay queued", (unsigned)yngest_queued());
        sleep_now();
    }

    err = yngest_wake(30000);
    char reading[96];
    snprintf(reading, sizeof(reading), "{\"wake\":%u,\"uptime_ms\":%lld}", (unsigned)s_wakes, (long long)(esp_timer_get_time() / 1000));
    if (!yngest_refused() && yngest_send(reading) != ESP_OK) {
        ESP_LOGW(TAG, "reading not queued");
    }
    if (err == ESP_OK) {
        yngest_flush_and_disconnect(15000);
    } else if (!yngest_refused()) {
        ESP_LOGW(TAG, "wake failed (%s), %u readings stay queued for the next wake", esp_err_to_name(err), (unsigned)yngest_queued());
    }
    esp_wifi_stop();
    sleep_now();
}
