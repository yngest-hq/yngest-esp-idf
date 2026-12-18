/*
 * yngest example: the on-board LED follows the device twin, the BOOT button sends a reading.
 *
 * Every wake: connect, sync the twin, set the LED to desired.led ("on", "off" or "blink"),
 * report it back, send one reading, sleep. The LED keeps its state through deep sleep.
 * Pressing BOOT wakes the board at once, so a new desired value is applied right away.
 *
 * Endpoints, device root, claim code and Wi-Fi credentials come from the yngest_cfg
 * partition, so this one build runs on any board. menuconfig values are the fallback.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: CC0-1.0
 */
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "soc/soc_caps.h"
#include "yngest.h"
#if SOC_TEMP_SENSOR_SUPPORTED
#include "driver/temperature_sensor.h"
#endif

static const char *TAG = "led_twin";

#define LED_GPIO ((gpio_num_t)CONFIG_LED_TWIN_LED_GPIO)
#define BUTTON_GPIO ((gpio_num_t)CONFIG_LED_TWIN_BUTTON_GPIO)
#if CONFIG_LED_TWIN_LED_ACTIVE_LOW
#define LED_ON_LEVEL 0
#else
#define LED_ON_LEVEL 1
#endif

extern const char root_start[] asm("_binary_device_root_crt_start");

typedef enum { LED_OFF = 0, LED_ON, LED_BLINK } led_mode_t;
static const char *const LED_NAMES[] = {"off", "on", "blink"};

/* RTC memory survives deep sleep, so the board remembers its state between wakes. */
RTC_DATA_ATTR static uint32_t s_wakes;
RTC_DATA_ATTR static uint32_t s_presses;
RTC_DATA_ATTR static uint32_t s_interval_s;
RTC_DATA_ATTR static uint8_t s_led = LED_OFF;

static EventGroupHandle_t s_wifi;
#define WIFI_UP BIT0
static TaskHandle_t s_blinker;

/* ---------- LED ---------- */

static void led_level(bool on)
{
    gpio_set_level(LED_GPIO, on ? LED_ON_LEVEL : !LED_ON_LEVEL);
}

static void blink_task(void *arg)
{
    bool on = false;
    for (;;) {
        on = !on;
        led_level(on);
        vTaskDelay(pdMS_TO_TICKS(150));
    }
}

/* Show a mode while awake. "blink" runs a small task; it stops when the board sleeps. */
static void led_show(led_mode_t mode)
{
    if (s_blinker) {
        vTaskDelete(s_blinker);
        s_blinker = NULL;
    }
    if (mode == LED_BLINK) {
        xTaskCreate(blink_task, "blink", 2048, NULL, 5, &s_blinker);
    } else {
        led_level(mode == LED_ON);
    }
}

static void led_init(void)
{
    gpio_hold_dis(LED_GPIO); /* released from the hold of the last deep sleep */
    gpio_reset_pin(LED_GPIO);
    gpio_set_direction(LED_GPIO, GPIO_MODE_OUTPUT);
    led_show((led_mode_t)s_led);
}

/* Short double flash: "I saw the button". */
static void led_ack(void)
{
    led_show(LED_OFF);
    for (int i = 0; i < 2; i++) {
        led_level(true);
        vTaskDelay(pdMS_TO_TICKS(80));
        led_level(false);
        vTaskDelay(pdMS_TO_TICKS(120));
    }
    led_show((led_mode_t)s_led);
}

/* Three short flashes: "yngest refuses this board" (revoked or deleted). Shown on each wake
 * while the board is refused (it then sleeps until the next try); a new claim code or erasing
 * the flash ends it. */
static void led_error(void)
{
    led_show(LED_OFF);
    for (int i = 0; i < 3; i++) {
        led_level(true);
        vTaskDelay(pdMS_TO_TICKS(60));
        led_level(false);
        vTaskDelay(pdMS_TO_TICKS(140));
    }
}

static void on_event(yngest_event_t event, void *ctx)
{
    if (event == YNGEST_EVENT_REFUSED) {
        led_error();
    }
}

/* ---------- desired twin ---------- */

static bool parse_led(const cJSON *v, led_mode_t *out)
{
    if (cJSON_IsBool(v)) {
        *out = cJSON_IsTrue(v) ? LED_ON : LED_OFF;
        return true;
    }
    if (cJSON_IsString(v)) {
        for (int i = 0; i < 3; i++) {
            if (strcmp(v->valuestring, LED_NAMES[i]) == 0) {
                *out = (led_mode_t)i;
                return true;
            }
        }
    }
    return false;
}

/* The last identify request this board handled, kept in NVS: after a power loss yngest sends
 * the full desired state again, including a request the board already ran, and RTC memory
 * does not survive a power loss. */
static bool identify_seen(const char *id)
{
    char last[64] = "";
    size_t len = sizeof(last);
    nvs_handle_t h;
    if (nvs_open("led_twin", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_str(h, "identify", last, &len) != ESP_OK) {
            last[0] = '\0';
        }
        nvs_close(h);
    }
    return strcmp(last, id) == 0;
}

static void identify_remember(const char *id)
{
    nvs_handle_t h;
    if (nvs_open("led_twin", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_str(h, "identify", id);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* LED and wake interval are kept in RTC memory, which a power loss clears. A copy in NVS lets
 * the board show the last LED at once after a power cut, before Wi-Fi and the twin answer.
 * Written only when a value changes, so flash sees a write per change, not per wake. */
static void state_save(void)
{
    nvs_handle_t h;
    if (nvs_open("led_twin", NVS_READWRITE, &h) == ESP_OK) {
        uint8_t led = 0;
        uint32_t interval = 0;
        bool dirty = nvs_get_u8(h, "led", &led) != ESP_OK || led != s_led;
        dirty = nvs_get_u32(h, "interval", &interval) != ESP_OK || interval != s_interval_s || dirty;
        if (dirty) {
            nvs_set_u8(h, "led", s_led);
            nvs_set_u32(h, "interval", s_interval_s);
            nvs_commit(h);
        }
        nvs_close(h);
    }
}

static void state_restore(void)
{
    nvs_handle_t h;
    if (nvs_open("led_twin", NVS_READONLY, &h) == ESP_OK) {
        uint8_t led;
        uint32_t interval;
        if (nvs_get_u8(h, "led", &led) == ESP_OK && led <= LED_BLINK) {
            s_led = led;
        }
        if (nvs_get_u32(h, "interval", &interval) == ESP_OK) {
            s_interval_s = interval;
        }
        nvs_close(h);
    }
}

/* The app applies desired settings and reports them back, so the delta becomes empty. */
static void on_desired(const char *desired_json, void *ctx)
{
    ESP_LOGI(TAG, "desired: %s", desired_json);
    cJSON *d = cJSON_Parse(desired_json);
    cJSON *rep = cJSON_CreateObject();

    led_mode_t mode;
    const cJSON *led = cJSON_GetObjectItemCaseSensitive(d, "led");
    if (led && parse_led(led, &mode)) {
        s_led = mode;
        led_show(mode);
        ESP_LOGI(TAG, "LED is now %s", LED_NAMES[mode]);
    } else if (led) {
        ESP_LOGW(TAG, "desired.led must be \"on\", \"off\" or \"blink\", kept %s", LED_NAMES[s_led]);
    }
    cJSON_AddStringToObject(rep, "led", LED_NAMES[s_led]);

    /* A one-off action: desired.identify_request set to a fresh id flashes the LED once, so
     * you can find this board on the desk. Reporting the same id back empties the delta, so
     * the action runs once even though the board wakes many times; the id kept in NVS keeps
     * it to once across a power loss too, when yngest sends the full desired state again. */
    const cJSON *idr = cJSON_GetObjectItemCaseSensitive(d, "identify_request");
    if (cJSON_IsString(idr) && idr->valuestring[0] != '\0') {
        if (identify_seen(idr->valuestring)) {
            ESP_LOGI(TAG, "identify request %s was handled before, not flashing again", idr->valuestring);
        } else {
            ESP_LOGI(TAG, "identify request %s: flashing the LED", idr->valuestring);
            led_ack();
            identify_remember(idr->valuestring);
        }
        cJSON_AddStringToObject(rep, "identify_request", idr->valuestring);
    }

    const cJSON *wi = cJSON_GetObjectItemCaseSensitive(d, "wake_interval_s");
    if (cJSON_IsNumber(wi) && wi->valuedouble >= 10 && wi->valuedouble <= 86400) {
        s_interval_s = (uint32_t)wi->valuedouble;
        cJSON_AddNumberToObject(rep, "wake_interval_s", s_interval_s);
    }

    state_save();

    char *rs = cJSON_PrintUnformatted(rep);
    if (rs) {
        yngest_report(rs);
        cJSON_free(rs);
    }
    cJSON_Delete(rep);
    cJSON_Delete(d);
}

/* ---------- Wi-Fi ---------- */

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
        strlcpy((char *)wc.sta.ssid, CONFIG_LED_TWIN_WIFI_SSID, sizeof(wc.sta.ssid));
    }
    if (yngest_provisioning_get("wifi_pass", (char *)wc.sta.password, sizeof(wc.sta.password)) != ESP_OK) {
        strlcpy((char *)wc.sta.password, CONFIG_LED_TWIN_WIFI_PASSWORD, sizeof(wc.sta.password));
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

/* ---------- reading ---------- */

static const char *wake_reason(void)
{
    switch (esp_sleep_get_wakeup_cause()) {
    case ESP_SLEEP_WAKEUP_TIMER:
        return "timer";
#if SOC_PM_SUPPORT_EXT0_WAKEUP
    case ESP_SLEEP_WAKEUP_EXT0:
        return "button";
#endif
    case ESP_SLEEP_WAKEUP_GPIO:
        return "button";
    default:
        return "power_on";
    }
}

/* One small JSON reading: why the board woke, the LED state, the radio and, where the chip has one, its temperature. */
static void build_reading(char *out, size_t len, const char *reason)
{
    cJSON *r = cJSON_CreateObject();
    cJSON_AddNumberToObject(r, "wake", s_wakes);
    cJSON_AddStringToObject(r, "reason", reason);
    cJSON_AddNumberToObject(r, "presses", s_presses);
    cJSON_AddStringToObject(r, "led", LED_NAMES[s_led]);
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        cJSON_AddNumberToObject(r, "rssi", ap.rssi);
    }
#if SOC_TEMP_SENSOR_SUPPORTED
    temperature_sensor_handle_t ts = NULL;
    temperature_sensor_config_t tc = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    float c;
    if (temperature_sensor_install(&tc, &ts) == ESP_OK) {
        if (temperature_sensor_enable(ts) == ESP_OK && temperature_sensor_get_celsius(ts, &c) == ESP_OK) {
            cJSON_AddNumberToObject(r, "chip_temp_c", (int)(c * 10) / 10.0);
        }
        temperature_sensor_disable(ts);
        temperature_sensor_uninstall(ts);
    }
#endif
    cJSON_AddNumberToObject(r, "uptime_ms", (double)(esp_timer_get_time() / 1000));
    if (!cJSON_PrintPreallocated(r, out, (int)len, false)) {
        snprintf(out, len, "{\"wake\":%u,\"reason\":\"%s\"}", (unsigned)s_wakes, reason);
    }
    cJSON_Delete(r);
}

/* ---------- sleep ---------- */

static void sleep_now(void)
{
    uint32_t s = s_interval_s ? s_interval_s : CONFIG_YNGEST_WAKE_INTERVAL_S;
    uint32_t refused_wait = yngest_refused_wait_s();
    if (refused_wait > 0) {
        s = refused_wait; /* refused: no point waking before the next try is due; BOOT still wakes it */
    }
    led_show(s_led == LED_ON ? LED_ON : LED_OFF); /* blink has no task in deep sleep: the LED goes dark */
    gpio_hold_en(LED_GPIO);
#if SOC_GPIO_SUPPORT_HOLD_IO_IN_DSLP && !SOC_GPIO_SUPPORT_HOLD_SINGLE_IO_IN_DSLP
    gpio_deep_sleep_hold_en();
#endif
    esp_sleep_enable_timer_wakeup((uint64_t)s * 1000000ULL);
#if SOC_PM_SUPPORT_EXT0_WAKEUP
    if (esp_sleep_is_valid_wakeup_gpio(BUTTON_GPIO)) {
        esp_sleep_enable_ext0_wakeup(BUTTON_GPIO, 0);
    }
#elif SOC_GPIO_SUPPORT_DEEPSLEEP_WAKEUP
    if (esp_sleep_is_valid_wakeup_gpio(BUTTON_GPIO)) {
        esp_deep_sleep_enable_gpio_wakeup(1ULL << BUTTON_GPIO, ESP_GPIO_WAKEUP_GPIO_LOW);
    }
#endif
    ESP_LOGI(TAG, "LED %s, sleeping for %u s (press BOOT to wake now)", LED_NAMES[s_led], (unsigned)s);
    yngest_before_sleep();
    esp_deep_sleep_start();
}

void app_main(void)
{
    /* A wake that hangs ends after 150 s at the latest, so the board never waits for a reset. */
    ESP_ERROR_CHECK(yngest_guard_start(150));
    s_wakes++;
    const char *reason = wake_reason();
    if (strcmp(reason, "button") == 0) {
        s_presses++;
    }
    led_init();
    if (strcmp(reason, "button") == 0) {
        led_ack();
    }
    ESP_LOGI(TAG, "wake %u, reason %s, LED %s", (unsigned)s_wakes, reason, LED_NAMES[s_led]);

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* Never erase silently: the device key lives here. */
        ESP_LOGE(TAG, "NVS needs an erase (%s); that would delete the device identity", esp_err_to_name(err));
    }
    ESP_ERROR_CHECK(err);
    if (strcmp(reason, "power_on") == 0) {
        /* After a power cut: the last LED from NVS at once; the twin confirms it once online. */
        state_restore();
        led_show((led_mode_t)s_led);
        ESP_LOGI(TAG, "power on: LED %s and %u s from NVS until the twin answers", LED_NAMES[s_led], (unsigned)s_interval_s);
    }
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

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
    yngest_on_event(on_event, NULL);

    /* Refused by yngest and the next try is not due: no Wi-Fi, no reading, back to sleep. */
    uint32_t refused_wait = yngest_refused_wait_s();
    if (refused_wait > 0) {
        ESP_LOGW(TAG, "this board is refused by yngest (revoked?): next try in %u s. Flash a new yngest_cfg to start over",
                 (unsigned)refused_wait);
        led_error();
        sleep_now();
    }

    yngest_step("wifi"); /* if the board ever crashes, the report shows the last steps */
    if (!wifi_connect(20000)) {
        ESP_LOGW(TAG, "no Wi-Fi, %u readings stay queued", (unsigned)yngest_queued());
        sleep_now();
    }

    err = yngest_wake(30000);
    if (err == ESP_OK) {
        /* Report the LED even when nothing is desired, so the twin always shows what the board shows. */
        char rep[48];
        snprintf(rep, sizeof(rep), "{\"led\":\"%s\"}", LED_NAMES[s_led]);
        yngest_report(rep);
    }
    char reading[CONFIG_YNGEST_QUEUE_PAYLOAD_MAX];
    build_reading(reading, sizeof(reading), reason);
    ESP_LOGI(TAG, "reading: %s", reading);
    if (yngest_refused()) {
        ESP_LOGW(TAG, "refused by yngest: reading dropped");
    } else if (yngest_send(reading) != ESP_OK) {
        ESP_LOGW(TAG, "reading not queued");
    }
    if (err == ESP_OK) {
        if (s_led == LED_BLINK) {
            vTaskDelay(pdMS_TO_TICKS(CONFIG_LED_TWIN_BLINK_MS)); /* let the blink be seen before sleep */
        }
        yngest_flush_and_disconnect(15000);
    } else if (!yngest_refused()) {
        ESP_LOGW(TAG, "wake failed (%s), %u readings stay queued for the next wake", esp_err_to_name(err), (unsigned)yngest_queued());
    }
#if CONFIG_LED_TWIN_CRASH_TEST
    if (s_wakes == 3) {
        yngest_step("crash test");
        ESP_LOGE(TAG, "crash test: writing to a bad address");
        *(volatile int *)4 = 1;
    }
#endif
    esp_wifi_stop();
    sleep_now();
}
