/*
 * yngest ESP-IDF component: wake loop, twin sync and the reading queue.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_secure_boot.h"
#include "esp_sleep.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "mqtt_client.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "soc/soc_caps.h"

#include "yngest.h"
#include "yngest_internal.h"

static const char *TAG = "yngest";

#define CFG_NS "yngest"
#define MSGID_BLOCK 64
#define BIT_CONNECTED BIT0
#define BIT_FAILED BIT1
#define BIT_SUBSCRIBED BIT2
#define BIT_DELTA BIT3
#define BIT_PUBLISHED BIT4
#define BIT_REFUSED BIT5

/* ---------- queue kept across deep sleep ---------- */

typedef struct {
    uint64_t msg_id;
    int64_t ts_ms;
    char payload[CONFIG_YNGEST_QUEUE_PAYLOAD_MAX];
} entry_t;

typedef struct {
    uint32_t magic;
    uint32_t count;
    uint64_t next_msg_id;
    uint64_t msg_id_limit;
    int64_t applied_version;
    int64_t last_sntp;
    entry_t e[CONFIG_YNGEST_QUEUE_DEPTH];
} retained_t;

#define RETAINED_MAGIC 0x79670001u

/* renew_request ids are at most 64 characters (twin contract). */
#define RENEW_ID_MAX 64
/* Never two renewals within 24 hours; a failed one is retried with backoff up to that. */
#define RENEW_MIN_INTERVAL_S (24 * 3600)

#if SOC_RTC_FAST_MEM_SUPPORTED || SOC_RTC_SLOW_MEM_SUPPORTED
/* RTC memory survives deep sleep. */
#define QUEUE_IN_RTC 1
RTC_DATA_ATTR static retained_t s_ret;
/* An early renewal yngest asked for and the device has not done yet: the id of
 * desired.renew_request (or the twin version for the older renew_early), "" for none. */
RTC_DATA_ATTR static char s_renew_req[RENEW_ID_MAX + 1];
/* Failed renewals in a row, for the backoff. */
RTC_DATA_ATTR static uint32_t s_renew_fails;
/* Failed recoveries in a row, for the backoff. */
RTC_DATA_ATTR static uint32_t s_recover_fails;
/* When the time server last did not answer, 0 for never. */
RTC_DATA_ATTR static int64_t s_sntp_tried;
#else
/* No retained RTC memory on this chip: the queue lives in NVS. */
#define QUEUE_IN_RTC 0
static retained_t s_ret;
/* Lost on a reset, which is fine: yngest repeats the request until the device answers it. */
static char s_renew_req[RENEW_ID_MAX + 1];
static uint32_t s_renew_fails;
static uint32_t s_recover_fails;
static int64_t s_sntp_tried;
#endif

/* ---------- state ---------- */

static void renewed_for(char *out, size_t len);
static void take_renew_request(const cJSON *des, int64_t version);

static yngest_config_t s_cfg;
static char *s_owned[5]; /* provisioning strings read from yngest_cfg */
static yngest_identity_t s_id;
static bool s_enrolled;
static bool s_initialised;
static bool s_sntp_started;
static yngest_desired_cb_t s_desired_cb;
static void *s_desired_ctx;
static yngest_event_cb_t s_event_cb;
static void *s_event_ctx;
/* Refused by yngest after enrolment (revoked or deleted): kept in NVS. */
static yngest_refusal_t s_refusal;
static int s_refused_code; /* the CONNACK code of the last refusal */

static esp_mqtt_client_handle_t s_mqtt;
static EventGroupHandle_t s_events;
static char s_delta[CONFIG_YNGEST_DELTA_MAX];
static size_t s_delta_len;
static int s_sub_msg_id = -1;

/* Published messages and their acknowledgements. Only a spinlock guards them, and it is never held
 * across a call: the MQTT client calls on_mqtt() with its own lock held, so a lock of ours held
 * while publishing (which waits for the client's lock) would stop both tasks for good. */
#define TRACK_MAX (CONFIG_YNGEST_QUEUE_DEPTH + 4)
#define EARLY_MAX 8
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static int s_pending[TRACK_MAX];
static bool s_acked[TRACK_MAX];
static size_t s_npending;
/* Acknowledgements that arrived before publish_tracked() knew the id, newest overwrites oldest. */
static int s_early[EARLY_MAX];
static size_t s_nearly;

static void persist_queue(void)
{
#if !QUEUE_IN_RTC
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "queue", &s_ret, sizeof(s_ret));
        nvs_commit(h);
        nvs_close(h);
    }
#endif
}

/* Drops every queued reading. The msg_id counter, the applied twin version and the time sync
 * stay. */
static void drop_queue(void)
{
    s_ret.count = 0;
    memset(s_ret.e, 0, sizeof(s_ret.e));
    persist_queue();
}

static void load_queue(void)
{
#if !QUEUE_IN_RTC
    nvs_handle_t h;
    size_t len = sizeof(s_ret);
    if (nvs_open("yngest_id", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_blob(h, "queue", &s_ret, &len) != ESP_OK || len != sizeof(s_ret)) {
            memset(&s_ret, 0, sizeof(s_ret));
        }
        nvs_close(h);
    }
#endif
    if (s_ret.magic != RETAINED_MAGIC || s_ret.count > CONFIG_YNGEST_QUEUE_DEPTH) {
        memset(&s_ret, 0, sizeof(s_ret));
        s_ret.magic = RETAINED_MAGIC;
    }
}

static void load_refusal(void)
{
    nvs_handle_t h;
    size_t len = sizeof(s_refusal);
    memset(&s_refusal, 0, sizeof(s_refusal));
    if (nvs_open("yngest_id", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_blob(h, "refusal", &s_refusal, &len) != ESP_OK || len != sizeof(s_refusal)) {
            memset(&s_refusal, 0, sizeof(s_refusal));
        }
        nvs_close(h);
    }
}

/* Written only when the state changes: on refusals and on the first accepted connection after one. */
static void save_refusal(void)
{
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "refusal", &s_refusal, sizeof(s_refusal));
        nvs_commit(h);
        nvs_close(h);
    }
}

/* msg_id is a counter that never repeats: blocks of 64 are reserved in NVS, so a reboot
 * skips ahead instead of reusing ids, and flash sees one write per 64 messages. */
static esp_err_t next_msg_id(uint64_t *out)
{
    if (s_ret.next_msg_id >= s_ret.msg_id_limit) {
        nvs_handle_t h;
        uint64_t blk = 1;
        esp_err_t err = nvs_open("yngest_id", NVS_READWRITE, &h);
        if (err != ESP_OK) {
            return err;
        }
        nvs_get_u64(h, "msgid_blk", &blk);
        if (blk < s_ret.next_msg_id) {
            blk = s_ret.next_msg_id;
        }
        err = nvs_set_u64(h, "msgid_blk", blk + MSGID_BLOCK);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
        if (err != ESP_OK) {
            return err;
        }
        s_ret.next_msg_id = blk;
        s_ret.msg_id_limit = blk + MSGID_BLOCK;
    }
    *out = s_ret.next_msg_id++;
    return ESP_OK;
}

/* ---------- provisioning partition ---------- */

esp_err_t yngest_provisioning_get(const char *key, char *out, size_t len)
{
    static bool tried, ok;
    if (!tried) {
        tried = true;
        esp_err_t err = nvs_flash_init_partition(CONFIG_YNGEST_CFG_PARTITION);
        ok = err == ESP_OK;
        if (!ok) {
            ESP_LOGI(TAG, "no %s partition (%s), using built-in configuration", CONFIG_YNGEST_CFG_PARTITION, esp_err_to_name(err));
        }
    }
    if (!ok) {
        return ESP_ERR_NOT_FOUND;
    }
    nvs_handle_t h;
    if (nvs_open_from_partition(CONFIG_YNGEST_CFG_PARTITION, CFG_NS, NVS_READONLY, &h) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    esp_err_t err = nvs_get_str(h, key, out, &len);
    nvs_close(h);
    return err == ESP_OK ? ESP_OK : ESP_ERR_NOT_FOUND;
}

static const char *prov_or(const char *key, size_t max, int slot, const char *fallback)
{
    char *buf = malloc(max);
    if (buf && yngest_provisioning_get(key, buf, max) == ESP_OK && buf[0] != '\0') {
        s_owned[slot] = buf;
        return buf;
    }
    free(buf);
    return fallback;
}

/* ---------- init ---------- */

esp_err_t yngest_init(const yngest_config_t *config)
{
    if (config == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_initialised) {
        return ESP_OK;
    }
    s_cfg = *config;
    /* The version yngest compares with desired.firmware is the one in the image: an app that
     * reports another one would look like an update that never arrives. */
    const char *image_version = esp_app_get_description()->version;
    if (s_cfg.fw_version == NULL || s_cfg.fw_version[0] == '\0') {
        s_cfg.fw_version = image_version;
    } else if (strcmp(s_cfg.fw_version, image_version) != 0) {
        ESP_LOGW(TAG, "fw_version %s differs from the version in the image (%s): firmware updates compare the image version, "
                 "set PROJECT_VER or pass fw_version = NULL", s_cfg.fw_version, image_version);
    }
    s_cfg.mqtt_endpoint = prov_or("mqtt_uri", 128, 0, config->mqtt_endpoint);
    s_cfg.device_endpoint = prov_or("device_uri", 128, 1, config->device_endpoint);
    s_cfg.claim_code = prov_or("claim_code", 64, 2, config->claim_code);
    s_cfg.root_ca_pem = prov_or("root_pem", 4000, 3, config->root_ca_pem);
    s_cfg.fw_key_pem = prov_or("fw_key", 512, 4, config->fw_key_pem);
    if (s_cfg.root_ca_pem == NULL || strstr(s_cfg.root_ca_pem, "BEGIN CERTIFICATE") == NULL) {
        ESP_LOGE(TAG, "no device root: write root_pem into the %s partition or pass root_ca_pem", CONFIG_YNGEST_CFG_PARTITION);
        yngest_deinit();
        return ESP_ERR_INVALID_ARG;
    }
    if (s_cfg.mqtt_endpoint == NULL || s_cfg.device_endpoint == NULL) {
        ESP_LOGE(TAG, "no endpoints: write mqtt_uri and device_uri into %s or set them in menuconfig", CONFIG_YNGEST_CFG_PARTITION);
        yngest_deinit();
        return ESP_ERR_INVALID_ARG;
    }
    s_events = xEventGroupCreate();
    if (s_events == NULL) {
        yngest_deinit();
        return ESP_ERR_NO_MEM;
    }
    yngest_guard_interval(s_cfg.wake_interval_s);
    load_queue();
    yngest_crash_start();
    yngest_ota_boot();
    yngest_crash_boot();
    load_refusal();
    if (yngest_refusal_new_cfg(&s_refusal, yngest_refusal_hash(s_cfg.claim_code))) {
        /* Refused before, and yngest_cfg now holds another claim code: start over as the new
         * device. Readings of the refused device would land under the new device id: dropped. */
        ESP_LOGW(TAG, "new claim code in %s: forgetting the refused identity and %u queued readings, enrolling again",
                 CONFIG_YNGEST_CFG_PARTITION, (unsigned)s_ret.count);
        yngest_identity_erase();
        memset(&s_refusal, 0, sizeof(s_refusal));
        uint64_t next = s_ret.next_msg_id, limit = s_ret.msg_id_limit;
        memset(&s_ret, 0, sizeof(s_ret));
        s_ret.magic = RETAINED_MAGIC;
        s_ret.next_msg_id = next;
        s_ret.msg_id_limit = limit;
        s_renew_req[0] = '\0';
        s_renew_fails = 0;
        s_recover_fails = 0;
        persist_queue();
    }
    if (s_refusal.refused && s_ret.count > 0) {
        /* Queued before the device was refused (by firmware that kept them): never deliverable. */
        ESP_LOGW(TAG, "refused by yngest: %u queued readings dropped", (unsigned)s_ret.count);
        drop_queue();
    }
    s_enrolled = yngest_identity_load(&s_id) == ESP_OK;
    /* The recovery key is made once, on the first boot, and kept for the device's life. A
     * device without one only loses the way back after an expired certificate. */
    yngest_recovery_key_ensure();
    s_initialised = true;
    ESP_LOGI(TAG, "init, firmware %s, %s, %u readings queued", s_cfg.fw_version,
             s_enrolled ? s_id.device_id : "not enrolled yet", (unsigned)s_ret.count);
    if (s_refusal.refused) {
        ESP_LOGW(TAG, "yngest refuses this device (revoked or deleted): it connects only once every %u s. "
                 "A new claim code in %s, or erasing the flash, starts over",
                 (unsigned)yngest_refused_backoff_s(s_refusal.level), CONFIG_YNGEST_CFG_PARTITION);
    }
    return ESP_OK;
}

esp_err_t yngest_on_event(yngest_event_cb_t cb, void *user_ctx)
{
    s_event_cb = cb;
    s_event_ctx = user_ctx;
    return ESP_OK;
}

bool yngest_refused(void)
{
    return s_refusal.refused != 0;
}

uint32_t yngest_refused_wait_s(void)
{
    if (!s_refusal.refused || !yngest_time_valid()) {
        return 0;
    }
    return (uint32_t)yngest_refusal_wait_s(&s_refusal, (int64_t)time(NULL));
}

esp_err_t yngest_on_desired(yngest_desired_cb_t cb, void *user_ctx)
{
    s_desired_cb = cb;
    s_desired_ctx = user_ctx;
    return ESP_OK;
}

const char *yngest_device_id(void)
{
    return s_enrolled ? s_id.device_id : NULL;
}

size_t yngest_queued(void)
{
    return s_ret.count;
}

/* ---------- time ---------- */

/* One SNTP sync. Says by how much the clock was off, so a drifting clock shows in the log. */
static esp_err_t sntp_sync(void)
{
    if (!s_sntp_started) {
        esp_sntp_config_t sc = ESP_NETIF_SNTP_DEFAULT_CONFIG(CONFIG_YNGEST_SNTP_SERVER);
        esp_err_t err = esp_netif_sntp_init(&sc);
        if (err != ESP_OK) {
            return err;
        }
        s_sntp_started = true;
    } else {
        esp_netif_sntp_start(); /* restarts the service: a fresh sync */
    }
    bool was_valid = yngest_time_valid();
    int64_t offset_ms = yngest_now_ms() - esp_timer_get_time() / 1000;
    if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(CONFIG_YNGEST_SNTP_TIMEOUT_MS)) != ESP_OK) {
        return ESP_ERR_TIMEOUT;
    }
    offset_ms = yngest_now_ms() - esp_timer_get_time() / 1000 - offset_ms;
    if (was_valid && (offset_ms >= 2000 || offset_ms <= -2000)) {
        ESP_LOGI(TAG, "clock corrected by %" PRId64 " s", offset_ms / 1000);
    }
    s_ret.last_sntp = (int64_t)time(NULL);
    return ESP_OK;
}

/* Syncs the clock when the last sync is older than CONFIG_YNGEST_SNTP_INTERVAL_S: the clock that
 * runs in deep sleep drifts by 1 % and more, and every reading carries its time. */
static esp_err_t sync_time(void)
{
    int64_t now = (int64_t)time(NULL);
    int64_t last = s_ret.last_sntp > s_sntp_tried ? s_ret.last_sntp : s_sntp_tried;
    if (yngest_time_valid() && s_ret.last_sntp > 0 && now >= last && now - last < CONFIG_YNGEST_SNTP_INTERVAL_S) {
        return ESP_OK;
    }
    esp_err_t err = sntp_sync();
    if (err == ESP_OK) {
        s_sntp_tried = 0;
        return ESP_OK;
    }
    if (yngest_time_valid()) {
        /* The clock kept running through deep sleep; a missed sync is tolerated and tried again
         * after the interval, so a network without a time server does not cost every wake. */
        s_sntp_tried = (int64_t)time(NULL);
        ESP_LOGW(TAG, "SNTP did not answer, using the retained clock");
        return ESP_OK;
    }
    /* TLS cannot check certificate dates with a clock in 1970: refuse to connect. */
    ESP_LOGE(TAG, "clock not set and SNTP (%s) did not answer: not connecting", CONFIG_YNGEST_SNTP_SERVER);
    return err == ESP_ERR_TIMEOUT ? ESP_ERR_INVALID_STATE : err;
}

/* A recovery request must carry the time within minutes of the server's clock: sync with SNTP
 * now unless that happened in the last few minutes. */
static esp_err_t sync_time_now(void)
{
    int64_t now = (int64_t)time(NULL);
    if (yngest_time_valid() && s_ret.last_sntp > 0 && now - s_ret.last_sntp >= 0 && now - s_ret.last_sntp < 300) {
        return ESP_OK;
    }
    return sntp_sync();
}

/* ---------- MQTT ---------- */

static void topic(char *out, size_t len, const char *suffix)
{
    snprintf(out, len, "yngest/v1/%s/%s", s_id.device_id, suffix);
}

static void track_reset(void)
{
    portENTER_CRITICAL(&s_mux);
    s_npending = 0;
    s_nearly = 0;
    memset(s_early, 0, sizeof(s_early));
    portEXIT_CRITICAL(&s_mux);
}

static void track_ack(int id)
{
    bool known = false;
    portENTER_CRITICAL(&s_mux);
    for (size_t i = 0; i < s_npending; i++) {
        if (s_pending[i] == id) {
            s_acked[i] = true;
            known = true;
        }
    }
    if (!known) {
        s_early[s_nearly++ % EARLY_MAX] = id;
    }
    portEXIT_CRITICAL(&s_mux);
}

/* False when there is no room left to follow this message. */
static bool track_add(int id)
{
    bool ok = false;
    portENTER_CRITICAL(&s_mux);
    if (s_npending < TRACK_MAX) {
        bool acked = false;
        for (size_t i = 0; i < EARLY_MAX; i++) {
            if (s_early[i] == id) {
                acked = true;
                s_early[i] = 0;
            }
        }
        s_pending[s_npending] = id;
        s_acked[s_npending] = acked;
        s_npending++;
        ok = true;
    }
    portEXIT_CRITICAL(&s_mux);
    return ok;
}

static bool track_full(void)
{
    portENTER_CRITICAL(&s_mux);
    bool full = s_npending >= TRACK_MAX;
    portEXIT_CRITICAL(&s_mux);
    return full;
}

static void on_mqtt(void *arg, esp_event_base_t base, int32_t event_id, void *data)
{
    esp_mqtt_event_handle_t ev = data;
    switch ((esp_mqtt_event_id_t)event_id) {
    case MQTT_EVENT_CONNECTED:
        xEventGroupSetBits(s_events, BIT_CONNECTED);
        break;
    case MQTT_EVENT_DISCONNECTED:
        xEventGroupClearBits(s_events, BIT_CONNECTED);
        xEventGroupSetBits(s_events, BIT_FAILED);
        break;
    case MQTT_EVENT_ERROR:
        if (ev->error_handle && ev->error_handle->error_type == MQTT_ERROR_TYPE_TCP_TRANSPORT) {
            ESP_LOGW(TAG, "transport error: tls 0x%x, stack 0x%x", ev->error_handle->esp_tls_last_esp_err,
                     ev->error_handle->esp_tls_stack_err);
        } else if (ev->error_handle && ev->error_handle->error_type == MQTT_ERROR_TYPE_CONNECTION_REFUSED) {
            int code = ev->error_handle->connect_return_code;
            ESP_LOGW(TAG, "connection refused by the server (0x%x)", code);
            /* 4 and 5: the certificate is not accepted. Another try in this wake cannot help. */
            if (code == MQTT_CONNECTION_REFUSE_BAD_USERNAME || code == MQTT_CONNECTION_REFUSE_NOT_AUTHORIZED) {
                s_refused_code = code;
                xEventGroupSetBits(s_events, BIT_REFUSED | BIT_FAILED);
                break;
            }
        }
        xEventGroupSetBits(s_events, BIT_FAILED);
        break;
    case MQTT_EVENT_SUBSCRIBED:
        if (ev->msg_id == s_sub_msg_id) {
            xEventGroupSetBits(s_events, BIT_SUBSCRIBED);
        }
        break;
    case MQTT_EVENT_PUBLISHED:
        track_ack(ev->msg_id);
        xEventGroupSetBits(s_events, BIT_PUBLISHED);
        break;
    case MQTT_EVENT_DATA:
        /* Only twin/delta is subscribed. Large deltas arrive in fragments. */
        if (ev->total_data_len >= (int)sizeof(s_delta)) {
            ESP_LOGW(TAG, "delta of %d bytes is larger than the buffer, ignored", ev->total_data_len);
            break;
        }
        if (ev->current_data_offset == 0) {
            s_delta_len = 0;
        }
        memcpy(s_delta + ev->current_data_offset, ev->data, ev->data_len);
        s_delta_len = ev->current_data_offset + ev->data_len;
        if ((int)s_delta_len == ev->total_data_len) {
            s_delta[s_delta_len] = '\0';
            xEventGroupSetBits(s_events, BIT_DELTA);
        }
        break;
    default:
        break;
    }
}

static void mqtt_close(void)
{
    if (s_mqtt) {
        esp_mqtt_client_disconnect(s_mqtt);
        esp_mqtt_client_stop(s_mqtt);
        esp_mqtt_client_destroy(s_mqtt);
        s_mqtt = NULL;
    }
    xEventGroupClearBits(s_events, BIT_CONNECTED | BIT_FAILED | BIT_SUBSCRIBED | BIT_DELTA | BIT_PUBLISHED | BIT_REFUSED);
}

static esp_err_t mqtt_connect_once(uint32_t wait_ms)
{
    esp_mqtt_client_config_t mc = {
        .broker.address.uri = s_cfg.mqtt_endpoint,
        .broker.verification.certificate = s_cfg.root_ca_pem,
        .credentials.client_id = s_id.device_id,
        .credentials.authentication.certificate = s_id.cert_pem,
        .credentials.authentication.key = s_id.key_pem,
        .session.disable_clean_session = false,
        .session.keepalive = 30,
        .network.disable_auto_reconnect = true,
        .network.timeout_ms = 10000,
    };
    xEventGroupClearBits(s_events, BIT_CONNECTED | BIT_FAILED | BIT_REFUSED);
    s_mqtt = esp_mqtt_client_init(&mc);
    if (s_mqtt == NULL) {
        return ESP_ERR_NO_MEM;
    }
    esp_mqtt_client_register_event(s_mqtt, ESP_EVENT_ANY_ID, on_mqtt, NULL);
    esp_err_t err = esp_mqtt_client_start(s_mqtt);
    if (err != ESP_OK) {
        mqtt_close();
        return err;
    }
    EventBits_t b = xEventGroupWaitBits(s_events, BIT_CONNECTED | BIT_FAILED, pdFALSE, pdFALSE, pdMS_TO_TICKS(wait_ms));
    if (b & BIT_CONNECTED) {
        return ESP_OK;
    }
    bool refused = (xEventGroupGetBits(s_events) & BIT_REFUSED) != 0;
    mqtt_close();
    return refused ? ESP_ERR_NOT_ALLOWED : ESP_ERR_TIMEOUT;
}

/* Exponential backoff with full jitter until the deadline, never a fixed interval.
 * ESP_ERR_NOT_ALLOWED at once when the server refuses the certificate. */
static esp_err_t mqtt_connect(int64_t deadline_ms)
{
    for (uint32_t attempt = 0;; attempt++) {
        int64_t left = deadline_ms - yngest_now_ms();
        if (left <= 0) {
            return ESP_ERR_TIMEOUT;
        }
        esp_err_t err = mqtt_connect_once(left > 15000 ? 15000 : (uint32_t)left);
        if (err == ESP_OK || err == ESP_ERR_NOT_ALLOWED) {
            return err;
        }
        uint32_t wait = yngest_backoff_ms(attempt, CONFIG_YNGEST_BACKOFF_BASE_MS, CONFIG_YNGEST_BACKOFF_CAP_MS);
        left = deadline_ms - yngest_now_ms();
        if ((int64_t)wait >= left) {
            return ESP_ERR_TIMEOUT;
        }
        ESP_LOGW(TAG, "connect failed, retry %" PRIu32 " in %" PRIu32 " ms", attempt + 1, wait);
        vTaskDelay(pdMS_TO_TICKS(wait));
    }
}

/* Publish with QoS 1 and remember the id, so flush can wait for the PUBACK. */
static int publish_tracked(const char *suffix, const char *data)
{
    char t[96];
    topic(t, sizeof(t), suffix);
    if (track_full()) {
        return -1;
    }
    int id = esp_mqtt_client_publish(s_mqtt, t, data, 0, 1, 0);
    if (id > 0 && !track_add(id)) {
        return -1;
    }
    return id;
}

static bool all_acked(void)
{
    bool ok = true;
    portENTER_CRITICAL(&s_mux);
    for (size_t i = 0; i < s_npending; i++) {
        ok = ok && s_acked[i];
    }
    portEXIT_CRITICAL(&s_mux);
    return ok;
}

static bool is_acked(int id)
{
    bool ok = false;
    portENTER_CRITICAL(&s_mux);
    for (size_t i = 0; i < s_npending; i++) {
        if (s_pending[i] == id) {
            ok = s_acked[i];
        }
    }
    portEXIT_CRITICAL(&s_mux);
    return ok;
}

static void wait_acks(int64_t deadline_ms)
{
    while (!all_acked() && yngest_now_ms() < deadline_ms && (xEventGroupGetBits(s_events) & BIT_CONNECTED)) {
        xEventGroupWaitBits(s_events, BIT_PUBLISHED, pdTRUE, pdFALSE, pdMS_TO_TICKS(200));
    }
}

/* ---------- posture ---------- */

static cJSON *posture(void)
{
    cJSON *p = cJSON_CreateObject();
    bool fe = esp_flash_encryption_enabled();
    cJSON_AddBoolToObject(p, "secure_boot", esp_secure_boot_enabled());
    cJSON_AddBoolToObject(p, "flash_encryption", fe);
#if CONFIG_NVS_ENCRYPTION
    cJSON_AddStringToObject(p, "key_storage", fe ? "nvs_encrypted" : "nvs_plain");
#else
    cJSON_AddStringToObject(p, "key_storage", "nvs_plain");
#endif
    cJSON_AddStringToObject(p, "idf_version", esp_get_idf_version());
    cJSON_AddStringToObject(p, "sdk_version", YNGEST_SDK_VERSION);
    return p;
}

/* What the device is, so the console groups devices and picks their picture. */
static cJSON *hardware(void)
{
    cJSON *h = cJSON_CreateObject();
    esp_chip_info_t info;
    esp_chip_info(&info);
    cJSON_AddStringToObject(h, "chip", CONFIG_IDF_TARGET);
    char rev[16];
    snprintf(rev, sizeof(rev), "v%d.%d", info.revision / 100, info.revision % 100);
    cJSON_AddStringToObject(h, "revision", rev);
    uint32_t flash = 0;
    if (esp_flash_get_size(NULL, &flash) == ESP_OK) {
        cJSON_AddNumberToObject(h, "flash_mb", flash / (1024 * 1024));
    }
    if (CONFIG_YNGEST_BOARD[0] != '\0') {
        cJSON_AddStringToObject(h, "board", CONFIG_YNGEST_BOARD);
    }
    return h;
}

/* ---------- wake ---------- */

/* False until the first twin answer of this boot. It lives in RAM, so it is false again after
 * every deep sleep too; the wakeup cause tells a deep-sleep wake from a cold boot. */
static bool s_synced_this_boot;

/* After a cold boot (power-on, reset, brownout, crash: anything but a wake from deep sleep)
 * the app kept nothing it applied, while reported in yngest still shows the old values. So
 * the first twin request of such a boot asks for every desired key, not only the ones that
 * differ from reported. */
static bool want_full_desired(void)
{
    return !s_synced_this_boot && esp_sleep_get_wakeup_cause() == ESP_SLEEP_WAKEUP_UNDEFINED;
}

static esp_err_t twin_sync(int64_t deadline_ms)
{
    char t[96];
    topic(t, sizeof(t), "twin/delta");
    xEventGroupClearBits(s_events, BIT_SUBSCRIBED | BIT_DELTA);
    s_sub_msg_id = esp_mqtt_client_subscribe(s_mqtt, t, 1);
    if (s_sub_msg_id < 0) {
        return ESP_FAIL;
    }
    int64_t left = deadline_ms - yngest_now_ms();
    if (!(xEventGroupWaitBits(s_events, BIT_SUBSCRIBED, pdFALSE, pdFALSE, pdMS_TO_TICKS(left > 0 ? left : 1)) & BIT_SUBSCRIBED)) {
        return ESP_ERR_TIMEOUT;
    }
    /* Ask for the delta: a clean session gets nothing unasked. */
    topic(t, sizeof(t), "twin/get");
    bool full = want_full_desired();
    const char *get = full ? "{\"full\":true}" : "";
    if (full) {
        ESP_LOGI(TAG, "first wake after a cold boot: asking for the full desired state");
    }
    if (esp_mqtt_client_publish(s_mqtt, t, get, 0, 1, 0) < 0) {
        return ESP_FAIL;
    }
    left = deadline_ms - yngest_now_ms();
    if (!(xEventGroupWaitBits(s_events, BIT_DELTA, pdTRUE, pdFALSE, pdMS_TO_TICKS(left > 0 ? left : 1)) & BIT_DELTA)) {
        ESP_LOGW(TAG, "no twin delta before the timeout");
        return ESP_ERR_TIMEOUT;
    }
    cJSON *delta = cJSON_Parse(s_delta);
    const cJSON *ver = delta ? cJSON_GetObjectItemCaseSensitive(delta, "version") : NULL;
    const cJSON *des = delta ? cJSON_GetObjectItemCaseSensitive(delta, "desired") : NULL;
    if (!cJSON_IsNumber(ver)) {
        cJSON_Delete(delta);
        return ESP_ERR_INVALID_RESPONSE;
    }
    s_synced_this_boot = true;
    /* A twin answer proves the new image can connect: keep it. */
    yngest_ota_confirm();
    /* renew_request is yngest's own request, for example when an issuing CA moves. The
     * renewal runs after the disconnect, so two TLS sessions never share the heap. */
    take_renew_request(des, (int64_t)ver->valuedouble);
    /* A delta older than the version this device already applied is stale (for example a
     * retained answer racing a newer one): it is not handed to the app again. */
    int64_t version = (int64_t)ver->valuedouble;
    if (version < s_ret.applied_version) {
        ESP_LOGW(TAG, "twin delta version %" PRId64 " is older than the applied %" PRId64 ", ignored", version, s_ret.applied_version);
        cJSON_Delete(delta);
        return ESP_OK;
    }
    if (cJSON_IsObject(des) && des->child != NULL && s_desired_cb) {
        char *ds = cJSON_PrintUnformatted(des);
        if (ds) {
            s_desired_cb(ds, s_desired_ctx);
            cJSON_free(ds);
        }
    }
    s_ret.applied_version = (int64_t)ver->valuedouble;
    /* desired.firmware: install it after this wake when it names another version. */
    const char *update_state = yngest_ota_plan(des, s_cfg.fw_version);
    cJSON_Delete(delta);

    cJSON *rep = cJSON_CreateObject();
    cJSON_AddNumberToObject(rep, "applied_version", (double)s_ret.applied_version);
    cJSON *fw = cJSON_AddObjectToObject(rep, "firmware");
    cJSON_AddStringToObject(fw, "version", s_cfg.fw_version);
    const esp_partition_t *run = esp_ota_get_running_partition();
    if (run) {
        cJSON_AddStringToObject(fw, "partition", run->label);
    }
    cJSON_AddStringToObject(fw, "update_state", update_state);
    cJSON_AddItemToObject(rep, "posture", posture());
    cJSON_AddItemToObject(rep, "hardware", hardware());
    if (s_cfg.wake_interval_s > 0) {
        cJSON_AddNumberToObject(rep, "wake_interval_s", s_cfg.wake_interval_s);
    }
    /* The last renew request this device handled: yngest removes the request when it sees it. */
    char done[RENEW_ID_MAX + 1];
    renewed_for(done, sizeof(done));
    if (done[0] != '\0') {
        cJSON_AddStringToObject(rep, "renewed_for", done);
    }
    char *rs = cJSON_PrintUnformatted(rep);
    cJSON_Delete(rep);
    int id = rs ? publish_tracked("twin/reported", rs) : -1;
    cJSON_free(rs);
    return id > 0 ? ESP_OK : ESP_FAIL;
}

/* ---------- renewal state in NVS (survives a power loss, unlike RTC memory) ---------- */

/* The earliest time (Unix seconds) the device may renew again, 0 for any time. */
static int64_t renew_not_before(void)
{
    int64_t nb = 0;
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READONLY, &h) == ESP_OK) {
        nvs_get_i64(h, "renew_nb", &nb);
        nvs_close(h);
    }
    return nb;
}

static void set_renew_not_before(int64_t nb)
{
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_i64(h, "renew_nb", nb);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* The id of the last renew request this device handled, "" for none. A full twin answer after
 * a cold boot repeats a request yngest has not removed yet; this keeps it from running twice. */
static void renewed_for(char *out, size_t len)
{
    out[0] = '\0';
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READONLY, &h) == ESP_OK) {
        size_t n = len;
        if (nvs_get_str(h, "renewed_for", out, &n) != ESP_OK) {
            out[0] = '\0';
        }
        nvs_close(h);
    }
}

static void set_renewed_for(const char *id)
{
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_str(h, "renewed_for", id);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* Note an early renewal yngest asks for in this delta: desired.renew_request, or the older
 * renew_early as a request whose id is the twin version. One renewal per id. */
static void take_renew_request(const cJSON *des, int64_t version)
{
    char id[RENEW_ID_MAX + 1] = "";
    const cJSON *req = cJSON_IsObject(des) ? cJSON_GetObjectItemCaseSensitive(des, "renew_request") : NULL;
    const cJSON *early = cJSON_IsObject(des) ? cJSON_GetObjectItemCaseSensitive(des, "renew_early") : NULL;
    if (cJSON_IsString(req) && req->valuestring[0] != '\0' && strlen(req->valuestring) <= RENEW_ID_MAX) {
        strcpy(id, req->valuestring);
    } else if (cJSON_IsTrue(early)) {
        snprintf(id, sizeof(id), "%" PRId64, version);
    } else {
        return;
    }
    char done[RENEW_ID_MAX + 1];
    renewed_for(done, sizeof(done));
    if (strcmp(id, done) == 0 || strcmp(id, s_renew_req) == 0) {
        return;
    }
    ESP_LOGI(TAG, "yngest asks for an early renewal (request %s)", id);
    strcpy(s_renew_req, id);
}

/* Renew the certificate with a new key. A failure is never fatal: the current certificate
 * stays valid until its end date, and a later wake tries again after a backoff with jitter.
 * Never two renewals within 24 hours, also across a power loss (the time is in NVS). */
static void try_renew(const char *reason)
{
    int64_t now = (int64_t)time(NULL);
    int64_t nb = renew_not_before();
    if (now < nb) {
        ESP_LOGI(TAG, "renewal (%s) waits until %" PRId64 " s from now", reason, nb - now);
        return;
    }
    ESP_LOGI(TAG, "renewing the certificate (%s)", reason);
    yngest_step("renew");
    uint32_t retry_after_s = 0;
    esp_err_t err = yngest_identity_renew(&s_id, s_cfg.device_endpoint, s_cfg.root_ca_pem, &retry_after_s);
    if (err == ESP_OK || err == ESP_ERR_INVALID_STATE) {
        /* Renewed, or the server says there is nothing to renew: either way the request is done. */
        if (s_renew_req[0] != '\0') {
            set_renewed_for(s_renew_req);
            s_renew_req[0] = '\0';
        }
        s_renew_fails = 0;
        if (err == ESP_OK) {
            set_renew_not_before(now + RENEW_MIN_INTERVAL_S);
        }
        return;
    }
    if (err == ESP_ERR_NOT_ALLOWED) {
        /* Renewed less than 24 hours ago on the server's clock: wait as long as it says. */
        set_renew_not_before(now + (retry_after_s > 0 ? retry_after_s : RENEW_MIN_INTERVAL_S));
        return;
    }
    uint32_t wait_s = yngest_backoff_ms(s_renew_fails < 16 ? s_renew_fails : 16, 60 * 1000, RENEW_MIN_INTERVAL_S * 1000u) / 1000;
    s_renew_fails++;
    set_renew_not_before(now + wait_s);
    ESP_LOGW(TAG, "renewal failed (%s), the current certificate stays in use; next try in %u s at the earliest",
             esp_err_to_name(err), (unsigned)wait_s);
}

/* The certificate has passed its end date on the device's clock. */
static bool cert_expired(void)
{
    return s_enrolled && yngest_time_valid() && s_id.not_after > 0 && (int64_t)time(NULL) >= s_id.not_after;
}

/* The earliest time (Unix seconds) the device may try a recovery again, 0 for any time. */
static int64_t recover_not_before(void)
{
    int64_t nb = 0;
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READONLY, &h) == ESP_OK) {
        nvs_get_i64(h, "recov_nb", &nb);
        nvs_close(h);
    }
    return nb;
}

static void set_recover_not_before(int64_t nb)
{
    nvs_handle_t h;
    if (nvs_open("yngest_id", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_i64(h, "recov_nb", nb);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* The certificate expired while the device was off: get a new one with the recovery key,
 * before connecting. ESP_OK when the device has a valid certificate afterwards (recovered, or
 * yngest says the old one is still valid). A refused or failed recovery is retried on a later
 * wake after a backoff with jitter (10 minutes up to a day), kept in NVS across power loss. */
static esp_err_t try_recover(void)
{
    int64_t now = (int64_t)time(NULL);
    int64_t nb = recover_not_before();
    if (now < nb) {
        ESP_LOGW(TAG, "certificate expired; next recovery attempt in %" PRId64 " s", nb - now);
        return ESP_ERR_INVALID_STATE;
    }
    if (sync_time_now() != ESP_OK) {
        ESP_LOGW(TAG, "certificate expired, but SNTP did not answer: recovery needs the exact time, retried on the next wake");
        return ESP_ERR_TIMEOUT;
    }
    if (!cert_expired()) {
        return ESP_OK; /* the clock was ahead: the certificate is still valid */
    }
    ESP_LOGI(TAG, "certificate expired, recovering with the recovery key");
    uint32_t retry_after_s = 0;
    esp_err_t err = yngest_identity_recover(&s_id, s_cfg.device_endpoint, s_cfg.root_ca_pem, &retry_after_s);
    now = (int64_t)time(NULL);
    if (err == ESP_OK || err == ESP_ERR_INVALID_STATE) {
        s_recover_fails = 0;
        set_recover_not_before(0);
        return ESP_OK;
    }
    if (err == ESP_ERR_NOT_ALLOWED) {
        set_recover_not_before(now + (retry_after_s > 0 ? retry_after_s : RENEW_MIN_INTERVAL_S));
        return err;
    }
    uint32_t wait_s = yngest_backoff_ms(s_recover_fails < 16 ? s_recover_fails : 16, 600 * 1000, RENEW_MIN_INTERVAL_S * 1000u) / 1000;
    s_recover_fails++;
    set_recover_not_before(now + wait_s);
    ESP_LOGW(TAG, "recovery failed (%s); next try in %u s at the earliest. A device that is revoked or lost its recovery key needs a new claim code",
             esp_err_to_name(err), (unsigned)wait_s);
    return err;
}

static esp_err_t wake(uint32_t timeout_ms);

esp_err_t yngest_wake(uint32_t timeout_ms)
{
    if (!s_initialised) {
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t err = wake(timeout_ms);
    if (err != ESP_OK && err != ESP_ERR_NOT_ALLOWED) {
        /* A new image that cannot connect on its first wake goes back to the previous one. A
         * refused certificate is no fault of the image: it stays. */
        yngest_ota_reject();
    }
    if (err == ESP_ERR_NOT_ALLOWED && s_refusal.refused && s_event_cb) {
        s_event_cb(YNGEST_EVENT_REFUSED, s_event_ctx);
    }
    return err;
}

/* The server refused the certificate (CONNACK 4 or 5) after a successful enrolment: no more
 * tries in this wake. A second refusal in a row tries the recovery key once; if yngest refuses
 * that too, the device enters the refused state and connects only once an hour, then up to once
 * a day. A recovery that never got yngest's answer (no DNS, no network, a server error) keeps
 * the readings and is tried again after the next refusal. ESP_OK only when a recovered
 * certificate connected. */
static esp_err_t on_refused(int64_t deadline)
{
    int64_t now = (int64_t)time(NULL);
    uint32_t cfg = yngest_refusal_hash(s_cfg.claim_code);
    yngest_refusal_step_t step = yngest_refusal_on_refused(&s_refusal, now, cfg, esp_random());
    save_refusal();
    if (step == YNGEST_REFUSAL_NEXT_WAKE) {
        ESP_LOGW(TAG, "yngest refused the certificate of %s (0x%x): no more tries in this wake. Is the device revoked or deleted?",
                 s_id.device_id, s_refused_code);
        return ESP_ERR_NOT_ALLOWED;
    }
    if (step == YNGEST_REFUSAL_RECOVER) {
        ESP_LOGW(TAG, "refused twice in a row: trying the recovery key once");
        uint32_t retry_after_s = 0;
        esp_err_t rerr = sync_time_now() == ESP_OK
                             ? yngest_identity_recover(&s_id, s_cfg.device_endpoint, s_cfg.root_ca_pem, &retry_after_s)
                             : ESP_ERR_TIMEOUT;
        if (rerr == ESP_OK) {
            yngest_refusal_on_recovered(&s_refusal);
            save_refusal();
            esp_err_t err = mqtt_connect(deadline);
            if (err == ESP_ERR_NOT_ALLOWED) {
                return on_refused(deadline); /* counts as the first refusal of the new certificate */
            }
            if (err == ESP_OK && yngest_refusal_on_accepted(&s_refusal)) {
                save_refusal();
            }
            return err;
        }
        bool refused = yngest_refusal_on_recover_failed(&s_refusal, rerr, (int64_t)time(NULL), cfg, esp_random());
        save_refusal();
        if (!refused) {
            /* No answer from yngest (DNS, network, server error, rate limit): not a refusal.
             * The readings stay for the next wake. */
            ESP_LOGW(TAG, "recovery did not reach yngest's verdict (%s): %u readings stay queued, the recovery is tried again after the next refusal",
                     esp_err_to_name(rerr), (unsigned)s_ret.count);
            return ESP_ERR_NOT_ALLOWED;
        }
    }
    /* Readings of a refused device could never be delivered under its id: dropped, and
     * yngest_send() queues no new ones until the state ends. */
    unsigned dropped = (unsigned)s_ret.count;
    drop_queue();
    ESP_LOGE(TAG, "yngest refuses %s (revoked or deleted): %u queued readings dropped and no new ones queued, "
             "next connection attempt in %u s. A new claim code in %s, or erasing the flash, starts over",
             s_id.device_id, dropped, (unsigned)yngest_refusal_wait_s(&s_refusal, (int64_t)time(NULL)),
             CONFIG_YNGEST_CFG_PARTITION);
    return ESP_ERR_NOT_ALLOWED;
}

/* A report of an unexpected reset goes out first, right after the twin: a device that crashes
 * later in every wake still gets it through. */
static void send_crash_report(int64_t deadline_ms)
{
    char *msg = yngest_crash_take();
    if (msg == NULL) {
        return;
    }
    yngest_step("crash report");
    int id = publish_tracked("crash", msg);
    free(msg);
    int64_t until = yngest_now_ms() + 5000;
    while (id > 0 && !is_acked(id) && yngest_now_ms() < (until < deadline_ms ? until : deadline_ms) &&
           (xEventGroupGetBits(s_events) & BIT_CONNECTED)) {
        xEventGroupWaitBits(s_events, BIT_PUBLISHED, pdTRUE, pdFALSE, pdMS_TO_TICKS(200));
    }
    if (id > 0 && is_acked(id)) {
        yngest_crash_sent();
    } else {
        ESP_LOGW(TAG, "crash report not acknowledged, tried again on the next wake");
    }
}

static esp_err_t wake(uint32_t timeout_ms)
{
    int64_t deadline = yngest_now_ms() + timeout_ms;
    yngest_step("time");
    esp_err_t err = sync_time();
    if (err != ESP_OK) {
        return err;
    }
    /* sync_time may have moved the wall clock: recompute the deadline from now. */
    deadline = yngest_now_ms() + timeout_ms;
    /* Refused by yngest: no connection, no renewal, no recovery until the backoff has passed. */
    int64_t wait_s = yngest_refusal_wait_s(&s_refusal, (int64_t)time(NULL));
    if (wait_s > 0) {
        ESP_LOGW(TAG, "refused by yngest: next connection attempt in %" PRId64 " s", wait_s);
        return ESP_ERR_NOT_ALLOWED;
    }
    if (!s_enrolled) {
        yngest_step("enrol");
        err = yngest_identity_enroll(&s_id, s_cfg.device_endpoint, s_cfg.root_ca_pem, s_cfg.claim_code);
        if (err != ESP_OK) {
            return err;
        }
        s_enrolled = true;
    }
    /* An expired certificate cannot connect or renew: recover it first. */
    if (cert_expired()) {
        yngest_step("recover");
        err = try_recover();
        if (err != ESP_OK) {
            return err;
        }
        deadline = yngest_now_ms() + timeout_ms;
    }
    /* Renew before connecting, over HTTPS, so this wake already uses the new certificate. */
    if (yngest_cert_renewal_due()) {
        try_renew("inside the renewal window");
    } else if (s_renew_req[0] != '\0') {
        try_renew("requested by yngest");
    }
    track_reset();
    yngest_step("connect");
    err = mqtt_connect(deadline);
    if (err == ESP_ERR_NOT_ALLOWED) {
        err = on_refused(deadline);
        if (err != ESP_OK) {
            return err;
        }
    } else if (err != ESP_OK) {
        ESP_LOGW(TAG, "not connected before the timeout");
        return err;
    } else if (yngest_refusal_on_accepted(&s_refusal)) {
        ESP_LOGI(TAG, "yngest accepts this device again");
        save_refusal();
    }
    yngest_step("twin");
    err = twin_sync(deadline);
    if (err != ESP_OK) {
        mqtt_close();
        return err;
    }
    send_crash_report(deadline);
    yngest_step("connected");
    return ESP_OK;
}

esp_err_t yngest_report(const char *reported_json)
{
    if (reported_json == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_mqtt == NULL || !(xEventGroupGetBits(s_events) & BIT_CONNECTED)) {
        return ESP_ERR_INVALID_STATE;
    }
    cJSON *j = cJSON_Parse(reported_json);
    bool obj = cJSON_IsObject(j);
    /* The app applied a new wake interval: the SDK's own report must say the same, or it
     * would overwrite the app's value right after the callback. */
    const cJSON *wi = obj ? cJSON_GetObjectItemCaseSensitive(j, "wake_interval_s") : NULL;
    if (cJSON_IsNumber(wi) && wi->valuedouble >= 1) {
        s_cfg.wake_interval_s = (uint32_t)wi->valuedouble;
        yngest_guard_interval(s_cfg.wake_interval_s);
    }
    cJSON_Delete(j);
    if (!obj) {
        return ESP_ERR_INVALID_ARG;
    }
    return publish_tracked("twin/reported", reported_json) > 0 ? ESP_OK : ESP_FAIL;
}

esp_err_t yngest_send(const char *payload_json)
{
    if (!s_initialised) {
        return ESP_ERR_INVALID_STATE;
    }
    if (payload_json == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (strlen(payload_json) >= CONFIG_YNGEST_QUEUE_PAYLOAD_MAX) {
        ESP_LOGE(TAG, "reading larger than YNGEST_QUEUE_PAYLOAD_MAX (%d bytes)", CONFIG_YNGEST_QUEUE_PAYLOAD_MAX);
        return ESP_ERR_INVALID_SIZE;
    }
    cJSON *j = cJSON_Parse(payload_json);
    bool ok = j != NULL;
    cJSON_Delete(j);
    if (!ok) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_refusal.refused) {
        /* It could never be delivered under this device id. */
        ESP_LOGW(TAG, "refused by yngest: reading not queued");
        return ESP_ERR_NOT_ALLOWED;
    }
    if (!yngest_time_valid()) {
        ESP_LOGE(TAG, "clock not set, call yngest_wake() first so the reading gets a real time");
        return ESP_ERR_INVALID_STATE;
    }
    if (s_ret.count == CONFIG_YNGEST_QUEUE_DEPTH) {
        /* Full: drop the oldest so the newest data survives. */
        ESP_LOGW(TAG, "queue full, oldest reading dropped");
        memmove(&s_ret.e[0], &s_ret.e[1], sizeof(entry_t) * (CONFIG_YNGEST_QUEUE_DEPTH - 1));
        s_ret.count--;
    }
    entry_t *e = &s_ret.e[s_ret.count];
    esp_err_t err = next_msg_id(&e->msg_id);
    if (err != ESP_OK) {
        return err;
    }
    e->ts_ms = yngest_now_ms();
    strlcpy(e->payload, payload_json, sizeof(e->payload));
    s_ret.count++;
    persist_queue();
    return ESP_OK;
}

esp_err_t yngest_flush_and_disconnect(uint32_t timeout_ms)
{
    if (!s_initialised) {
        return ESP_ERR_INVALID_STATE;
    }
    int64_t deadline = yngest_now_ms() + timeout_ms;
    esp_err_t res = ESP_OK;
    if (s_mqtt == NULL || !(xEventGroupGetBits(s_events) & BIT_CONNECTED)) {
        res = ESP_ERR_INVALID_STATE;
        goto out;
    }
    yngest_step("send");
    int ids[CONFIG_YNGEST_QUEUE_DEPTH];
    uint32_t n = s_ret.count;
    for (uint32_t i = 0; i < n; i++) {
        char ts[32];
        yngest_format_time(s_ret.e[i].ts_ms, ts, sizeof(ts));
        char *msg = malloc(CONFIG_YNGEST_QUEUE_PAYLOAD_MAX + 160);
        if (msg == NULL) {
            ids[i] = -1;
            continue;
        }
        snprintf(msg, CONFIG_YNGEST_QUEUE_PAYLOAD_MAX + 160, "{\"msg_id\":\"%" PRIu64 "\",\"ts\":\"%s\",\"fw\":\"%s\",\"payload\":%s}",
                 s_ret.e[i].msg_id, ts, s_cfg.fw_version, s_ret.e[i].payload);
        ids[i] = publish_tracked("up", msg);
        free(msg);
    }
    yngest_step("wait for ack");
    wait_acks(deadline);
    /* Keep what was not acknowledged for the next wake, in order. */
    uint32_t kept = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (ids[i] > 0 && is_acked(ids[i])) {
            continue;
        }
        if (kept != i) {
            s_ret.e[kept] = s_ret.e[i];
        }
        kept++;
    }
    s_ret.count = kept;
    persist_queue();
    if (kept > 0 || !all_acked()) {
        ESP_LOGW(TAG, "%u readings not acknowledged, kept for the next wake", (unsigned)kept);
        res = ESP_ERR_TIMEOUT;
    } else {
        ESP_LOGI(TAG, "%u readings sent and acknowledged", (unsigned)n);
    }
out:
    yngest_step("disconnect");
    if (s_mqtt) {
        mqtt_close();
    }
    /* A renew request arrived with this wake's delta: renew now, after the MQTT session is
     * closed. The next wake reports renewed_for. */
    if (s_renew_req[0] != '\0' && s_enrolled && yngest_time_valid() && !cert_expired()) {
        try_renew("requested by yngest");
    }
    /* A new firmware version assigned in this wake's twin: install it now, also after the MQTT
     * session, and restart into it. Returns only when the install failed; the next wake
     * reports that. */
    if (yngest_ota_planned() && s_enrolled && !cert_expired()) {
        yngest_step("firmware update");
        yngest_ota_run(s_cfg.device_endpoint, s_cfg.root_ca_pem, s_id.cert_pem, s_id.key_pem, s_cfg.fw_key_pem);
    }
    yngest_ota_forget_plan();
    yngest_step("sent");
    return res;
}

bool yngest_cert_renewal_due(void)
{
    if (!s_enrolled || !yngest_time_valid()) {
        return false;
    }
    int64_t now = (int64_t)time(NULL);
    int64_t opens = s_id.window_opens;
    if (opens <= 0) {
        /* No window from the server: at the latest four weeks before the end. */
        opens = s_id.not_after - 28 * 24 * 3600;
    }
    return now >= opens;
}

void yngest_deinit(void)
{
    if (s_mqtt) {
        mqtt_close();
    }
    yngest_identity_free(&s_id);
    for (size_t i = 0; i < sizeof(s_owned) / sizeof(s_owned[0]); i++) {
        free(s_owned[i]);
        s_owned[i] = NULL;
    }
    if (s_events) {
        vEventGroupDelete(s_events);
        s_events = NULL;
    }
    yngest_ota_forget_plan();
    memset(&s_cfg, 0, sizeof(s_cfg));
    s_event_cb = NULL;
    s_event_ctx = NULL;
    s_enrolled = false;
    s_initialised = false;
}
