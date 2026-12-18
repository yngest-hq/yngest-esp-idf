/*
 * yngest ESP-IDF component: signed firmware updates into A/B partitions.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * desired.firmware names a version, its download URL, size, SHA-256 and a signature over the
 * SHA-256 made with the firmware signing key. The device:
 *   1. checks the signature over the announced SHA-256 with fw_key from yngest_cfg, before
 *      downloading anything;
 *   2. downloads the image over HTTPS with its device certificate into the slot it does not run
 *      from, hashing it on the way, and refuses an image whose size, SHA-256 or embedded version
 *      differ from what desired.firmware says;
 *   3. lets ESP-IDF check the image (chip, format, secure boot), switches the boot partition and
 *      restarts;
 *   4. the new image must connect and get a twin answer on its first wake. Then it is marked
 *      valid. Otherwise the device goes back to the previous image, either right away (the wake
 *      failed) or through the bootloader on the next reset (it crashed or never got that far).
 *
 * Images that failed or rolled back are remembered in NVS by their SHA-256, so a device does not
 * try the same broken image on every wake, also not after a power loss when yngest sends the
 * full desired state again. reported.firmware.update_state tells yngest where the device stands.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "mbedtls/base64.h"
#include "mbedtls/ecp.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include "sdkconfig.h"

#include "yngest_internal.h"

static const char *TAG = "yngest";

#define NS_OTA "yngest_ota"
#define OTA_PATH_PREFIX "/device/v1/firmware/"
#define OTA_PATH_MAX 512
#define OTA_SIG_B64_MAX 128
#define OTA_IMAGE_MAX (4u * 1024u * 1024u)
#define OTA_CHUNK 4096
/* Where the app descriptor sits in an image: right after the image header and the first
 * segment header. */
#define OTA_DESC_OFFSET (sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t))
#define OTA_HEAD_LEN (OTA_DESC_OFFSET + sizeof(esp_app_desc_t))
#if CONFIG_YNGEST_OTA
#define OTA_ENABLED 1
#else
#define OTA_ENABLED 0
#endif

typedef struct {
    bool active;
    char version[33];
    char sha256[65];
    char sig_b64[OTA_SIG_B64_MAX];
    char path[OTA_PATH_MAX];
    uint32_t size;
    uint32_t url_hash;
} plan_t;

static plan_t s_plan;
/* The running image was just installed and has not proven itself yet. */
static bool s_trial;

/* ---------- small helpers ---------- */

/* FNV-1a: tells two download URLs apart, so a new assign (a new URL) gets a fresh try. */
static uint32_t hash32(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

static bool is_hex64(const char *s)
{
    if (strlen(s) != 64) {
        return false;
    }
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static void hex32(const unsigned char in[32], char out[65])
{
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[64] = '\0';
}

static bool unhex32(const char *hex, unsigned char out[32])
{
    if (!is_hex64(hex)) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        char hi = hex[2 * i], lo = hex[2 * i + 1];
        out[i] = (uint8_t)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) | (lo <= '9' ? lo - '0' : lo - 'a' + 10));
    }
    return true;
}

static bool nvs_str(const char *key, char *out, size_t len)
{
    out[0] = '\0';
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t n = len;
    bool ok = nvs_get_str(h, key, out, &n) == ESP_OK;
    nvs_close(h);
    if (!ok) {
        out[0] = '\0';
    }
    return ok;
}

static uint32_t nvs_u32(const char *key)
{
    uint32_t v = 0;
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u32(h, key, &v);
        nvs_close(h);
    }
    return v;
}

/* The trial record, written right before the restart into a new image. */
static void trial_set(const char *label, const char *sha)
{
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_str(h, "try_part", label);
        nvs_set_str(h, "try_sha", sha);
        nvs_erase_key(h, "tries");
        nvs_erase_key(h, "tries_url");
        nvs_commit(h);
        nvs_close(h);
    }
}

static void trial_clear(const char *rolled_back_sha)
{
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_key(h, "try_part");
        nvs_erase_key(h, "try_sha");
        if (rolled_back_sha && rolled_back_sha[0] != '\0') {
            nvs_set_str(h, "rb_sha", rolled_back_sha);
        }
        nvs_commit(h);
        nvs_close(h);
    }
}

/* An image that cannot work on this device (bad signature, wrong SHA-256, expired URL, too
 * many broken downloads): not tried again until yngest assigns it with a new URL. */
static void remember_failure(void)
{
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_str(h, "fail_sha", s_plan.sha256);
        nvs_set_u32(h, "fail_url", s_plan.url_hash);
        nvs_erase_key(h, "tries");
        nvs_erase_key(h, "tries_url");
        nvs_commit(h);
        nvs_close(h);
    }
}

/* A download that broke off (network, server busy): tried again on later wakes, at most
 * CONFIG_YNGEST_OTA_TRIES times for the same URL. */
static void count_try(void)
{
    uint32_t tries = nvs_u32("tries_url") == s_plan.url_hash ? nvs_u32("tries") : 0;
    tries++;
    if (tries >= CONFIG_YNGEST_OTA_TRIES) {
        ESP_LOGW(TAG, "firmware %s: %u downloads failed, giving up until it is assigned again", s_plan.version, (unsigned)tries);
        remember_failure();
        return;
    }
    nvs_handle_t h;
    if (nvs_open(NS_OTA, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u32(h, "tries", tries);
        nvs_set_u32(h, "tries_url", s_plan.url_hash);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* ---------- boot: trial or rollback ---------- */

void yngest_ota_boot(void)
{
    s_trial = false;
    memset(&s_plan, 0, sizeof(s_plan));
    const esp_partition_t *run = esp_ota_get_running_partition();
    char try_part[17], try_sha[65];
    if (nvs_str("try_part", try_part, sizeof(try_part)) && nvs_str("try_sha", try_sha, sizeof(try_sha))) {
        if (run && strcmp(run->label, try_part) == 0) {
            s_trial = true;
            ESP_LOGI(TAG, "new firmware on trial in %s: it must connect on this wake, or the device goes back to the previous one", run->label);
        } else {
            ESP_LOGW(TAG, "the new firmware in %s did not prove itself, back on %s; that image is not installed again",
                     try_part, run ? run->label : "?");
            trial_clear(try_sha);
            yngest_crash_rollback();
        }
    }
    esp_ota_img_states_t st;
    if (run && esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        s_trial = true;
    }
}

void yngest_ota_confirm(void)
{
    if (!s_trial) {
        return;
    }
    s_trial = false;
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    const esp_partition_t *run = esp_ota_get_running_partition();
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "new firmware connected: %s marked valid", run ? run->label : "?");
    } else {
        ESP_LOGW(TAG, "could not mark the running image valid (%s)", esp_err_to_name(err));
    }
    trial_clear(NULL);
}

void yngest_ota_reject(void)
{
    if (!s_trial) {
        return;
    }
    ESP_LOGE(TAG, "the new firmware did not connect on its first wake: going back to the previous firmware");
    esp_err_t err = esp_ota_mark_app_invalid_rollback_and_reboot(); /* returns only on error */
    ESP_LOGE(TAG, "going back is not possible (%s), the new firmware stays", esp_err_to_name(err));
    s_trial = false;
    trial_clear(NULL);
}

/* ---------- plan: what desired.firmware asks for ---------- */

static const char *str_item(const cJSON *obj, const char *name)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, name);
    return cJSON_IsString(it) && it->valuestring ? it->valuestring : NULL;
}

/* The path and query of the download URL. The device fetches it from its own device endpoint,
 * so it never follows a URL to another server. */
static const char *url_path(const char *url)
{
    if (strncmp(url, "https://", 8) != 0) {
        return NULL;
    }
    const char *p = strchr(url + 8, '/');
    return p && strncmp(p, OTA_PATH_PREFIX, strlen(OTA_PATH_PREFIX)) == 0 ? p : NULL;
}

const char *yngest_ota_plan(const cJSON *desired, const char *running_version)
{
    memset(&s_plan, 0, sizeof(s_plan));
    const cJSON *fw = cJSON_IsObject(desired) ? cJSON_GetObjectItemCaseSensitive(desired, "firmware") : NULL;
    if (!cJSON_IsObject(fw)) {
        return "idle";
    }
    const char *version = str_item(fw, "version");
    const char *url = str_item(fw, "url");
    const char *sha = str_item(fw, "sha256");
    const char *sig = str_item(fw, "signature");
    const cJSON *size = cJSON_GetObjectItemCaseSensitive(fw, "size");
    if (version == NULL || url == NULL || sha == NULL || sig == NULL || !cJSON_IsNumber(size)) {
        ESP_LOGW(TAG, "desired.firmware lacks version, url, sha256, signature or size, ignored");
        return "failed";
    }
    if (strcmp(version, running_version) == 0 || strcmp(version, esp_app_get_description()->version) == 0) {
        return "idle";
    }
    char rb[65];
    if (nvs_str("rb_sha", rb, sizeof(rb)) && strcmp(rb, sha) == 0) {
        ESP_LOGW(TAG, "firmware %s rolled back on this device before and is not installed again; assign a fixed version", version);
        return "rolled_back";
    }
    char failed[65];
    uint32_t uh = hash32(url);
    if (nvs_str("fail_sha", failed, sizeof(failed)) && strcmp(failed, sha) == 0 && nvs_u32("fail_url") == uh) {
        ESP_LOGW(TAG, "firmware %s failed on this device before; assign it again for a new try", version);
        return "failed";
    }
    const char *path = url_path(url);
    if (strlen(version) > 32 || !is_hex64(sha) || strlen(sig) >= OTA_SIG_B64_MAX || path == NULL || strlen(path) >= OTA_PATH_MAX ||
        size->valuedouble < 1 || size->valuedouble > OTA_IMAGE_MAX) {
        ESP_LOGW(TAG, "desired.firmware %s is malformed (version, sha256, signature, url or size), ignored", version);
        return "failed";
    }
    if (!OTA_ENABLED) {
        ESP_LOGW(TAG, "firmware %s is assigned, but this build has firmware updates turned off (YNGEST_OTA)", version);
        return "failed";
    }
    s_plan.active = true;
    strlcpy(s_plan.version, version, sizeof(s_plan.version));
    strlcpy(s_plan.sha256, sha, sizeof(s_plan.sha256));
    strlcpy(s_plan.sig_b64, sig, sizeof(s_plan.sig_b64));
    strlcpy(s_plan.path, path, sizeof(s_plan.path));
    s_plan.size = (uint32_t)size->valuedouble;
    s_plan.url_hash = uh;
    ESP_LOGI(TAG, "firmware %s assigned (%" PRIu32 " bytes), installing it after this wake", version, s_plan.size);
    return "downloading";
}

bool yngest_ota_planned(void)
{
    return s_plan.active;
}

/* ---------- install ---------- */

/* Check the signature over the announced SHA-256 with fw_key. Done before the download, and
 * the download must then match that SHA-256, so only an image signed by yngest's firmware
 * key can ever be switched to. */
static esp_err_t verify_signature(const char *fw_key_pem)
{
    if (fw_key_pem == NULL || strstr(fw_key_pem, "BEGIN PUBLIC KEY") == NULL) {
        ESP_LOGE(TAG, "no fw_key in the yngest_cfg partition: the device cannot check firmware signatures, so it installs nothing");
        return ESP_ERR_NOT_FOUND;
    }
    unsigned char digest[32], sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    if (!unhex32(s_plan.sha256, digest) ||
        mbedtls_base64_decode(sig, sizeof(sig), &sig_len, (const unsigned char *)s_plan.sig_b64, strlen(s_plan.sig_b64)) != 0) {
        ESP_LOGE(TAG, "firmware %s: signature is not base64", s_plan.version);
        return ESP_ERR_INVALID_ARG;
    }
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    esp_err_t err = ESP_ERR_INVALID_STATE;
    int rc = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)fw_key_pem, strlen(fw_key_pem) + 1);
    if (rc != 0 || !mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECDSA) || mbedtls_pk_get_bitlen(&pk) != 256) {
        ESP_LOGE(TAG, "fw_key in yngest_cfg is not a P-256 public key (-0x%04x)", (unsigned)-rc);
        err = ESP_ERR_INVALID_ARG;
    } else if (mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, digest, sizeof(digest), sig, sig_len) == 0) {
        err = ESP_OK;
    } else {
        ESP_LOGE(TAG, "firmware %s: the signature does not match fw_key, not installed", s_plan.version);
    }
    mbedtls_pk_free(&pk);
    return err;
}

/* Download into the passive slot, hashing on the way. ESP_OK with the image complete and
 * checked by ESP-IDF; *permanent says whether a failure is worth another try later. */
static esp_err_t download(const esp_partition_t *part, const char *device_endpoint, const char *root_pem, const char *cert_pem,
                          const char *key_pem, bool *permanent)
{
    *permanent = false;
    size_t base = strlen(device_endpoint);
    while (base > 0 && device_endpoint[base - 1] == '/') {
        base--;
    }
    char *url = malloc(base + strlen(s_plan.path) + 1);
    unsigned char *buf = malloc(OTA_CHUNK);
    unsigned char *head = calloc(1, OTA_HEAD_LEN);
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    esp_ota_handle_t ota = 0;
    esp_http_client_handle_t c = NULL;
    esp_err_t err = ESP_ERR_NO_MEM;
    if (url == NULL || buf == NULL || head == NULL) {
        goto out;
    }
    memcpy(url, device_endpoint, base);
    strcpy(url + base, s_plan.path);

    esp_http_client_config_t hc = {
        .url = url,
        .method = HTTP_METHOD_GET,
        .cert_pem = root_pem, /* the private device root, never the public CA bundle */
        .client_cert_pem = cert_pem,
        .client_key_pem = key_pem,
        .timeout_ms = 15000,
        .buffer_size = 2048,
    };
    c = esp_http_client_init(&hc);
    if (c == NULL) {
        err = ESP_FAIL;
        goto out;
    }
    err = esp_http_client_open(c, 0);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "firmware download: cannot reach the device endpoint (%s)", esp_err_to_name(err));
        goto out;
    }
    int64_t len = esp_http_client_fetch_headers(c);
    int status = esp_http_client_get_status_code(c);
    if (status != 200) {
        err = ESP_ERR_INVALID_RESPONSE;
        if (status == 410) {
            ESP_LOGE(TAG, "firmware download: the URL expired (HTTP 410); assign the firmware again for a fresh one");
            *permanent = true;
        } else if (status >= 400 && status < 500 && status != 429) {
            ESP_LOGE(TAG, "firmware download refused (HTTP %d)", status);
            *permanent = true;
        } else {
            ESP_LOGW(TAG, "firmware download: HTTP %d, tried again on a later wake", status);
        }
        goto out;
    }
    if (len > 0 && (uint64_t)len != s_plan.size) {
        ESP_LOGE(TAG, "firmware download: %" PRId64 " bytes offered, desired.firmware says %" PRIu32, len, s_plan.size);
        err = ESP_ERR_INVALID_SIZE;
        *permanent = true;
        goto out;
    }
    /* Sequential writes erase each sector as the image arrives, so the server never waits for
     * an erase of the whole slot. */
    err = esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &ota);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "cannot prepare %s for the update (%s)", part->label, esp_err_to_name(err));
        ota = 0;
        goto out;
    }
    mbedtls_sha256_starts(&sha, 0);
    int64_t deadline = yngest_now_ms() + (int64_t)CONFIG_YNGEST_OTA_TIMEOUT_S * 1000;
    uint32_t total = 0;
    bool head_checked = false;
    ESP_LOGI(TAG, "downloading firmware %s into %s", s_plan.version, part->label);
    while (total < s_plan.size) {
        if (yngest_now_ms() > deadline) {
            ESP_LOGW(TAG, "firmware download took longer than %d s, tried again on a later wake", CONFIG_YNGEST_OTA_TIMEOUT_S);
            err = ESP_ERR_TIMEOUT;
            goto out;
        }
        uint32_t want = s_plan.size - total < OTA_CHUNK ? s_plan.size - total : OTA_CHUNK;
        int r = esp_http_client_read(c, (char *)buf, (int)want);
        if (r <= 0) {
            ESP_LOGW(TAG, "firmware download broke off after %" PRIu32 " of %" PRIu32 " bytes", total, s_plan.size);
            err = ESP_ERR_INVALID_SIZE;
            goto out;
        }
        if (total < OTA_HEAD_LEN) {
            size_t n = OTA_HEAD_LEN - total < (size_t)r ? OTA_HEAD_LEN - total : (size_t)r;
            memcpy(head + total, buf, n);
        }
        mbedtls_sha256_update(&sha, buf, (size_t)r);
        err = esp_ota_write(ota, buf, (size_t)r);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "firmware %s is not an image for this device (%s)", s_plan.version, esp_err_to_name(err));
            *permanent = true;
            goto out;
        }
        total += (uint32_t)r;
        if (!head_checked && total >= OTA_HEAD_LEN) {
            /* The version in the image must be the one yngest announced, or the device would
             * report another version after the restart and download it again and again. */
            head_checked = true;
            const esp_app_desc_t *d = (const esp_app_desc_t *)(head + OTA_DESC_OFFSET);
            if (d->magic_word != ESP_APP_DESC_MAGIC_WORD || strncmp(d->version, s_plan.version, sizeof(d->version)) != 0) {
                ESP_LOGE(TAG, "the image says version %.32s, desired.firmware says %s: not installed. Upload it with the version the build put in (PROJECT_VER)",
                         d->magic_word == ESP_APP_DESC_MAGIC_WORD ? d->version : "(none)", s_plan.version);
                err = ESP_ERR_INVALID_VERSION;
                *permanent = true;
                goto out;
            }
        }
    }
    unsigned char got[32];
    char got_hex[65];
    mbedtls_sha256_finish(&sha, got);
    hex32(got, got_hex);
    if (strcmp(got_hex, s_plan.sha256) != 0) {
        ESP_LOGE(TAG, "firmware %s: SHA-256 of the download does not match desired.firmware, not installed", s_plan.version);
        err = ESP_ERR_INVALID_CRC;
        *permanent = true;
        goto out;
    }
    /* ESP-IDF checks the image itself: format, chip, and the secure boot signature where enabled. */
    err = esp_ota_end(ota);
    ota = 0;
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "ESP-IDF refused firmware %s (%s): %s", s_plan.version, esp_err_to_name(err),
                 err == ESP_ERR_OTA_VALIDATE_FAILED ? "not a valid image for this chip" : "write failed");
        *permanent = err == ESP_ERR_OTA_VALIDATE_FAILED;
    }
out:
    if (ota) {
        esp_ota_abort(ota);
    }
    if (c) {
        esp_http_client_close(c);
        esp_http_client_cleanup(c);
    }
    mbedtls_sha256_free(&sha);
    free(head);
    free(buf);
    free(url);
    return err;
}

esp_err_t yngest_ota_run(const char *device_endpoint, const char *root_pem, const char *cert_pem, const char *key_pem,
                         const char *fw_key_pem)
{
    if (!s_plan.active) {
        return ESP_OK;
    }
    s_plan.active = false;
    esp_err_t err = verify_signature(fw_key_pem);
    if (err != ESP_OK) {
        remember_failure();
        return err;
    }
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (part == NULL) {
        ESP_LOGE(TAG, "no second OTA slot in the partition table: the device cannot update over the air");
        remember_failure();
        return ESP_ERR_NOT_FOUND;
    }
    if (s_plan.size > part->size) {
        ESP_LOGE(TAG, "firmware %s (%" PRIu32 " bytes) is larger than the slot %s (%" PRIu32 " bytes)", s_plan.version, s_plan.size,
                 part->label, part->size);
        remember_failure();
        return ESP_ERR_INVALID_SIZE;
    }
#if !CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    ESP_LOGW(TAG, "built without CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE: a new image that crashes before its first connect is not rolled back");
#endif
    bool permanent = false;
    /* The download has its own time limit; connecting and checking the image come on top. */
    yngest_guard_extend(CONFIG_YNGEST_OTA_TIMEOUT_S + 60);
    err = download(part, device_endpoint, root_pem, cert_pem, key_pem, &permanent);
    if (err != ESP_OK) {
        if (permanent) {
            remember_failure();
        } else {
            count_try();
        }
        return err;
    }
    err = esp_ota_set_boot_partition(part);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "cannot switch the boot partition to %s (%s)", part->label, esp_err_to_name(err));
        count_try();
        return err;
    }
    trial_set(part->label, s_plan.sha256);
    ESP_LOGI(TAG, "firmware %s verified and installed in %s, restarting into it", s_plan.version, part->label);
    esp_restart();
    return ESP_OK; /* not reached */
}

void yngest_ota_forget_plan(void)
{
    memset(&s_plan, 0, sizeof(s_plan));
}
