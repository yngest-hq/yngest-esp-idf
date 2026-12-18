/*
 * yngest ESP-IDF component: device identity.
 * The key is made on the chip and never leaves it. Only a CSR goes to the server.
 * A second key, the recovery key, is made at first boot and kept for the device's life. It
 * signs only recovery requests, when the certificate expired while the device was off.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>

#include "cJSON.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509_csr.h"
#include "nvs.h"

#include "yngest_internal.h"

static const char *TAG = "yngest";

#define NS_ID "yngest_id"
#define PEM_MAX 2048
#define RESP_MAX 6144

/* ---------- time ---------- */

static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

int64_t yngest_parse_time(const char *s)
{
    int y, mo, d, h, mi, se;
    if (s == NULL || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) != 6) {
        return -1;
    }
    /* The server always answers in UTC ("Z"). */
    return days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600 + mi * 60 + se;
}

void yngest_format_time(int64_t ms, char *out, size_t len)
{
    time_t t = (time_t)(ms / 1000);
    struct tm tm;
    gmtime_r(&t, &tm);
    snprintf(out, len, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec, (int)(ms % 1000));
}

int64_t yngest_now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

bool yngest_time_valid(void)
{
    return (int64_t)time(NULL) >= YNGEST_MIN_VALID_TIME;
}

uint32_t yngest_backoff_ms(uint32_t attempt, uint32_t base_ms, uint32_t cap_ms)
{
    uint64_t d = base_ms;
    for (uint32_t i = 0; i < attempt && d < cap_ms; i++) {
        d *= 2;
    }
    if (d > cap_ms) {
        d = cap_ms;
    }
    return d == 0 ? 0 : esp_random() % (uint32_t)(d + 1);
}

/* ---------- NVS ---------- */

static esp_err_t nvs_get_str_alloc(nvs_handle_t h, const char *key, char **out)
{
    size_t len = 0;
    esp_err_t err = nvs_get_str(h, key, NULL, &len);
    if (err != ESP_OK) {
        return err;
    }
    *out = malloc(len);
    if (*out == NULL) {
        return ESP_ERR_NO_MEM;
    }
    return nvs_get_str(h, key, *out, &len);
}

static esp_err_t identity_store(const yngest_identity_t *id);
static void finish_staged(void);

esp_err_t yngest_identity_load(yngest_identity_t *id)
{
    finish_staged();
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_ID, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    size_t len = sizeof(id->device_id);
    err = nvs_get_str(h, "device_id", id->device_id, &len);
    if (err == ESP_OK) {
        len = sizeof(id->project_id);
        err = nvs_get_str(h, "project_id", id->project_id, &len);
    }
    if (err == ESP_OK) {
        err = nvs_get_str_alloc(h, "key_pem", &id->key_pem);
    }
    if (err == ESP_OK) {
        err = nvs_get_str_alloc(h, "cert_pem", &id->cert_pem);
    }
    if (err == ESP_OK) {
        err = nvs_get_i64(h, "not_after", &id->not_after);
    }
    if (err == ESP_OK) {
        err = nvs_get_i64(h, "win_opens", &id->window_opens);
    }
    nvs_close(h);
    if (err != ESP_OK) {
        yngest_identity_free(id);
        return ESP_ERR_NOT_FOUND;
    }
    return ESP_OK;
}

static esp_err_t identity_store(const yngest_identity_t *id)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_ID, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_str(h, "device_id", id->device_id);
    if (err == ESP_OK) err = nvs_set_str(h, "project_id", id->project_id);
    if (err == ESP_OK) err = nvs_set_str(h, "key_pem", id->key_pem);
    if (err == ESP_OK) err = nvs_set_str(h, "cert_pem", id->cert_pem);
    if (err == ESP_OK) err = nvs_set_i64(h, "not_after", id->not_after);
    if (err == ESP_OK) err = nvs_set_i64(h, "win_opens", id->window_opens);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

/* A renewed key and certificate are first written as one staged set ("*_new"), then copied
 * over the current ones. If power fails in between, the next load finishes the copy, so a
 * device never ends up with a key that does not match its certificate. */
static esp_err_t identity_stage(const yngest_identity_t *id)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_ID, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_str(h, "key_new", id->key_pem);
    if (err == ESP_OK) err = nvs_set_str(h, "cert_new", id->cert_pem);
    if (err == ESP_OK) err = nvs_set_i64(h, "na_new", id->not_after);
    if (err == ESP_OK) err = nvs_set_i64(h, "wo_new", id->window_opens);
    if (err == ESP_OK) err = nvs_commit(h);
    /* The marker goes last, in its own commit: without it a half-written staged set is ignored. */
    if (err == ESP_OK) err = nvs_set_u8(h, "staged", 1);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static void finish_staged(void)
{
    nvs_handle_t h;
    uint8_t staged = 0;
    if (nvs_open(NS_ID, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    if (nvs_get_u8(h, "staged", &staged) == ESP_OK && staged == 1) {
        char *key = NULL, *cert = NULL;
        int64_t na = 0, wo = 0;
        esp_err_t err = nvs_get_str_alloc(h, "key_new", &key);
        if (err == ESP_OK) err = nvs_get_str_alloc(h, "cert_new", &cert);
        if (err == ESP_OK) err = nvs_get_i64(h, "na_new", &na);
        if (err == ESP_OK) err = nvs_get_i64(h, "wo_new", &wo);
        if (err == ESP_OK) err = nvs_set_str(h, "key_pem", key);
        if (err == ESP_OK) err = nvs_set_str(h, "cert_pem", cert);
        if (err == ESP_OK) err = nvs_set_i64(h, "not_after", na);
        if (err == ESP_OK) err = nvs_set_i64(h, "win_opens", wo);
        if (err == ESP_OK) err = nvs_commit(h);
        if (err == ESP_OK) {
            nvs_erase_key(h, "staged");
            nvs_commit(h);
            nvs_erase_key(h, "key_new");
            nvs_erase_key(h, "cert_new");
            nvs_erase_key(h, "na_new");
            nvs_erase_key(h, "wo_new");
            nvs_commit(h);
        } else {
            ESP_LOGE(TAG, "renewed identity could not be switched in (%s), retried on the next start", esp_err_to_name(err));
        }
        if (key) {
            memset(key, 0, strlen(key));
            free(key);
        }
        free(cert);
    }
    nvs_close(h);
}

void yngest_identity_erase(void)
{
    static const char *const keys[] = {
        "staged", "key_new", "cert_new", "na_new", "wo_new",
        "device_id", "project_id", "key_pem", "cert_pem", "not_after", "win_opens",
        "renew_nb", "renewed_for", "recov_nb", "refusal", "rec_reg",
    };
    nvs_handle_t h;
    if (nvs_open(NS_ID, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        nvs_erase_key(h, keys[i]);
    }
    nvs_commit(h);
    nvs_close(h);
}

void yngest_identity_free(yngest_identity_t *id)
{
    if (id->key_pem) {
        /* Do not leave key material in freed heap. */
        memset(id->key_pem, 0, strlen(id->key_pem));
        free(id->key_pem);
    }
    free(id->cert_pem);
    id->key_pem = NULL;
    id->cert_pem = NULL;
}

/* ---------- key and CSR ---------- */

static esp_err_t seed_drbg(mbedtls_ctr_drbg_context *drbg, mbedtls_entropy_context *entropy, const char *pers)
{
    int rc = mbedtls_ctr_drbg_seed(drbg, mbedtls_entropy_func, entropy, (const unsigned char *)pers, strlen(pers));
    return rc == 0 ? ESP_OK : ESP_FAIL;
}

static esp_err_t make_key_and_csr(char **key_pem, char **csr_pem)
{
    esp_err_t res = ESP_FAIL;
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509write_csr csr;
    mbedtls_pk_init(&pk);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509write_csr_init(&csr);
    *key_pem = calloc(1, PEM_MAX);
    *csr_pem = calloc(1, PEM_MAX);
    if (*key_pem == NULL || *csr_pem == NULL) {
        res = ESP_ERR_NO_MEM;
        goto out;
    }
    static const char pers[] = "yngest-keygen";
    int rc = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const unsigned char *)pers, sizeof(pers) - 1);
    if (rc == 0) rc = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (rc == 0) rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &drbg);
    if (rc == 0) rc = mbedtls_pk_write_key_pem(&pk, (unsigned char *)*key_pem, PEM_MAX);
    if (rc == 0) {
        mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
        mbedtls_x509write_csr_set_key(&csr, &pk);
        /* The server sets the real subject (the device id). */
        rc = mbedtls_x509write_csr_set_subject_name(&csr, "CN=yngest-device");
    }
    if (rc == 0) rc = mbedtls_x509write_csr_pem(&csr, (unsigned char *)*csr_pem, PEM_MAX, mbedtls_ctr_drbg_random, &drbg);
    if (rc != 0) {
        ESP_LOGE(TAG, "key or CSR generation failed: -0x%04x", (unsigned)-rc);
        goto out;
    }
    res = ESP_OK;
out:
    if (res != ESP_OK) {
        if (*key_pem) {
            memset(*key_pem, 0, PEM_MAX);
        }
        free(*key_pem);
        free(*csr_pem);
        *key_pem = NULL;
        *csr_pem = NULL;
    }
    mbedtls_x509write_csr_free(&csr);
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return res;
}

/* ---------- enrolment ---------- */

static char *dup_json_str(const cJSON *obj, const char *name)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, name);
    return cJSON_IsString(it) && it->valuestring ? strdup(it->valuestring) : NULL;
}

/* Keeps the Retry-After header of an answer, in seconds. */
static esp_err_t on_http_event(esp_http_client_event_t *e)
{
    if (e->event_id == HTTP_EVENT_ON_HEADER && e->user_data && e->header_key && e->header_value &&
        strcasecmp(e->header_key, "Retry-After") == 0) {
        *(uint32_t *)e->user_data = (uint32_t)strtoul(e->header_value, NULL, 10);
    }
    return ESP_OK;
}

/* POST body to a certificate endpoint over HTTPS, trusting only the device root, with a
 * client certificate when given. On HTTP 201 *out holds the parsed answer. *retry_after_s is
 * the Retry-After header of a refusal, 0 without one. */
static esp_err_t cert_post(const char *url, const char *body, const char *root_pem, const char *client_cert,
                           const char *client_key, const char *what, cJSON **out, int *status_out,
                           uint32_t *retry_after_s)
{
    *out = NULL;
    *status_out = 0;
    *retry_after_s = 0;
    char *resp = calloc(1, RESP_MAX);
    if (resp == NULL) {
        return ESP_ERR_NO_MEM;
    }
    esp_http_client_config_t hc = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .cert_pem = root_pem, /* the private device root, never the public CA bundle */
        .client_cert_pem = client_cert,
        .client_key_pem = client_key,
        .timeout_ms = 15000,
        .event_handler = on_http_event,
        .user_data = retry_after_s,
    };
    esp_err_t err = ESP_OK;
    cJSON *js = NULL;
    esp_http_client_handle_t c = esp_http_client_init(&hc);
    if (c == NULL) {
        free(resp);
        return ESP_FAIL;
    }
    esp_http_client_set_header(c, "Content-Type", "application/json");
    int body_len = (int)strlen(body);
    err = esp_http_client_open(c, body_len);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "%s: cannot reach %s (%s). Check the server name or IP, port 8443 and the device root", what, url, esp_err_to_name(err));
        goto out;
    }
    if (esp_http_client_write(c, body, body_len) != body_len) {
        err = ESP_FAIL;
        goto out;
    }
    esp_http_client_fetch_headers(c);
    int status = esp_http_client_get_status_code(c);
    *status_out = status;
    int n = 0, r;
    while (n < RESP_MAX - 1 && (r = esp_http_client_read(c, resp + n, RESP_MAX - 1 - n)) > 0) {
        n += r;
    }
    resp[n] = '\0';
    js = cJSON_Parse(resp);
    if (status != 201 || js == NULL) {
        const cJSON *why = js ? cJSON_GetObjectItemCaseSensitive(js, "why") : NULL;
        const cJSON *code = js ? cJSON_GetObjectItemCaseSensitive(js, "code") : NULL;
        if (status == 409 || status == 429) {
            ESP_LOGI(TAG, "%s: %s", what, cJSON_IsString(why) ? why->valuestring : "not now");
        } else {
            ESP_LOGE(TAG, "%s refused (HTTP %d, %s): %s", what, status,
                     cJSON_IsString(code) ? code->valuestring : "-", cJSON_IsString(why) ? why->valuestring : resp);
        }
        cJSON_Delete(js);
        js = NULL;
        err = ESP_ERR_INVALID_RESPONSE;
        goto out;
    }
    *out = js;
out:
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    free(resp);
    return err;
}

/* Take certificate, end date and window from a 201 answer. device_id and project_id are
 * copied when want_ids is set (enrolment); a renewal must answer for the same device. */
static esp_err_t take_answer(const cJSON *js, yngest_identity_t *id, bool want_ids, char **cert_out)
{
    char *dev = dup_json_str(js, "device_id"), *prj = dup_json_str(js, "project_id"), *cert = dup_json_str(js, "certificate_pem");
    const cJSON *na = cJSON_GetObjectItemCaseSensitive(js, "not_after");
    const cJSON *wo = cJSON_GetObjectItemCaseSensitive(js, "renewal_window_opens");
    esp_err_t err = ESP_OK;
    if (!dev || !prj || !cert || !cJSON_IsString(na) || !cJSON_IsString(wo) ||
        strlen(dev) >= sizeof(id->device_id) || strlen(prj) >= sizeof(id->project_id)) {
        err = ESP_ERR_INVALID_RESPONSE;
    } else if (want_ids) {
        strcpy(id->device_id, dev);
        strcpy(id->project_id, prj);
    } else if (strcmp(id->device_id, dev) != 0 || strcmp(id->project_id, prj) != 0) {
        err = ESP_ERR_INVALID_RESPONSE;
    }
    if (err == ESP_OK) {
        *cert_out = cert;
        cert = NULL;
        id->not_after = yngest_parse_time(na->valuestring);
        id->window_opens = yngest_parse_time(wo->valuestring);
    }
    free(dev);
    free(prj);
    free(cert);
    return err;
}

static char *request_body(const char *claim_code, const char *csr_pem, const char *recovery_pub_pem)
{
    cJSON *req = cJSON_CreateObject();
    if (req == NULL) {
        return NULL;
    }
    if (claim_code) {
        cJSON_AddStringToObject(req, "claim_code", claim_code);
    }
    cJSON_AddStringToObject(req, "csr_pem", csr_pem);
    if (recovery_pub_pem) {
        cJSON_AddStringToObject(req, "recovery_public_key_pem", recovery_pub_pem);
    }
    char *body = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    return body;
}

static void free_key(char *key_pem)
{
    if (key_pem) {
        memset(key_pem, 0, strlen(key_pem));
        free(key_pem);
    }
}

/* ---------- recovery key ---------- */

/* NVS keys of the recovery key: the private key (PEM) and whether yngest has its public key. */
#define REC_KEY "rec_key"
#define REC_REG "rec_reg"

esp_err_t yngest_recovery_key_ensure(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_ID, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    size_t len = 0;
    if (nvs_get_str(h, REC_KEY, NULL, &len) == ESP_OK && len > 1) {
        nvs_close(h);
        return ESP_OK;
    }
    /* First boot (or a device enrolled before recovery keys): make it once, keep it for life. */
    char *key_pem = calloc(1, PEM_MAX);
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_init(&pk);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    err = key_pem ? seed_drbg(&drbg, &entropy, "yngest-recovery-key") : ESP_ERR_NO_MEM;
    int rc = 0;
    if (err == ESP_OK) rc = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (err == ESP_OK && rc == 0) rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &drbg);
    if (err == ESP_OK && rc == 0) rc = mbedtls_pk_write_key_pem(&pk, (unsigned char *)key_pem, PEM_MAX);
    if (err == ESP_OK && rc != 0) {
        ESP_LOGE(TAG, "recovery key generation failed: -0x%04x", (unsigned)-rc);
        err = ESP_FAIL;
    }
    if (err == ESP_OK) err = nvs_set_str(h, REC_KEY, key_pem);
    if (err == ESP_OK) err = nvs_set_u8(h, REC_REG, 0);
    if (err == ESP_OK) err = nvs_commit(h);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "recovery key made on the chip");
    } else {
        ESP_LOGW(TAG, "no recovery key (%s): the device cannot recover after its certificate expired", esp_err_to_name(err));
    }
    nvs_close(h);
    free_key(key_pem);
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return err;
}

/* Load the recovery key into pk. */
static esp_err_t recovery_key_load(mbedtls_pk_context *pk, mbedtls_ctr_drbg_context *drbg)
{
    nvs_handle_t h;
    char *key_pem = NULL;
    esp_err_t err = nvs_open(NS_ID, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    err = nvs_get_str_alloc(h, REC_KEY, &key_pem);
    nvs_close(h);
    if (err != ESP_OK) {
        free(key_pem);
        return ESP_ERR_NOT_FOUND;
    }
    int rc = mbedtls_pk_parse_key(pk, (const unsigned char *)key_pem, strlen(key_pem) + 1, NULL, 0, mbedtls_ctr_drbg_random, drbg);
    free_key(key_pem);
    if (rc != 0 || !mbedtls_pk_can_do(pk, MBEDTLS_PK_ECKEY)) {
        ESP_LOGE(TAG, "recovery key in NVS unreadable: -0x%04x", (unsigned)-rc);
        return ESP_FAIL;
    }
    return ESP_OK;
}

/* The public part of the recovery key as PEM, for enrolment and renewal. NULL without one, or
 * when yngest already has it and only_unregistered is set. Free with free(). */
static char *recovery_public_pem(bool only_unregistered)
{
    nvs_handle_t h;
    if (only_unregistered && nvs_open(NS_ID, NVS_READONLY, &h) == ESP_OK) {
        uint8_t reg = 0;
        nvs_get_u8(h, REC_REG, &reg);
        nvs_close(h);
        if (reg == 1) {
            return NULL;
        }
    }
    char *out = NULL;
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_init(&pk);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    if (seed_drbg(&drbg, &entropy, "yngest-recovery-pub") == ESP_OK && recovery_key_load(&pk, &drbg) == ESP_OK) {
        out = calloc(1, PEM_MAX);
        if (out && mbedtls_pk_write_pubkey_pem(&pk, (unsigned char *)out, PEM_MAX) != 0) {
            free(out);
            out = NULL;
        }
    }
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return out;
}

/* yngest has the recovery key: never send it again. */
static void recovery_key_registered(void)
{
    nvs_handle_t h;
    if (nvs_open(NS_ID, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, REC_REG, 1);
        nvs_commit(h);
        nvs_close(h);
    }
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

/* Sign "yngest-recover-v1\n{device_id}\n{ts}\n{sha256 of csr_pem, lowercase hex}" with the
 * recovery key: ECDSA P-256 with SHA-256, DER, base64 into sig_b64. */
static esp_err_t recovery_sign(const char *device_id, const char *ts, const char *csr_pem, char *sig_b64, size_t sig_b64_len)
{
    unsigned char csr_hash[32], hash[32], sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    char csr_hex[65];
    char text[160];
    size_t sig_len = 0, b64_len = 0;
    if (mbedtls_sha256((const unsigned char *)csr_pem, strlen(csr_pem), csr_hash, 0) != 0) {
        return ESP_FAIL;
    }
    hex32(csr_hash, csr_hex);
    int n = snprintf(text, sizeof(text), "yngest-recover-v1\n%s\n%s\n%s", device_id, ts, csr_hex);
    if (n < 0 || (size_t)n >= sizeof(text) || mbedtls_sha256((const unsigned char *)text, (size_t)n, hash, 0) != 0) {
        return ESP_FAIL;
    }
    esp_err_t err = ESP_FAIL;
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_init(&pk);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    if (seed_drbg(&drbg, &entropy, "yngest-recover") == ESP_OK && recovery_key_load(&pk, &drbg) == ESP_OK &&
        mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sizeof(sig), &sig_len, mbedtls_ctr_drbg_random, &drbg) == 0 &&
        mbedtls_base64_encode((unsigned char *)sig_b64, sig_b64_len, &b64_len, sig, sig_len) == 0) {
        err = ESP_OK;
    }
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return err;
}

esp_err_t yngest_identity_enroll(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, const char *claim_code)
{
    if (claim_code == NULL || claim_code[0] == '\0') {
        ESP_LOGE(TAG, "not enrolled and no claim code: write one into the yngest_cfg partition or set it in menuconfig");
        return ESP_ERR_INVALID_STATE;
    }
    char *key_pem = NULL, *csr_pem = NULL, *body = NULL, *cert = NULL;
    cJSON *js = NULL;
    int status = 0;
    char *rec_pub = NULL;
    esp_err_t err = make_key_and_csr(&key_pem, &csr_pem);
    if (err != ESP_OK) {
        return err;
    }
    /* The recovery key goes along, so the device can come back after its certificate expired. */
    rec_pub = recovery_public_pem(false);
    body = request_body(claim_code, csr_pem, rec_pub);
    if (body == NULL) {
        err = ESP_ERR_NO_MEM;
        goto out;
    }
    char url[160];
    snprintf(url, sizeof(url), "%s/device/v1/certificates", device_endpoint);
    uint32_t retry_after_s = 0;
    err = cert_post(url, body, root_pem, NULL, NULL, "enrolment", &js, &status, &retry_after_s);
    if (err != ESP_OK) {
        goto out;
    }
    err = take_answer(js, id, true, &cert);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "enrolment: incomplete answer");
        goto out;
    }
    id->cert_pem = cert;
    id->key_pem = key_pem;
    key_pem = NULL;
    err = identity_store(id);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "enrolment: cannot store the identity in NVS (%s)", esp_err_to_name(err));
        yngest_identity_free(id);
        goto out;
    }
    if (rec_pub) {
        recovery_key_registered();
    }
    ESP_LOGI(TAG, "enrolled as %s in %s, certificate valid until %s", id->device_id, id->project_id,
             cJSON_GetObjectItemCaseSensitive(js, "not_after")->valuestring);
out:
    cJSON_Delete(js);
    free_key(key_pem);
    free(csr_pem);
    free(rec_pub);
    cJSON_free(body);
    return err;
}

esp_err_t yngest_identity_renew(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, uint32_t *retry_after_s)
{
    *retry_after_s = 0;
    char *key_pem = NULL, *csr_pem = NULL, *body = NULL, *cert = NULL;
    cJSON *js = NULL;
    int status = 0;
    char *rec_pub = NULL;
    /* A new key for every renewal: a key that leaked once stops working. */
    esp_err_t err = make_key_and_csr(&key_pem, &csr_pem);
    if (err != ESP_OK) {
        return err;
    }
    /* A device enrolled before it had a recovery key registers it with its next renewal. */
    rec_pub = recovery_public_pem(true);
    body = request_body(NULL, csr_pem, rec_pub);
    if (body == NULL) {
        err = ESP_ERR_NO_MEM;
        goto out;
    }
    char url[160];
    snprintf(url, sizeof(url), "%s/device/v1/certificates/renew", device_endpoint);
    /* Authenticated with the current certificate over mutual TLS. */
    err = cert_post(url, body, root_pem, id->cert_pem, id->key_pem, "renewal", &js, &status, retry_after_s);
    if (err != ESP_OK) {
        if (status == 409) {
            err = ESP_ERR_INVALID_STATE;
        } else if (status == 429) {
            err = ESP_ERR_NOT_ALLOWED;
        }
        goto out;
    }
    yngest_identity_t next = *id;
    next.key_pem = NULL;
    next.cert_pem = NULL;
    err = take_answer(js, &next, false, &cert);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "renewal: incomplete answer or not for this device");
        goto out;
    }
    next.cert_pem = cert;
    next.key_pem = key_pem;
    err = identity_stage(&next);
    if (err == ESP_OK) {
        finish_staged();
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "renewal: cannot store the new identity in NVS (%s), keeping the current one", esp_err_to_name(err));
        free(cert);
        goto out;
    }
    /* Switch the running identity only after the new one is safely in NVS. */
    yngest_identity_free(id);
    *id = next;
    key_pem = NULL;
    if (rec_pub) {
        recovery_key_registered();
        ESP_LOGI(TAG, "recovery key registered");
    }
    ESP_LOGI(TAG, "certificate renewed, valid until %s", cJSON_GetObjectItemCaseSensitive(js, "not_after")->valuestring);
out:
    cJSON_Delete(js);
    free_key(key_pem);
    free(csr_pem);
    free(rec_pub);
    cJSON_free(body);
    return err;
}

esp_err_t yngest_identity_recover(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, uint32_t *retry_after_s)
{
    *retry_after_s = 0;
    char *key_pem = NULL, *csr_pem = NULL, *body = NULL, *cert = NULL;
    cJSON *js = NULL, *req = NULL;
    int status = 0;
    char ts[32];
    char sig[128];
    /* A new key, as with renewal; the recovery key only signs the request. */
    esp_err_t err = make_key_and_csr(&key_pem, &csr_pem);
    if (err != ESP_OK) {
        return err;
    }
    yngest_format_time(yngest_now_ms(), ts, sizeof(ts));
    err = recovery_sign(id->device_id, ts, csr_pem, sig, sizeof(sig));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "recovery: no usable recovery key on this device, it needs a new claim code");
        err = ESP_ERR_NOT_FOUND;
        goto out;
    }
    req = cJSON_CreateObject();
    if (req == NULL) {
        err = ESP_ERR_NO_MEM;
        goto out;
    }
    cJSON_AddStringToObject(req, "device_id", id->device_id);
    cJSON_AddStringToObject(req, "csr_pem", csr_pem);
    cJSON_AddStringToObject(req, "ts", ts);
    cJSON_AddStringToObject(req, "signature", sig);
    body = cJSON_PrintUnformatted(req);
    if (body == NULL) {
        err = ESP_ERR_NO_MEM;
        goto out;
    }
    char url[160];
    snprintf(url, sizeof(url), "%s/device/v1/certificates/recover", device_endpoint);
    /* No client certificate: the expired one would not be accepted. The device still trusts
     * only the device root. */
    err = cert_post(url, body, root_pem, NULL, NULL, "recovery", &js, &status, retry_after_s);
    if (err != ESP_OK) {
        if (status == 409) {
            err = ESP_ERR_INVALID_STATE;
        } else if (status == 429) {
            err = ESP_ERR_NOT_ALLOWED;
        } else if (status == 401 || status == 403) {
            err = YNGEST_ERR_RECOVERY_REFUSED; /* yngest's verdict, unlike a 5xx or no answer */
        }
        goto out;
    }
    yngest_identity_t next = *id;
    next.key_pem = NULL;
    next.cert_pem = NULL;
    err = take_answer(js, &next, false, &cert);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "recovery: incomplete answer or not for this device");
        goto out;
    }
    next.cert_pem = cert;
    next.key_pem = key_pem;
    /* Power-safe like a renewal: staged first, then switched in. */
    err = identity_stage(&next);
    if (err == ESP_OK) {
        finish_staged();
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "recovery: cannot store the new identity in NVS (%s)", esp_err_to_name(err));
        free(cert);
        goto out;
    }
    yngest_identity_free(id);
    *id = next;
    key_pem = NULL;
    ESP_LOGI(TAG, "certificate recovered, valid until %s", cJSON_GetObjectItemCaseSensitive(js, "not_after")->valuestring);
out:
    cJSON_Delete(req);
    cJSON_Delete(js);
    free_key(key_pem);
    free(csr_pem);
    cJSON_free(body);
    return err;
}
