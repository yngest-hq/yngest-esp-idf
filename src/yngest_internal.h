/*
 * yngest ESP-IDF component, internal helpers
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "esp_err.h"

/* Earliest plausible wall clock: 2026-01-01T00:00:00Z. Earlier means the clock is not set. */
#define YNGEST_MIN_VALID_TIME 1767225600LL

/* Identity kept in the default NVS partition, namespace "yngest_id". Survives re-provisioning. */
typedef struct {
    char device_id[40];
    char project_id[40];
    char *key_pem;
    char *cert_pem;
    int64_t not_after;
    int64_t window_opens;
} yngest_identity_t;

esp_err_t yngest_identity_load(yngest_identity_t *id);
esp_err_t yngest_identity_enroll(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, const char *claim_code);
/* Renew with a new key, authenticated with the current certificate. ESP_ERR_INVALID_STATE when
 * the server says the window is not open yet and there is no open request, ESP_ERR_NOT_ALLOWED
 * when the device renewed less than 24 hours ago (*retry_after_s says when to try again, 0 if
 * unknown). On success id holds the new key and certificate, already stored in NVS; on failure
 * id is unchanged. */
esp_err_t yngest_identity_renew(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, uint32_t *retry_after_s);
/* Make the recovery key on the first boot and keep it in NVS for the device's life (never
 * rotated). ESP_OK when the device has one. Enrolment sends its public key; a device enrolled
 * without one sends it with its next renewal. */
esp_err_t yngest_recovery_key_ensure(void);
/* After the certificate expired: a new key and certificate, the request signed with the
 * recovery key, without a client certificate. ESP_ERR_INVALID_STATE when the server says the
 * certificate is still valid, ESP_ERR_NOT_ALLOWED after three recoveries in 24 hours
 * (*retry_after_s says when to try again). On success id holds the new key and certificate,
 * already stored in NVS; on failure id is unchanged. */
esp_err_t yngest_identity_recover(yngest_identity_t *id, const char *device_endpoint, const char *root_pem, uint32_t *retry_after_s);
void yngest_identity_free(yngest_identity_t *id);

/* Parse an RFC 3339 UTC time ("2027-11-25T10:00:00Z", fractions ignored). Returns -1 on error. */
int64_t yngest_parse_time(const char *s);
/* Format a UTC time with milliseconds. */
void yngest_format_time(int64_t ms, char *out, size_t len);
bool yngest_time_valid(void);
int64_t yngest_now_ms(void);

/* Full jitter: a random wait between 0 and min(cap, base * 2^attempt) milliseconds. */
uint32_t yngest_backoff_ms(uint32_t attempt, uint32_t base_ms, uint32_t cap_ms);

/* ---------- firmware updates (yngest_ota.c) ---------- */

struct cJSON;
/* At init: notice a new image on trial, or that the bootloader went back from one (that
 * image is then remembered and not installed again). */
void yngest_ota_boot(void);
/* After the first twin answer of a wake: the new image on trial connected, mark it valid. */
void yngest_ota_confirm(void);
/* The wake failed while the new image is on trial: go back to the previous one and restart.
 * Returns only when going back is not possible. */
void yngest_ota_reject(void);
/* Look at desired.firmware (desired is the desired object of the delta, may be NULL). Returns
 * the update_state to report: idle, downloading (an install follows yngest_ota_run), failed or
 * rolled_back. */
const char *yngest_ota_plan(const struct cJSON *desired, const char *running_version);
/* True when yngest_ota_plan() found an image to install. */
bool yngest_ota_planned(void);
/* Install the planned image after the MQTT session is closed: check the signature, download
 * with the device certificate, check size, SHA-256 and version, switch and restart. Returns
 * only when nothing was planned (ESP_OK) or the install failed. */
esp_err_t yngest_ota_run(const char *device_endpoint, const char *root_pem, const char *cert_pem, const char *key_pem,
                         const char *fw_key_pem);
void yngest_ota_forget_plan(void);
