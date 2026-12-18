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

/* yngest refused a recovery request (HTTP 401 or 403): the device is revoked or its recovery
 * key is not the one yngest knows. Only yngest_identity_recover() returns it, and the HTTP stack
 * never returns it from a connection or a request. */
#define YNGEST_ERR_RECOVERY_REFUSED ESP_ERR_NOT_SUPPORTED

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
 * (*retry_after_s says when to try again), YNGEST_ERR_RECOVERY_REFUSED when yngest refuses the
 * recovery itself (HTTP 401 or 403), ESP_ERR_NOT_FOUND when the device has no usable recovery
 * key. Any other error means yngest's answer never arrived (DNS, network, TLS, a server error).
 * On success id holds the new key and certificate, already stored in NVS; on failure id is
 * unchanged. */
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

/* Forget key, certificate and the renewal state of the current device id, so the next wake
 * enrols again with the claim code in yngest_cfg. The recovery key stays (it belongs to the
 * chip) and is registered again with that enrolment. */
void yngest_identity_erase(void);

/* ---------- refused by yngest (yngest_refusal.c) ---------- */

#define YNGEST_REFUSED_BACKOFF_MIN_S 3600u
#define YNGEST_REFUSED_BACKOFF_MAX_S (24u * 3600u)

/* Kept in NVS, so a power loss does not reset it. */
typedef struct {
    uint8_t refusals;       /* refused connections in a row since the last accepted one */
    uint8_t refused;        /* in the refused state */
    uint8_t level;          /* backoff doublings in the refused state */
    uint8_t recovery_tried; /* the one recovery attempt is used up */
    uint32_t cfg_hash;      /* the claim code the device had when it was refused */
    int64_t not_before;     /* Unix seconds: in the refused state, no connection before */
} yngest_refusal_t;

typedef enum {
    YNGEST_REFUSAL_NEXT_WAKE = 0, /* first refusal: no more tries in this wake */
    YNGEST_REFUSAL_RECOVER,       /* second in a row: try the recovery key once */
    YNGEST_REFUSAL_REFUSED,       /* in the refused state: back off */
} yngest_refusal_step_t;

/* 1 hour, doubling per level, at most 24 hours. */
uint32_t yngest_refused_backoff_s(uint32_t level);
/* A connection was refused (CONNACK 4 or 5). rnd is any random number, for the jitter. */
yngest_refusal_step_t yngest_refusal_on_refused(yngest_refusal_t *r, int64_t now, uint32_t cfg_hash, uint32_t rnd);
/* The recovery did not help: enter the refused state. */
void yngest_refusal_enter(yngest_refusal_t *r, int64_t now, uint32_t cfg_hash, uint32_t rnd);
/* The recovery after a second refusal failed with err. Enters the refused state and returns true
 * only when yngest refused the recovery (YNGEST_ERR_RECOVERY_REFUSED) or the device has no usable
 * recovery key (ESP_ERR_NOT_FOUND); otherwise frees the recovery attempt for the next refusal. */
bool yngest_refusal_on_recover_failed(yngest_refusal_t *r, esp_err_t err, int64_t now, uint32_t cfg_hash, uint32_t rnd);
/* The recovery gave the device a new certificate. */
void yngest_refusal_on_recovered(yngest_refusal_t *r);
/* A connection was accepted: everything is forgotten. True when something changed. */
bool yngest_refusal_on_accepted(yngest_refusal_t *r);
/* Seconds until the next connection attempt, 0 when one may run now. */
int64_t yngest_refusal_wait_s(const yngest_refusal_t *r, int64_t now);
/* True in the refused state when yngest_cfg now holds another claim code. */
bool yngest_refusal_new_cfg(const yngest_refusal_t *r, uint32_t cfg_hash);
uint32_t yngest_refusal_hash(const char *claim_code);

/* ---------- wake guard (yngest_guard.c) ---------- */

/* Give a running guard this many seconds from now, for work that takes longer than a wake. Does
 * nothing when the app did not start the guard. */
void yngest_guard_extend(uint32_t seconds);
/* How long the device sleeps when the guard ends a wake: the last wake interval, 0 keeps it. Kept
 * over deep sleep, so a hang before yngest_init() sleeps that long too. */
void yngest_guard_interval(uint32_t seconds);

/* ---------- crash reports (yngest_crash.c) ---------- */

/* Once per boot, before anything overwrites what the last wake left: called by whatever runs
 * first. Needs no NVS. */
void yngest_crash_start(void);
/* At init, with NVS: turn an unexpected reset into a report that waits in NVS. */
void yngest_crash_boot(void);
/* The wake guard is about to end a wake that hangs. Takes no lock. */
void yngest_crash_hang(void);
/* The bootloader or the SDK went back from a new image: the report says so. Before
 * yngest_crash_boot(). */
void yngest_crash_rollback(void);
/* The waiting report as one JSON message, NULL for none. The caller frees it, and calls
 * yngest_crash_sent() once yngest acknowledged it. */
char *yngest_crash_take(void);
void yngest_crash_sent(void);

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
