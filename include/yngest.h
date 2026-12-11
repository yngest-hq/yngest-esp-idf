/*
 * yngest ESP-IDF component
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * One small wake loop for devices that sleep:
 *   1. set the time with SNTP before the first TLS connection
 *   2. on the first boot: make a key on the chip, send a CSR with the claim code, keep the certificate
 *   3. inside the renewal window: renew with a new key, authenticated with the current certificate;
 *      after the end date (the device was off too long): recover with the recovery key
 *   4. connect with exponential backoff and full jitter
 *   5. sync the twin: ask for the desired delta, apply it, report applied version, firmware and posture
 *   6. send queued readings, wait for every acknowledgement
 *   7. disconnect (and renew now if yngest asked with renew_request), then the app goes to deep sleep
 *   8. when desired.firmware names another version: install it after the disconnect and restart
 *
 * Firmware updates need no code in the app either. The image must be signed with yngest's
 * firmware key (its public half is fw_key in the yngest_cfg partition); the device checks the
 * signature, size, SHA-256 and the version inside the image before it switches. The new image
 * must connect and get a twin answer on its first wake, or the device goes back to the
 * previous one. reported.firmware.update_state says idle, downloading, failed or rolled_back.
 *
 * Renewal needs no code in the app. A failed renewal keeps the current certificate, which
 * stays valid until its end date, and a later wake tries again after a backoff with jitter.
 * The device never renews twice within 24 hours. The recovery key is a second key made on the
 * chip at first boot and kept for the device's life; it only signs recovery requests.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YNGEST_SDK_VERSION "0.1.0"

typedef struct {
    const char *mqtt_endpoint;    /*!< e.g. "mqtts://192.168.1.20:8883". Overridden by the yngest_cfg partition */
    const char *device_endpoint;  /*!< e.g. "https://192.168.1.20:8443" for enrolment. Overridden by yngest_cfg */
    const char *claim_code;       /*!< one-time code for the first boot. Overridden by yngest_cfg, ignored once enrolled */
    const char *fw_version;       /*!< firmware version sent in every message. NULL: the version in the image (PROJECT_VER) */
    const char *root_ca_pem;      /*!< the private yngest device root, never a public CA. Overridden by yngest_cfg */
    uint32_t wake_interval_s;     /*!< expected wake interval, reported to the twin */
    const char *fw_key_pem;       /*!< public key that signs firmware updates (PEM). Overridden by fw_key in yngest_cfg */
} yngest_config_t;

/** Called with the desired delta (a JSON object, only the keys that differ from reported) during yngest_wake(). */
typedef void (*yngest_desired_cb_t)(const char *desired_json, void *user_ctx);

/**
 * Load the identity from NVS and the provisioning values from the yngest_cfg partition.
 * Values found in yngest_cfg win over the ones in config, so one firmware build runs on any board.
 */
esp_err_t yngest_init(const yngest_config_t *config);

/** Register the handler for desired twin changes. */
esp_err_t yngest_on_desired(yngest_desired_cb_t cb, void *user_ctx);

/**
 * Steps 1 to 4 of the wake loop: time, enrolment on the first boot, connect, twin sync.
 * Returns ESP_OK when connected and the twin is in sync, so readings can be sent.
 */
esp_err_t yngest_wake(uint32_t timeout_ms);

/** Queue one reading (a JSON value). The SDK adds msg_id, ts and fw. Kept across deep sleep until acknowledged. */
esp_err_t yngest_send(const char *payload_json);

/**
 * Merge properties (a JSON object) into the reported twin. Needs a connection from yngest_wake().
 * A wake_interval_s in it also becomes the interval the SDK reports from then on.
 */
esp_err_t yngest_report(const char *reported_json);

/**
 * Send everything queued, wait for the acknowledgements, then disconnect. Unsent readings stay queued.
 * When this wake's twin assigned a new firmware version, it is installed here and the device
 * restarts into it: the function then does not return.
 */
esp_err_t yngest_flush_and_disconnect(uint32_t timeout_ms);

/** True when the certificate is inside its renewal window. yngest_wake() then renews it by itself. */
bool yngest_cert_renewal_due(void);

/** Number of readings waiting for an acknowledgement. */
size_t yngest_queued(void);

/** The device id after enrolment, NULL before. */
const char *yngest_device_id(void);

/**
 * Read a string from the yngest_cfg provisioning partition (namespace "yngest"), for example
 * the Wi-Fi credentials of the example. len is the buffer size. ESP_ERR_NOT_FOUND if absent.
 */
esp_err_t yngest_provisioning_get(const char *key, char *out, size_t len);

/** Free everything yngest_init() allocated. The identity in NVS stays. */
void yngest_deinit(void);

#ifdef __cplusplus
}
#endif
