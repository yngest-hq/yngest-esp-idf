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
 *
 * A revoked or deleted device learns it: when yngest refuses its certificate at connect, the
 * wake stops at once instead of retrying, and after a second refusal (and one recovery attempt)
 * the device stays in a refused state that costs almost no battery. See yngest_refused().
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YNGEST_SDK_VERSION "0.2.0"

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
 * ESP_ERR_NOT_ALLOWED when yngest refused the certificate: no more tries in this wake (see
 * yngest_refused()).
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

/**
 * Never stay awake longer than max_awake_s (10 to 7200). Call it first in app_main() on a device
 * that sleeps: when a wake hangs, in this SDK, in ESP-IDF or in your code, the device goes to deep
 * sleep at the deadline for one wake interval and starts over, with its queued readings. If even
 * that fails, the RTC watchdog resets the chip 30 s later. A device in the field then never needs
 * someone to press its reset button. Choose a time well above a slow wake, for example 150 s; a
 * firmware update gets its own time on top. Calling it again starts the time anew, so a device that
 * never sleeps can call it in its main loop.
 * Wakeup sources you set only right before sleeping (a button) do not work in that one sleep.
 */
esp_err_t yngest_guard_start(uint32_t max_awake_s);

/** Turn the guard off, for an app that stays awake on purpose. */
void yngest_guard_stop(void);

/** Wakes the guard ended since power on: above 0 means something hangs. Worth reporting. */
uint32_t yngest_guard_trips(void);

/**
 * Note what the program does now, for example "read sensor" (at most 19 characters). The SDK keeps
 * the last steps in a small loop that survives a crash, every watchdog and deep sleep, and sends
 * them to yngest with the crash report after an unexpected reset: the newest step is where the
 * device stopped. The SDK notes its own steps. Costs no flash write, so call it as often as useful, from any task, not
 * from an interrupt.
 */
void yngest_step(const char *name);

/**
 * Call it right before esp_deep_sleep_start(). It leaves a marker in flash, so that after a power
 * loss the report says whether the device was awake or asleep, and since when. One small write,
 * at most about once a minute.
 */
void yngest_before_sleep(void);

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

/** What yngest_on_event() reports. */
typedef enum {
    /**
     * yngest refuses this device's certificate (revoked or deleted), during yngest_wake(). The
     * device is in the refused state: the queued readings are dropped and no new ones are queued,
     * and it connects only once an hour, then up to once a day (yngest_refused_wait_s() says when;
     * sleep that long). A good moment to show an error, for example blink an LED.
     */
    YNGEST_EVENT_REFUSED = 1,
} yngest_event_t;

typedef void (*yngest_event_cb_t)(yngest_event_t event, void *user_ctx);

/** Register a handler for the events above. */
esp_err_t yngest_on_event(yngest_event_cb_t cb, void *user_ctx);

/**
 * True while yngest refuses this device. It gets there after two refused connections in a row
 * (MQTT CONNACK 4 or 5) and one refused recovery, and stays there across deep sleep and power
 * loss. yngest_wake() and yngest_send() then return ESP_ERR_NOT_ALLOWED. Any accepted connection
 * ends it; so does a new claim code in yngest_cfg (the device enrols again as a new device) or
 * erasing the flash.
 */
bool yngest_refused(void);

/**
 * Seconds until the refused device may try to connect again, 0 when it may try now (or is not
 * refused). Call it before starting Wi-Fi: while it is above 0 there is nothing to do online.
 */
uint32_t yngest_refused_wait_s(void);

/** Free everything yngest_init() allocated. The identity in NVS stays. */
void yngest_deinit(void);

#ifdef __cplusplus
}
#endif
