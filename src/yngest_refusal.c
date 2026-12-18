/*
 * yngest ESP-IDF component: what a device does when yngest refuses its certificate.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Plain C without ESP-IDF calls, so the rules can be checked on any host.
 *
 * A device that was enrolled and is then refused at connect (MQTT CONNACK 4 or 5) is most
 * likely revoked or deleted. Retrying in the same wake only drains the battery:
 *   - first refusal: no more tries in this wake, try again on the next one
 *   - second refusal in a row: try the recovery key once, so a mistake on the server heals
 *   - recovery refused too (yngest answers 401 or 403, or the device has no recovery key): the
 *     refused state, one connection attempt after 1 hour, doubling up to 24 hours, no readings
 *     queued. A recovery that fails on DNS, the network, the server or a rate limit decides
 *     nothing: the readings stay and the next refusal tries the recovery again
 *   - any accepted connection ends it; so does a new claim code in yngest_cfg (the device
 *     then enrols as a new device) or erasing the flash
 */
#include <string.h>

#include "yngest_internal.h"

uint32_t yngest_refused_backoff_s(uint32_t level)
{
    uint64_t s = YNGEST_REFUSED_BACKOFF_MIN_S;
    for (uint32_t i = 0; i < level && s < YNGEST_REFUSED_BACKOFF_MAX_S; i++) {
        s *= 2;
    }
    return s > YNGEST_REFUSED_BACKOFF_MAX_S ? YNGEST_REFUSED_BACKOFF_MAX_S : (uint32_t)s;
}

/* Up to a tenth more, so devices refused by one server mistake do not all come back at once. */
static void set_not_before(yngest_refusal_t *r, int64_t now, uint32_t rnd)
{
    uint32_t base = yngest_refused_backoff_s(r->level);
    r->not_before = now + base + (int64_t)(rnd % (base / 10 + 1));
}

void yngest_refusal_enter(yngest_refusal_t *r, int64_t now, uint32_t cfg_hash, uint32_t rnd)
{
    r->refused = 1;
    r->level = 0;
    r->cfg_hash = cfg_hash;
    set_not_before(r, now, rnd);
}

yngest_refusal_step_t yngest_refusal_on_refused(yngest_refusal_t *r, int64_t now, uint32_t cfg_hash, uint32_t rnd)
{
    if (r->refusals < UINT8_MAX) {
        r->refusals++;
    }
    if (r->refused) {
        if (r->level < 16) {
            r->level++;
        }
        set_not_before(r, now, rnd);
        return YNGEST_REFUSAL_REFUSED;
    }
    if (r->refusals < 2) {
        return YNGEST_REFUSAL_NEXT_WAKE;
    }
    if (!r->recovery_tried) {
        r->recovery_tried = 1;
        return YNGEST_REFUSAL_RECOVER;
    }
    yngest_refusal_enter(r, now, cfg_hash, rnd);
    return YNGEST_REFUSAL_REFUSED;
}

bool yngest_refusal_on_recover_failed(yngest_refusal_t *r, esp_err_t err, int64_t now, uint32_t cfg_hash, uint32_t rnd)
{
    /* Only yngest's own answer (401 or 403) or a device that cannot sign a recovery at all ends
     * in the refused state. A network error, a server error or a rate limit says nothing about
     * the device: the readings stay, and the next refusal tries the recovery again, at most once
     * per wake. */
    if (err == YNGEST_ERR_RECOVERY_REFUSED || err == ESP_ERR_NOT_FOUND) {
        yngest_refusal_enter(r, now, cfg_hash, rnd);
        return true;
    }
    r->recovery_tried = 0;
    return false;
}

void yngest_refusal_on_recovered(yngest_refusal_t *r)
{
    /* A new certificate: count again from zero, but the one recovery stays used until a
     * connection is accepted, so a refused device can never loop through recoveries. */
    r->refusals = 0;
}

bool yngest_refusal_on_accepted(yngest_refusal_t *r)
{
    if (r->refusals == 0 && !r->refused && !r->recovery_tried) {
        return false;
    }
    memset(r, 0, sizeof(*r));
    return true;
}

int64_t yngest_refusal_wait_s(const yngest_refusal_t *r, int64_t now)
{
    if (!r->refused || now >= r->not_before) {
        return 0;
    }
    return r->not_before - now;
}

bool yngest_refusal_new_cfg(const yngest_refusal_t *r, uint32_t cfg_hash)
{
    return r->refused && r->cfg_hash != cfg_hash;
}

/* FNV-1a over the claim code. Only compared with itself, never sent. */
uint32_t yngest_refusal_hash(const char *claim_code)
{
    uint32_t h = 2166136261u;
    for (const char *p = claim_code ? claim_code : ""; *p; p++) {
        h ^= (uint8_t)*p;
        h *= 16777619u;
    }
    return h;
}
