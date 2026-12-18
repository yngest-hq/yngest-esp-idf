/*
 * yngest ESP-IDF component: host tests for the rules when yngest refuses a certificate.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * src/yngest_refusal.c is plain C, so it runs on the build machine. run.sh compiles and runs it.
 */
#include <stdio.h>
#include <string.h>

#include "yngest_internal.h"

/* From esp_http_client.h and esp_tls_errors.h of ESP-IDF, which need more than a host compiler. */
#define ESP_ERR_HTTP_CONNECT 0x7002
#define ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME 0x8001

#define T0 1800000000LL

static int s_failed;
static int s_checks;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        s_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                     \
            s_failed++;                                                                \
        }                                                                              \
    } while (0)

static void test_refused_twice_tries_recovery_once(void)
{
    yngest_refusal_t r = {0};
    CHECK(yngest_refusal_on_refused(&r, T0, 1, 0) == YNGEST_REFUSAL_NEXT_WAKE);
    CHECK(yngest_refusal_wait_s(&r, T0) == 0);
    CHECK(yngest_refusal_on_refused(&r, T0 + 30, 1, 0) == YNGEST_REFUSAL_RECOVER);
    /* A recovered certificate that is refused again: no second recovery, refused. */
    yngest_refusal_on_recovered(&r);
    CHECK(yngest_refusal_on_refused(&r, T0 + 31, 1, 0) == YNGEST_REFUSAL_NEXT_WAKE);
    CHECK(yngest_refusal_on_refused(&r, T0 + 60, 1, 0) == YNGEST_REFUSAL_REFUSED);
    CHECK(r.refused);
    CHECK(yngest_refusal_wait_s(&r, T0 + 60) == 3600);
    CHECK(yngest_refusal_on_accepted(&r));
    CHECK(!r.refused && r.refusals == 0 && !r.recovery_tried);
}

static void test_backoff_and_new_cfg(void)
{
    CHECK(yngest_refused_backoff_s(0) == 3600);
    CHECK(yngest_refused_backoff_s(1) == 7200);
    CHECK(yngest_refused_backoff_s(5) == 24 * 3600);
    CHECK(yngest_refused_backoff_s(100) == 24 * 3600);

    yngest_refusal_t r = {0};
    yngest_refusal_enter(&r, T0, yngest_refusal_hash("A"), 0);
    CHECK(!yngest_refusal_new_cfg(&r, yngest_refusal_hash("A")));
    CHECK(yngest_refusal_new_cfg(&r, yngest_refusal_hash("B")));
    CHECK(yngest_refusal_hash(NULL) == yngest_refusal_hash(""));
}

static void test_recovery_refused_by_yngest(void)
{
    yngest_refusal_t r = {0};
    CHECK(yngest_refusal_on_refused(&r, T0, 1, 0) == YNGEST_REFUSAL_NEXT_WAKE);
    CHECK(yngest_refusal_on_refused(&r, T0 + 30, 1, 0) == YNGEST_REFUSAL_RECOVER);
    /* 401 or 403 from the recovery endpoint: the refused state. */
    CHECK(yngest_refusal_on_recover_failed(&r, YNGEST_ERR_RECOVERY_REFUSED, T0 + 31, 1, 0));
    CHECK(r.refused);
    CHECK(yngest_refusal_wait_s(&r, T0 + 31) == 3600);

    /* No usable recovery key on the device: it can never recover, refused as well. */
    memset(&r, 0, sizeof(r));
    yngest_refusal_on_refused(&r, T0, 1, 0);
    CHECK(yngest_refusal_on_refused(&r, T0, 1, 0) == YNGEST_REFUSAL_RECOVER);
    CHECK(yngest_refusal_on_recover_failed(&r, ESP_ERR_NOT_FOUND, T0, 1, 0));
    CHECK(r.refused);
}

/* A recovery that could not resolve the device endpoint used to drop the readings as if yngest
 * had refused the device. */
static void test_recovery_without_answer_is_no_refusal(void)
{
    const esp_err_t no_verdict[] = {
        ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME, /* DNS */
        ESP_ERR_HTTP_CONNECT,                    /* TCP or TLS, as cert_post sees it */
        ESP_ERR_TIMEOUT,                         /* SNTP did not answer before the recovery */
        ESP_ERR_INVALID_RESPONSE,                /* 5xx, or an answer that does not parse */
        ESP_ERR_NOT_ALLOWED,                     /* 429: too many recoveries, try later */
        ESP_ERR_INVALID_STATE,                   /* 409: the certificate is still valid */
        ESP_ERR_NO_MEM,
        ESP_FAIL,
    };
    for (size_t i = 0; i < sizeof(no_verdict) / sizeof(no_verdict[0]); i++) {
        yngest_refusal_t r = {0};
        CHECK(yngest_refusal_on_refused(&r, T0, 1, 0) == YNGEST_REFUSAL_NEXT_WAKE);
        CHECK(yngest_refusal_on_refused(&r, T0 + 30, 1, 0) == YNGEST_REFUSAL_RECOVER);
        CHECK(!yngest_refusal_on_recover_failed(&r, no_verdict[i], T0 + 31, 1, 0));
        CHECK(!r.refused);
        CHECK(yngest_refusal_wait_s(&r, T0 + 31) == 0);
        /* The next refusal (next wake) tries the recovery again instead of giving up. */
        CHECK(yngest_refusal_on_refused(&r, T0 + 60, 1, 0) == YNGEST_REFUSAL_RECOVER);
        /* This time yngest answers 401: refused. */
        CHECK(yngest_refusal_on_recover_failed(&r, YNGEST_ERR_RECOVERY_REFUSED, T0 + 61, 1, 0));
        CHECK(r.refused);
    }
}

int main(void)
{
    test_refused_twice_tries_recovery_once();
    test_backoff_and_new_cfg();
    test_recovery_refused_by_yngest();
    test_recovery_without_answer_is_no_refusal();
    printf("%d checks, %d failed\n", s_checks, s_failed);
    return s_failed ? 1 : 0;
}
