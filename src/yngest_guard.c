/*
 * yngest ESP-IDF component: the wake guard, so no hang keeps a device in the field awake.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two independent timers cover one wake:
 *   1. esp_timer, at the deadline: the device goes to deep sleep from the timer task, whatever the
 *      app is stuck in. Readings in RTC memory stay queued and the next wake starts clean.
 *   2. the RTC watchdog, GUARD_MARGIN_S later, for a hang that also stops the timer task (interrupts
 *      off, a broken heap, a stuck sleep entry): it resets the chip in hardware.
 * The RTC watchdog pauses in deep sleep. The bootloader and ESP-IDF take it over at the next
 * boot and turn it off before app_main(), so every wake arms it again.
 */
#include <inttypes.h>
#include <stdint.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "hal/wdt_hal.h"
#include "sdkconfig.h"
#include "soc/rtc.h"
#include "soc/soc_caps.h"

#include "yngest.h"
#include "yngest_internal.h"

static const char *TAG = "yngest";

#define GUARD_MARGIN_S 30u
#define GUARD_MIN_S 10u
#define GUARD_MAX_S 7200u /* the RTC watchdog counts 32 bits of the slow clock, about 8 hours */

#if SOC_RTC_FAST_MEM_SUPPORTED || SOC_RTC_SLOW_MEM_SUPPORTED
RTC_DATA_ATTR static uint32_t s_trips;
RTC_DATA_ATTR static uint32_t s_interval_s;
#else
static uint32_t s_trips;
static uint32_t s_interval_s;
#endif

static esp_timer_handle_t s_timer;
static wdt_hal_context_t s_wdt;
static bool s_armed;

/* Runs in the esp_timer task. It takes no lock and no heap: any of them may be what hangs. */
static void on_deadline(void *arg)
{
    s_trips++;
    yngest_crash_hang();
    uint32_t s = s_interval_s > 0 ? s_interval_s : CONFIG_YNGEST_WAKE_INTERVAL_S;
    esp_rom_printf("\nyngest: still awake at the deadline, the app hangs. Sleeping %u s, then starting over (%u times since power on)\n",
                   (unsigned)s, (unsigned)s_trips);
    esp_sleep_enable_timer_wakeup((uint64_t)s * 1000000ULL);
    esp_deep_sleep_start();
}

static void wdt_arm(uint32_t seconds)
{
    uint64_t ticks = (uint64_t)seconds * rtc_clk_slow_freq_get_hz();
    wdt_hal_init(&s_wdt, WDT_RWDT, 0, false);
    wdt_hal_write_protect_disable(&s_wdt);
    wdt_hal_config_stage(&s_wdt, WDT_STAGE0, ticks > UINT32_MAX ? UINT32_MAX : (uint32_t)ticks, WDT_STAGE_ACTION_RESET_SYSTEM);
    wdt_hal_enable(&s_wdt);
    wdt_hal_write_protect_enable(&s_wdt);
}

esp_err_t yngest_guard_start(uint32_t max_awake_s)
{
    if (max_awake_s < GUARD_MIN_S || max_awake_s > GUARD_MAX_S) {
        return ESP_ERR_INVALID_ARG;
    }
    yngest_crash_start();
    if (s_timer == NULL) {
        const esp_timer_create_args_t args = {.callback = on_deadline, .name = "yngest_guard"};
        esp_err_t err = esp_timer_create(&args, &s_timer);
        if (err != ESP_OK) {
            return err;
        }
    }
    esp_timer_stop(s_timer); /* not running the first time, which is fine */
    esp_err_t err = esp_timer_start_once(s_timer, (uint64_t)max_awake_s * 1000000ULL);
    if (err != ESP_OK) {
        return err;
    }
    wdt_arm(max_awake_s + GUARD_MARGIN_S);
    if (!s_armed && s_trips > 0) {
        ESP_LOGW(TAG, "%" PRIu32 " wakes were cut short by the guard since power on", s_trips);
    }
    s_armed = true;
    return ESP_OK;
}

void yngest_guard_stop(void)
{
    if (!s_armed) {
        return;
    }
    s_armed = false;
    esp_timer_stop(s_timer);
    wdt_hal_deinit(&s_wdt);
}

uint32_t yngest_guard_trips(void)
{
    return s_trips;
}

void yngest_guard_interval(uint32_t seconds)
{
    if (seconds > 0) {
        s_interval_s = seconds;
    }
}

void yngest_guard_extend(uint32_t seconds)
{
    if (s_armed) {
        yngest_guard_start(seconds > GUARD_MAX_S ? GUARD_MAX_S : seconds);
    }
}
