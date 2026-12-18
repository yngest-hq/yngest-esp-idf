/*
 * yngest ESP-IDF component: crash reports, so a device nobody can reach says why it stopped.
 * Copyright 2026 The yngest Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Three things are kept, each where it survives what it has to survive:
 *   1. The loop of last steps and the last warnings, in RTC memory. yngest_step() overwrites the
 *      oldest entry for ever; it costs no flash write. It survives a crash, every watchdog and
 *      deep sleep, not a power loss.
 *   2. The core dump ESP-IDF writes when the program crashes, in the coredump partition: cause,
 *      program counter, backtrace.
 *   3. One marker in NVS, "awake" or "asleep since", for the power loss that empties the RTC memory.
 * After an unexpected reset they become one report, kept in NVS until yngest acknowledged it.
 *
 * Flash wears out after about 100,000 erases of a sector, and a crash loop runs day and night. So
 * the marker is written at most about once a minute, at most REPORTS_PER_DAY reports of each kind
 * are stored in 24 hours, and the core dump is kept until it is read: an unread one is never
 * overwritten (CONFIG_ESP_COREDUMP_FLASH_NO_OVERWRITE).
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

#include "yngest.h"
#include "yngest_internal.h"

#if CONFIG_YNGEST_CRASH_REPORTS

#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH && CONFIG_ESP_COREDUMP_DATA_FORMAT_ELF
#include "esp_core_dump.h"
#include "esp_partition.h"
#define HAVE_COREDUMP 1
#if !CONFIG_ESP_COREDUMP_FLASH_NO_OVERWRITE
#warning "yngest: set CONFIG_ESP_COREDUMP_FLASH_NO_OVERWRITE=y, or a crash loop wears out the flash"
#endif
#else
#define HAVE_COREDUMP 0
#endif

static const char *TAG = "yngest";

#define NS_CRASH "yngest_crash"
#define REPORTS_PER_DAY 8u
#define DAY_S (24 * 3600)
#define MARK_MIN_S 55 /* a little less than a minute, for a device that wakes every minute */
#define SEND_TRIES 3u
#define STEP_LEN 20
#define STEPS CONFIG_YNGEST_CRASH_STEPS
#define LOG_LEN CONFIG_YNGEST_CRASH_LOG_BYTES
#define LOG_LINE_MAX 128

typedef struct {
    uint32_t ms;
    char name[STEP_LEN];
} step_t;

/* What survives a reset. Anything in it may be garbage after a crash: every index is checked. */
typedef struct {
    uint32_t magic;
    uint32_t boots; /* resets and wakes since power on */
    uint32_t hang;  /* set by the wake guard before it ends a wake */
    uint32_t free_heap;
    int64_t mark_at; /* when the marker was written last */
    uint32_t nsteps; /* ever written; the slot is nsteps % STEPS */
    uint32_t nlog;   /* bytes ever written; the position is nlog % LOG_LEN */
    char fw[32];
    step_t steps[STEPS];
    char log[LOG_LEN];
} box_t;

/* The layout is part of the magic: another layout in a new firmware starts empty. */
#define BOX_MAGIC (0x79c70000u ^ (uint32_t)sizeof(box_t))

#if SOC_RTC_FAST_MEM_SUPPORTED || SOC_RTC_SLOW_MEM_SUPPORTED
RTC_NOINIT_ATTR static box_t s_box;
#else
/* No RTC memory: ordinary memory that is not cleared at boot survives a crash, not deep sleep. */
static __NOINIT_ATTR box_t s_box;
#endif

typedef enum { MARK_NONE = 0, MARK_AWAKE = 1, MARK_ASLEEP = 2 } mark_t;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static bool s_started;
static const char *s_reason; /* NULL: nothing to report */
static box_t *s_prev;        /* the box as the last wake left it, only while there is something to report */
static vprintf_like_t s_next_vprintf;
static mark_t s_marked;

/* ---------- the loop of last steps and warnings ---------- */

static void box_step(const char *name)
{
    uint32_t ms = (uint32_t)(esp_timer_get_time() / 1000);
    uint32_t heap = esp_get_free_heap_size();
    portENTER_CRITICAL_SAFE(&s_mux);
    step_t *s = &s_box.steps[s_box.nsteps % STEPS];
    s->ms = ms;
    size_t i = 0;
    for (; i < STEP_LEN - 1 && name[i] != '\0'; i++) {
        s->name[i] = name[i];
    }
    s->name[i] = '\0';
    s_box.nsteps++;
    s_box.free_heap = heap;
    portEXIT_CRITICAL_SAFE(&s_mux);
}

void yngest_step(const char *name)
{
    if (name == NULL) {
        return;
    }
    yngest_crash_start();
    box_step(name);
}

/* Sees every log line; keeps errors and warnings. Runs on the stack of whoever logs. */
static int keep_warnings(const char *fmt, va_list args)
{
    const char *f = fmt;
    if (f[0] == '\033') { /* a colour in front of the level */
        const char *m = strchr(f, 'm');
        f = m ? m + 1 : f;
    }
    if ((f[0] == 'E' || f[0] == 'W') && f[1] == ' ') {
        char line[LOG_LINE_MAX];
        va_list copy;
        va_copy(copy, args);
        int n = vsnprintf(line, sizeof(line) - 1, f, copy);
        va_end(copy);
        size_t len = n < 0 ? 0 : (n >= (int)sizeof(line) - 1 ? sizeof(line) - 2 : (size_t)n);
        char *esc = memchr(line, '\033', len);
        if (esc) {
            len = esc - line;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            len--;
        }
        if (len > 0) {
            line[len++] = '\n';
            portENTER_CRITICAL_SAFE(&s_mux);
            for (size_t i = 0; i < len; i++) {
                s_box.log[s_box.nlog++ % LOG_LEN] = line[i];
            }
            portEXIT_CRITICAL_SAFE(&s_mux);
        }
    }
    return s_next_vprintf ? s_next_vprintf(fmt, args) : vprintf(fmt, args);
}

/* Memory after a crash may hold anything, and the report must stay valid JSON. */
static void printable(char *s)
{
    for (; *s; s++) {
        if (*s == '\n' || *s == '\r' || *s == '\t') {
            *s = ' ';
        } else if (*s < ' ' || *s > 126) {
            *s = '?';
        }
    }
}

/* ---------- why did the device start ---------- */

/* The word for a reset worth a report, NULL for one that was meant (a wake, a restart). */
static const char *reset_word(esp_reset_reason_t r, bool box_ok)
{
    switch (r) {
    case ESP_RST_DEEPSLEEP:
        return box_ok && s_box.hang == 1 ? "hang" : NULL;
    case ESP_RST_PANIC:
    case ESP_RST_CPU_LOCKUP:
        return "panic";
    case ESP_RST_TASK_WDT:
        return "task_wdt";
    case ESP_RST_INT_WDT:
        return "int_wdt";
    case ESP_RST_WDT:
        return "rtc_wdt";
    case ESP_RST_BROWNOUT:
    case ESP_RST_PWR_GLITCH:
        return "brownout";
    case ESP_RST_POWERON:
    case ESP_RST_EXT:
        return "power_on"; /* only reported when the marker says the device ran before */
    case ESP_RST_UNKNOWN:
        return "unknown";
    default:
        return NULL;
    }
}

void yngest_crash_start(void)
{
    if (s_started) {
        return;
    }
    s_started = true;
    bool ok = s_box.magic == BOX_MAGIC;
    s_reason = reset_word(esp_reset_reason(), ok);
    if (ok) {
        s_box.fw[sizeof(s_box.fw) - 1] = '\0';
        printable(s_box.fw);
        s_prev = malloc(sizeof(*s_prev));
        if (s_prev) {
            memcpy(s_prev, &s_box, sizeof(*s_prev));
        }
    } else {
        memset(&s_box, 0, sizeof(s_box));
        s_box.magic = BOX_MAGIC;
    }
    s_box.boots++;
    s_box.hang = 0;
    strlcpy(s_box.fw, esp_app_get_description()->version, sizeof(s_box.fw));
    s_next_vprintf = esp_log_set_vprintf(keep_warnings);
    box_step("start");
}

void yngest_crash_hang(void)
{
    s_box.hang = 1; /* no lock: anything may be what hangs */
}

void yngest_crash_rollback(void)
{
    yngest_crash_start();
    s_reason = "rollback";
}

/* ---------- the report ---------- */

static void add_steps(cJSON *r, const box_t *b)
{
    uint32_t have = b->nsteps < STEPS ? b->nsteps : STEPS;
    if (have == 0) {
        return;
    }
    cJSON *a = cJSON_AddArrayToObject(r, "steps");
    for (uint32_t i = b->nsteps - have; i != b->nsteps; i++) {
        const step_t *s = &b->steps[i % STEPS];
        char name[STEP_LEN];
        memcpy(name, s->name, sizeof(name));
        name[sizeof(name) - 1] = '\0';
        printable(name);
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "ms", s->ms);
        cJSON_AddStringToObject(o, "step", name);
        cJSON_AddItemToArray(a, o);
    }
    cJSON_AddNumberToObject(r, "uptime_ms", b->steps[(b->nsteps - 1) % STEPS].ms);
}

static void add_log(cJSON *r, const box_t *b)
{
    uint32_t have = b->nlog < LOG_LEN ? b->nlog : LOG_LEN;
    if (have == 0) {
        return;
    }
    char *text = malloc(have + 1);
    if (text == NULL) {
        return;
    }
    for (uint32_t i = 0; i < have; i++) {
        char c = b->log[(b->nlog - have + i) % LOG_LEN];
        text[i] = (c >= ' ' && c < 127) || c == '\n' ? c : '?';
    }
    text[have] = '\0';
    char *p = text;
    if (b->nlog > LOG_LEN) { /* the oldest line lost its beginning */
        char *nl = strchr(text, '\n');
        p = nl ? nl + 1 : text;
        cJSON_AddBoolToObject(r, "truncated", true);
    }
    cJSON *a = cJSON_AddArrayToObject(r, "log");
    char *save = NULL;
    for (char *l = strtok_r(p, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        cJSON_AddItemToArray(a, cJSON_CreateString(l));
    }
    free(text);
}

/* Which build: the full SHA-256 of the ELF file. A core dump carries only its beginning, enough to
 * see whether it came from the running image; another image's stays short. */
static void add_elf(cJSON *r, const char *beginning)
{
    static const char digits[] = "0123456789abcdef";
    const uint8_t *raw = esp_app_get_description()->app_elf_sha256;
    char sha[65];
    for (int i = 0; i < 32; i++) {
        sha[2 * i] = digits[raw[i] >> 4];
        sha[2 * i + 1] = digits[raw[i] & 0x0f];
    }
    sha[64] = '\0';
    cJSON_AddStringToObject(r, "elf_sha256", strncmp(sha, beginning, strlen(beginning)) == 0 ? sha : beginning);
}

#if HAVE_COREDUMP
/* The name the panic handler prints for the exceptions a program really runs into. */
static const char *exception_name(uint32_t cause)
{
    switch (cause) {
#if __XTENSA__
    case 0:
        return "IllegalInstruction";
    case 2:
        return "InstructionFetchError";
    case 3:
        return "LoadStoreError";
    case 6:
        return "IntegerDivideByZero";
    case 9:
        return "LoadStoreAlignment";
    case 20:
        return "InstrFetchProhibited";
    case 28:
        return "LoadProhibited";
    case 29:
        return "StoreProhibited";
#else
    case 1:
        return "Instruction access fault";
    case 2:
        return "Illegal instruction";
    case 3:
        return "Breakpoint";
    case 4:
        return "Load address misaligned";
    case 5:
        return "Load access fault";
    case 6:
        return "Store address misaligned";
    case 7:
        return "Store access fault";
#endif
    default:
        return "Exception";
    }
}

static void add_addr(cJSON *a, uint32_t addr)
{
    char hex[12];
    snprintf(hex, sizeof(hex), "0x%08" PRIx32, addr);
    cJSON_AddItemToArray(a, cJSON_CreateString(hex));
}

/* Where the program stopped, from the core dump. False when there is none. */
static bool add_crash(cJSON *r, const box_t *b)
{
    if (esp_core_dump_image_check() != ESP_OK) {
        return false;
    }
    esp_core_dump_summary_t *s = calloc(1, sizeof(*s));
    if (s == NULL || esp_core_dump_get_summary(s) != ESP_OK) {
        free(s);
        return false;
    }
    cJSON *c = cJSON_AddObjectToObject(r, "crash");
    char text[128] = "";
    if (esp_core_dump_get_panic_reason(text, sizeof(text)) != ESP_OK || text[0] == '\0') {
#if __XTENSA__
        uint32_t cause = s->ex_info.exc_cause, addr = s->ex_info.exc_vaddr;
#else
        uint32_t cause = s->ex_info.mcause, addr = s->ex_info.mtval;
#endif
        snprintf(text, sizeof(text), "%s (%" PRIu32 "), address 0x%08" PRIx32, exception_name(cause), cause, addr);
    }
    printable(text);
    cJSON_AddStringToObject(c, "cause", text);
    if (strcmp(s_reason, "panic") == 0 && (strncmp(text, "abort()", 7) == 0 || strncmp(text, "assert", 6) == 0)) {
        /* ESP-IDF counts them as a panic; the program stopped itself, which is worth its own word. */
        cJSON_ReplaceItemInObjectCaseSensitive(r, "reset_reason", cJSON_CreateString("abort"));
    }
    char hex[12];
    snprintf(hex, sizeof(hex), "0x%08" PRIx32, s->exc_pc);
    cJSON_AddStringToObject(c, "pc", hex);
    cJSON *bt = cJSON_AddArrayToObject(c, "backtrace");
#if __XTENSA__
    for (uint32_t i = 0; i < s->exc_bt_info.depth && i < 16; i++) {
        add_addr(bt, s->exc_bt_info.bt[i]);
    }
#else
    /* RISC-V keeps no frame pointers: where it stopped and who called. */
    add_addr(bt, s->exc_pc);
    add_addr(bt, s->ex_info.ra);
#endif
    char task[sizeof(s->exc_task) + 1] = "";
    memcpy(task, s->exc_task, sizeof(s->exc_task));
    cJSON_AddStringToObject(c, "task", task);
    if (b) {
        cJSON_AddNumberToObject(c, "free_heap", b->free_heap);
    }
    char sha[sizeof(s->app_elf_sha256) + 1] = "";
    memcpy(sha, s->app_elf_sha256, sizeof(s->app_elf_sha256));
    printable(sha);
    add_elf(r, sha);
    free(s);
    return true;
}

/* Free the partition for the next crash. Does nothing when it is free already, so it costs no
 * flash on a device that does not crash. Also clears what was there before the first use. */
static void coredump_free(void)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_COREDUMP, NULL);
    uint32_t first = 0;
    if (p && esp_partition_read(p, 0, &first, sizeof(first)) == ESP_OK && first != UINT32_MAX) {
        esp_core_dump_image_erase();
    }
}
#else
static bool add_crash(cJSON *r, const box_t *b) { return false; }
static void coredump_free(void) {}
#endif

static uint64_t mark_pack(mark_t m, uint32_t wake, int64_t at)
{
    return ((uint64_t)m << 62) | ((uint64_t)(wake & 0x3fffff) << 40) | ((uint64_t)at & 0xffffffffffULL);
}

static void mark_write(mark_t m)
{
    int64_t now = yngest_time_valid() ? (int64_t)time(NULL) : 0;
    nvs_handle_t h;
    if (nvs_open(NS_CRASH, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u64(h, "mark", mark_pack(m, s_box.boots, now));
        nvs_commit(h);
        nvs_close(h);
    }
    s_marked = m;
}

/* Marks "awake" for this wake, unless the last marker is less than a minute old. Without a clock
 * one "awake" stays as it is: a device that crashes before it ever gets online writes it once. */
static void mark_awake(uint64_t last)
{
    int64_t now = yngest_time_valid() ? (int64_t)time(NULL) : 0;
    bool awake = (last >> 62) == MARK_AWAKE;
    bool recent = now > 0 && s_box.mark_at > 0 && now >= s_box.mark_at && now - s_box.mark_at < MARK_MIN_S;
    if (recent || (now == 0 && awake)) {
        s_marked = awake ? MARK_AWAKE : MARK_NONE;
        return;
    }
    s_box.mark_at = now;
    mark_write(MARK_AWAKE);
}

void yngest_before_sleep(void)
{
    if (s_started) {
        box_step("sleep");
    }
    if (s_marked == MARK_AWAKE) {
        mark_write(MARK_ASLEEP);
    }
}

static void add_last_state(cJSON *r, uint64_t mark)
{
    cJSON *l = cJSON_AddObjectToObject(r, "last_state");
    cJSON_AddStringToObject(l, "phase", (mark >> 62) == MARK_ASLEEP ? "asleep" : "awake");
    int64_t at = (int64_t)(mark & 0xffffffffffULL);
    if (at > 0) {
        char ts[32];
        yngest_format_time(at * 1000, ts, sizeof(ts));
        cJSON_AddStringToObject(l, "since", ts);
    }
    cJSON_AddNumberToObject(l, "wake", (double)((mark >> 40) & 0x3fffff));
}

/* The report without its time: the clock may not be set yet. */
static char *build(uint64_t mark, bool dump_is_ours)
{
    cJSON *r = cJSON_CreateObject();
    char id[20];
    snprintf(id, sizeof(id), "%08" PRIx32 "%08" PRIx32, esp_random(), esp_random());
    cJSON_AddStringToObject(r, "report_id", id);
    cJSON_AddStringToObject(r, "fw", s_prev && s_prev->fw[0] ? s_prev->fw : esp_app_get_description()->version);
    cJSON_AddStringToObject(r, "reset_reason", s_reason);
    cJSON_AddNumberToObject(r, "boot_count", s_box.boots);
    bool crashed = strcmp(s_reason, "panic") == 0 || strcmp(s_reason, "task_wdt") == 0 || strcmp(s_reason, "int_wdt") == 0 ||
                   strcmp(s_reason, "rollback") == 0;
    if (!(crashed && dump_is_ours && add_crash(r, s_prev)) && strcmp(s_reason, "rollback") != 0) {
        add_elf(r, "");
    }
    if (s_prev) {
        add_steps(r, s_prev);
        add_log(r, s_prev);
    }
    if (mark != 0 && (s_prev == NULL || strcmp(s_reason, "power_on") == 0)) {
        add_last_state(r, mark);
    }
    char *body = cJSON_PrintUnformatted(r);
    cJSON_Delete(r);
    return body;
}

void yngest_crash_boot(void)
{
    yngest_crash_start();
    nvs_handle_t h;
    if (nvs_open(NS_CRASH, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    uint64_t mark = 0;
    nvs_get_u64(h, "mark", &mark);
    bool power = s_reason && strcmp(s_reason, "power_on") == 0;
    if (power && mark == 0) {
        s_reason = NULL; /* the very first start */
    }
    if (s_reason) {
        const char *counter = power ? "n_power" : "n_crash";
        uint8_t n = 0, waiting = 0, stale = 0;
        size_t len = 0;
        nvs_get_u8(h, counter, &n);
        nvs_get_u8(h, "waiting", &waiting); /* 1: a power loss, 2: a crash */
        nvs_get_u8(h, "stale", &stale);     /* the core dump in flash belongs to a crash nobody reports */
        bool taken = nvs_get_blob(h, "body", NULL, &len) == ESP_OK && len > 0;
        bool keep = taken && (waiting >= 2 || power);
        if (keep || n >= REPORTS_PER_DAY) {
            if (keep) {
                ESP_LOGW(TAG, "reset by %s, but an earlier report still waits for a connection: keeping that one", s_reason);
            } else {
                ESP_LOGW(TAG, "reset by %s: %u reports today already, no more until tomorrow", s_reason, (unsigned)n);
            }
            if (!power && !stale) {
                nvs_set_u8(h, "stale", 1);
            }
        } else {
            /* Reading a broken core dump may crash the device again, and again. So the try is noted
             * first: the second one leaves the core dump out, the third the whole report. */
            uint8_t tried = 0;
            nvs_get_u8(h, "tried", &tried);
            nvs_set_u8(h, "tried", tried < 2 ? tried + 1 : 2);
            nvs_commit(h);
            if (tried > 0 && !power) {
                ESP_LOGW(TAG, "the last crash report could not be built, %s", tried == 1 ? "now without the core dump" : "skipped");
                coredump_free();
            }
            char *body = tried < 2 ? build(mark, !stale && tried == 0) : NULL;
            if (body && nvs_set_blob(h, "body", body, strlen(body) + 1) == ESP_OK) {
                int64_t ts = yngest_time_valid() ? yngest_now_ms() : 0;
                nvs_set_i64(h, "ts", ts);
                nvs_set_u8(h, "tries", 0);
                nvs_set_u8(h, counter, n + 1);
                nvs_set_u8(h, "waiting", power ? 1 : 2);
                ESP_LOGW(TAG, "reset by %s: a report goes to yngest with the next connection (%u bytes)", s_reason, (unsigned)strlen(body));
                if (!power) {
                    coredump_free();
                    if (stale) {
                        nvs_set_u8(h, "stale", 0);
                    }
                }
            }
            cJSON_free(body);
            nvs_set_u8(h, "tried", 0);
        }
        nvs_commit(h);
    }
#if HAVE_COREDUMP
    /* A partition that was never erased holds no core dump and takes none: clear it once. */
    uint8_t ready = 0;
    if (nvs_get_u8(h, "ready", &ready) != ESP_OK) {
        if (esp_core_dump_image_check() != ESP_OK) {
            coredump_free();
        }
        nvs_set_u8(h, "ready", 1);
        nvs_commit(h);
    }
#endif
    nvs_close(h);
    free(s_prev);
    s_prev = NULL;
    s_reason = NULL;
    mark_awake(mark);
}

/* A new day, now that the clock is set: allow new reports. */
static void new_day(nvs_handle_t h)
{
    int64_t day = 0, now = (int64_t)time(NULL);
    uint8_t stale = 0, a = 0, b = 0;
    nvs_get_i64(h, "day", &day);
    nvs_get_u8(h, "n_crash", &a);
    nvs_get_u8(h, "n_power", &b);
    if ((a == 0 && b == 0) || (now >= day && now - day < DAY_S)) {
        return;
    }
    nvs_set_i64(h, "day", now);
    if (day != 0) { /* 0: the first report ever opens the day and keeps its count */
        nvs_set_u8(h, "n_crash", 0);
        nvs_set_u8(h, "n_power", 0);
        if (nvs_get_u8(h, "stale", &stale) == ESP_OK && stale) {
            coredump_free();
            nvs_set_u8(h, "stale", 0);
        }
    }
    nvs_commit(h);
}

char *yngest_crash_take(void)
{
    char *msg = NULL;
    nvs_handle_t h;
    if (!yngest_time_valid() || nvs_open(NS_CRASH, NVS_READWRITE, &h) != ESP_OK) {
        return NULL;
    }
    new_day(h);
    size_t len = 0;
    uint8_t tries = 0;
    if (nvs_get_blob(h, "body", NULL, &len) == ESP_OK && len > 2) {
        nvs_get_u8(h, "tries", &tries);
        if (tries >= SEND_TRIES) {
            /* Nobody takes it, for example a server without crash reports: stop trying. */
            ESP_LOGW(TAG, "crash report not accepted after %u tries, dropped", (unsigned)tries);
            nvs_erase_key(h, "body");
        } else if ((msg = malloc(len + 48)) != NULL) {
            int64_t ts = 0;
            nvs_get_i64(h, "ts", &ts);
            char t[32];
            yngest_format_time(ts > 0 ? ts : yngest_now_ms(), t, sizeof(t));
            int n = snprintf(msg, 48, "{\"ts\":\"%s\",", t);
            if (nvs_get_blob(h, "body", msg + n, &len) == ESP_OK) {
                memmove(msg + n, msg + n + 1, len - 1); /* the body brings its own opening brace */
                nvs_set_u8(h, "tries", tries + 1);
            } else {
                free(msg);
                msg = NULL;
            }
        }
        nvs_commit(h);
    }
    nvs_close(h);
    return msg;
}

void yngest_crash_sent(void)
{
    nvs_handle_t h;
    if (nvs_open(NS_CRASH, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_key(h, "body");
        uint8_t stale = 0, n = 0;
        nvs_get_u8(h, "stale", &stale);
        nvs_get_u8(h, "n_crash", &n);
        if (stale && n < REPORTS_PER_DAY) { /* make room for the next crash */
            coredump_free();
            nvs_set_u8(h, "stale", 0);
        }
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGI(TAG, "crash report sent and acknowledged");
}

#else /* CONFIG_YNGEST_CRASH_REPORTS */

void yngest_step(const char *name) {}
void yngest_before_sleep(void) {}
void yngest_crash_start(void) {}
void yngest_crash_boot(void) {}
void yngest_crash_hang(void) {}
void yngest_crash_rollback(void) {}
char *yngest_crash_take(void) { return NULL; }
void yngest_crash_sent(void) {}

#endif
