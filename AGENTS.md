# AGENTS: yngest ESP-IDF component

The yngest device SDK for ESP-IDF, published as `yngest/yngest` in the Espressif component registry. Targets every Wi-Fi ESP32 (esp32, -S2, -S3, -C2, -C3, -C5, -C6), ESP-IDF v5.3 or newer, CI builds with v5.5. License Apache-2.0, example code CC0.

**This folder will be published as its own public repository.** Everything in it must make sense without the rest of the project. `make public-check` runs in CI and fails on internal names, decision ids or links outside this folder.

## What the component must do

The full wake loop, because a device keeps what its first firmware does:

1. Set the time with SNTP before the first TLS connection, with a safe tolerance for clock drift.
2. Connect with exponential backoff and jitter, never a fixed retry interval.
3. Generate the key on the chip, the private key never leaves it. Digital Signature peripheral where available, encrypted NVS otherwise.
4. Enrol with a claim code and a CSR. Renew on any wake inside the renewal window, recover with the factory identity after a missed window.
5. Trust the long-lived private yngest device root, never a public server certificate.
6. Sync the twin on every wake: apply desired, report `applied_version`, firmware and security posture.
7. Every message carries `msg_id`, `ts` and `fw`. Readings survive deep sleep until they are acknowledged.
8. Install OTA updates into A/B partitions from the desired firmware in the twin, verify SHA-256 and signature before switching. A new image proves itself by connecting on its first wake, or the device rolls back.

## Layout

| Path | Content |
|---|---|
| `include/yngest.h` | Public API. Keep it small, document every function in plain words |
| `src/` | Implementation |
| `Kconfig` | Fallback endpoints and claim code, wake interval, queue size, backoff, SNTP, firmware updates |
| `src/yngest_identity.c` | Key on the chip, CSR, enrolment, identity in NVS |
| `src/yngest_guard.c` | Wake guard: ends a wake that hangs with deep sleep, the RTC watchdog behind it |
| `src/yngest_crash.c` | Crash reports: loop of last steps and warnings in RTC memory, core dump summary, power marker, the report in NVS until acknowledged (namespace `yngest_crash`) |
| `src/yngest_ota.c` | Firmware updates: plan from `desired.firmware`, signature check with `fw_key`, download into the passive slot, trial and rollback, failed and rolled-back images remembered in NVS (namespace `yngest_ota`) |
| `test/host` | Host tests of the plain C parts (`yngest_refusal.c`): `docker run --rm -v "$PWD":/c -w /c espressif/idf:v5.5 test/host/run.sh` |
| `examples/wake_loop` | Sleeping sensor, the reference example. Reads its provisioning from the `yngest_cfg` NVS partition, so one build runs on any board |
| `idf_component.yml` | Registry manifest |

## Build

```bash
cd examples/wake_loop
idf.py set-target esp32s3 && idf.py build
idf.py set-target esp32c3 && idf.py build && idf.py qemu   # smoke test in QEMU
```

CI builds the example for all seven Wi-Fi targets and uploads the binaries, so a real board can be flashed from the browser or with `idf.py flash`.

## Rules

- No customer names, no secrets, no real claim codes, no references to files outside this folder.
- Never disable certificate validity checks to make a connection work.
- Never switch to a firmware image before its signature (with `fw_key`), size, SHA-256 and embedded version are checked. A new image is marked valid only after a twin answer.
- Never hold a lock while calling the MQTT client: it calls the event handler with its own lock held, and the two wait for each other for good.
- No flash write per step, and a cap on every write a crash causes: a crash loop must not wear out the flash.
- Every wait has a limit, and both examples start the wake guard first.
- Every public function has a one-line plain-language comment saying why it exists.
