# Changelog

All notable changes to the yngest ESP-IDF component. Versions follow [semantic versioning](https://semver.org). Before 1.0.0 a minor version may change the API.

## 0.2.0

- **Crash reports: a device says why it stopped.** After a crash, a watchdog, a hang the wake guard ended, a brown-out, a firmware that rolled back or a power loss, the device sends one report with its next connection: the reset reason, the last steps, the last warnings and errors, and after a crash the cause and backtrace. New: `yngest_step("read sensor")` adds your own steps to the loop in RTC memory, `yngest_before_sleep()` leaves a marker that survives a power loss. Both examples use it. Flash writes are capped, also for a device that crashes all day. The backtrace needs a `coredump` partition and four lines in `sdkconfig.defaults`, see the README. Menuconfig: `YNGEST_CRASH_REPORTS` (on), `YNGEST_CRASH_STEPS`, `YNGEST_CRASH_LOG_BYTES`. Your server must know the crash topic: an older one closes the connection once per try, and the device gives up after three.
- **Fixed: a recovery without an answer is no refusal.** After two refused connections in a row, only yngest's own refusal of the recovery (HTTP 401 or 403), or a device without a usable recovery key, enters the refused state. A recovery that failed on DNS, the network, TLS, a server error or a rate limit keeps the queued readings and is tried again after the next refusal. Before, any failure dropped the readings and waited an hour. Host tests for the rules in `test/host` (`test/host/run.sh`, needs ESP-IDF for `esp_err.h`).

## 0.1.2

- **ESP-IDF 5.3 to 5.5 only.** The component now declares `>=5.3,<6.0`. ESP-IDF 6.0 removed parts the SDK uses, so it does not build there yet. Support for 6.x follows.
- **Both examples keep room for encrypted keys.** Their partition tables have a 4 KB `nvs_keys` partition in space that was free, so flash encryption with an encrypted NVS can be turned on later. Nothing uses it until then. No update over the air can change the partition table, so a board gets it with a flash over USB. Nothing else moved, and a board on the old table keeps working.
- **`wake_loop` has the 64 KB `coredump` partition too**, as `led_twin` since 0.1.1.

## 0.1.1

Update from 0.1.0: every app on it can hang (first entry) and its clock drifts (second entry).

- **Fixed: a device could hang for good, awake and silent.** When the acknowledgement of one message arrived in the same moment the next one was published (two `yngest_report()` in a row, or a report and a reading), the MQTT client and the SDK each waited for a lock the other held. Nothing ended that wait, only the reset button. The SDK now holds no lock while it calls the MQTT client. Every app on 0.1.0 is affected: update.
- **Fixed: the clock of a sleeping device ran minutes wrong.** The SDK synced with SNTP once a day, but the clock that runs in deep sleep can be off by more than 1 %: a board that slept 60 s at a time was 14 minutes ahead after 19 hours, and so was the `ts` of its readings. The SDK now syncs every hour (`CONFIG_YNGEST_SNTP_INTERVAL_S`, 300 s to a day) and logs a correction of 2 s or more. When the time server does not answer, a device with a valid clock tries again after the same interval instead of waiting for it on every wake.
- **Wake guard: no hang needs a reset button any more.** New: `yngest_guard_start(max_awake_s)`, called first in `app_main()`. A wake that takes longer, whatever it hangs in, ends in deep sleep for one wake interval with the queued readings kept; if even that fails, the RTC watchdog resets the chip 30 s later. A firmware update gets its own time on top. `yngest_guard_trips()` counts the wakes it ended, so you can report them, and `yngest_guard_stop()` turns it off for an app that stays awake on purpose. Both examples use it with 150 s.
- **A refused device stops knocking.** When yngest refuses the certificate at connect (MQTT CONNACK 4 or 5, for example after `device.revoke`), the wake ends at once with `ESP_ERR_NOT_ALLOWED` instead of retrying until the timeout. A second refusal in a row tries the recovery key once, so a server-side mistake heals; if that is refused too the device enters the refused state, kept in NVS: the queued readings are dropped and no new ones queued, one connection attempt after 1 hour, doubling up to once every 24 hours. New: `yngest_on_event()` with `YNGEST_EVENT_REFUSED`, `yngest_refused()`, `yngest_refused_wait_s()`. An accepted connection, a new claim code in `yngest_cfg` (the board enrols as a new device) or erasing the flash ends the state. A refused wake no longer rolls back a firmware image on trial. Both examples sleep until the next attempt is due while refused, with Wi-Fi off; `led_twin` flashes three times when it wakes.
- **`led_twin` keeps room for a crash report.** Its partition table has a 64 KB `coredump` partition at the end of the 4 MB flash, so a later version can store the last crash and send it, without a new USB flash: no update over the air can change the partition table. Flash it once over USB to get the new table.

## 0.1.0

First release, an alpha for the yngest public beta. The API may still change.

What is in it:

- **Identity made on the chip.** On the first boot the device makes an ECDSA P-256 key, sends only a certificate request with a one-time claim code and stores key and certificate in NVS. The private key never leaves the device.
- **Private trust.** TLS trusts only the yngest device roots (current and reserve root), never a public server certificate.
- **Clock first.** SNTP sets the time before the first TLS connection, and the SDK refuses to connect with a clock in 1970.
- **Reconnect with backoff.** Exponential backoff with full jitter, never a fixed retry interval.
- **Device twin.** On every wake the device fetches the desired state, hands it to your callback (`yngest_on_desired`), and reports the applied version, firmware version, security posture and hardware.
- **Certificate renewal.** Inside the renewal window, or when yngest asks with `renew_request`, the device makes a new key on the chip and renews over HTTPS with its current certificate. One renewal per request id (kept in NVS, reported as `renewed_for`), never two within 24 hours, backoff with jitter after a failure.
- **Recovery after the end date.** On the first boot the device also makes a recovery key on the chip, kept for its life, and registers its public key with the enrolment (or with the next renewal on a device enrolled before). A device whose certificate expired while it was off syncs the clock and gets a new key and certificate with a request signed by the recovery key, without a client certificate. Backoff with jitter after a refusal, waits as long as the server says when it answers `429`.
- **Full desired state after a cold boot.** The first wake after a power loss asks for every desired key, because the app kept nothing it applied before.
- **Readings that survive deep sleep.** Every message carries `msg_id`, `ts` and `fw`. Readings stay queued across deep sleep until the server acknowledged them.
- **Signed firmware updates.** When the twin assigns another firmware version (`desired.firmware`), the device checks the signature over the image's SHA-256 with `fw_key` from the `yngest_cfg` partition, downloads the image from its device endpoint with its own certificate into the passive OTA slot, refuses an image whose size, SHA-256 or embedded version differ, switches and restarts. The new image must connect and get a twin answer on its first wake, then it is marked valid; otherwise the device goes back to the previous firmware (at once when the wake fails, through the bootloader after a crash). `reported.firmware.update_state` says `idle`, `downloading`, `failed` or `rolled_back`. An image that failed or rolled back is remembered in NVS by its SHA-256 and not tried on every wake. The signing key comes from `fw_key` in `yngest_cfg`, or from `fw_key_pem` in `yngest_config_t` as the fallback. Menuconfig: `YNGEST_OTA`, `YNGEST_OTA_TIMEOUT_S`, `YNGEST_OTA_TRIES`.
- **`fw_version` may be `NULL`**: the SDK then reports the version in the image (`PROJECT_VER`), the one firmware updates compare. A different `fw_version` logs a warning.
- **Provisioning partition.** Endpoints, device roots, claim code and Wi-Fi come from the `yngest_cfg` NVS partition, so one build runs on every board of a chip.
- **Targets.** esp32, esp32s2, esp32s3, esp32c2, esp32c3, esp32c5, esp32c6 with ESP-IDF 5.3 or newer. Tested on hardware: esp32; the other six are built in CI.
- **Examples.** `led_twin` (the tutorial board: an LED that follows the twin, the BOOT button sends a reading) and `wake_loop` (the bare reference loop for a sleeping sensor). Both take their version from `version.txt` and turn on `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`.

Not in it yet: hardware-backed keys per chip. It follows in a next version.
