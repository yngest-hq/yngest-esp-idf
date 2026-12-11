# Changelog

All notable changes to the yngest ESP-IDF component. Versions follow [semantic versioning](https://semver.org). Before 1.0.0 a minor version may change the API.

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
