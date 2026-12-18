# yngest for ESP-IDF

yngest aims to make secure IoT development easy for AI agents. Agents already build the app, the database and the website. Once a physical device is part of the product, they also need the parts that are easy to leave out and hard to add later: an identity for every device, certificates that renew, signed updates, and a connection that keeps working for years in the field.

yngest puts these parts into one service between your devices and your own database. Your agent sets it up through MCP, and the steps that change your devices wait for your passkey: firmware updates, new data routes, deletions and revokes every time, settings and new devices unless you trusted the agent for an hour in that project. Each device makes its own key on the chip and gets its own certificate. A device twin carries settings to a device that sleeps, a buffer takes the peaks before they reach your database, and signed firmware updates arrive over the air. Your data lands in your own database; yngest holds it only briefly on the way.

This component is the device side of [yngest](https://yngest.com) for ESP-IDF: the secure link between your ESP32 and the software your agent built. It gives every device its own key and certificate, made on the chip, keeps a device twin so your app can read and change settings while the device sleeps, keeps readings across deep sleep until the server acknowledged them, renews its certificate on its own (and recovers it after the end date with a recovery key made on the chip), reconnects with backoff and jitter, and installs signed firmware updates into A/B partitions, going back to the previous firmware when a new one cannot connect.

Every Wi-Fi ESP32: esp32, esp32s2, esp32s3, esp32c2, esp32c3, esp32c5, esp32c6. ESP-IDF 5.3 to 5.5, not 6.x yet. Tested on hardware: esp32. Built in CI for every release: the other six.

## Install

The component is published in the ESP Component Registry as [`yngest/yngest`](https://components.espressif.com/components/yngest/yngest). Add it to your own project:

```bash
idf.py add-dependency "yngest/yngest^0.2.0"
```

That writes the dependency into `main/idf_component.yml`, and the next `idf.py build` downloads it. Then `#include "yngest.h"` in your code.

Or start from an example, a complete project you can build right away:

```bash
idf.py create-project-from-example "yngest/yngest^0.2.0:led_twin"
cd led_twin
idf.py set-target esp32
idf.py build
```

`wake_loop` works the same way. Inside a clone of this repository the examples use the component from the repository itself, so you can change both at once. What changed between versions: [CHANGELOG.md](CHANGELOG.md). Found a security problem: [SECURITY.md](SECURITY.md).

New here? Do the [tutorial](#tutorial-an-esp32-whose-led-follows-the-twin) below: 30 minutes from a bare dev board to an LED you switch from your agent. Status: **Beta**, alpha of the component for the public beta (v0.1), API may still change. Questions, trouble or want help setting up? Write to hello@yngest.com.

| Example | What it shows |
|---|---|
| [examples/led_twin](examples/led_twin) | The tutorial board: the LED follows the twin, the BOOT button sends a reading |
| [examples/wake_loop](examples/wake_loop) | The bare reference loop for a sleeping sensor |

## What the SDK does on every wake

1. Sets the clock with SNTP before the first TLS connection and refuses to connect with a clock in 1970. Syncs it again every hour (`CONFIG_YNGEST_SNTP_INTERVAL_S`), because the clock that runs in deep sleep can be off by more than 1 %, over 15 minutes a day.
2. On the first boot: makes an ECDSA P-256 key on the chip, sends only a certificate request with the one-time claim code, stores key and certificate in NVS. It also makes a second P-256 key, the recovery key, kept in NVS for the device's life and never rotated, and sends its public key with the enrolment (a device enrolled before it had one sends it with its next renewal).
3. Inside the renewal window of its certificate: makes a new key on the chip and renews over HTTPS, authenticated with the current certificate. The new key and certificate are switched in power-safe; a failed renewal keeps the current certificate, which stays valid until its end date. If the certificate has already expired (the device was off or in storage past its end date), the SDK syncs the clock with SNTP and recovers instead: a new key and certificate over HTTPS without a client certificate, the request signed with the recovery key. A refused recovery is retried after a backoff with jitter; a device that was revoked cannot recover and needs a new claim code.
4. Connects over MQTT with TLS and its client certificate, trusting only the private yngest device roots. Exponential backoff with full jitter. If yngest refuses the certificate (MQTT CONNACK 4 or 5: the device was revoked or deleted), the wake stops at once with `ESP_ERR_NOT_ALLOWED` instead of retrying. After a second refusal in a row the SDK tries the recovery key once; if yngest refuses that too (HTTP 401 or 403), or the device has no usable recovery key, the device enters the refused state: `yngest_refused()` is true, the queued readings are dropped, `yngest_send()` queues nothing, and the device tries to connect only after 1 hour, then 2, 4, up to once every 24 hours, kept in NVS across deep sleep and power loss. Your app gets `YNGEST_EVENT_REFUSED` through `yngest_on_event()` and can check `yngest_refused_wait_s()` before starting Wi-Fi and sleep that long (both examples do; `led_twin` flashes three times). Any accepted connection ends the state; so does a new claim code in `yngest_cfg` (the board then enrols as a new device) or erasing the flash. A recovery that gets no answer from yngest (no DNS, no network, a server error, a rate limit) is no refusal: the readings stay queued and the recovery is tried again after the next refusal.
5. Subscribes to its twin delta, asks for it, hands it to your callback (a delta older than the version already applied is ignored), reports the applied version, firmware version, security posture, hardware (chip, revision, flash size and the optional board name from `CONFIG_YNGEST_BOARD`) and its wake interval, so yngest can tell asleep from overdue.
6. Sends queued readings with `msg_id`, `ts` and `fw`, waits for every acknowledgement, keeps what was not acknowledged.
7. Disconnects. If yngest asked for an early renewal (`renew_request` in the twin, for example when a key may have leaked), renews now, once per request id. The id is kept in NVS and reported back as `renewed_for` on the next wake, then yngest removes the request. The device never renews twice within 24 hours, waits as long as the server says when it answers `429`, and backs off with jitter after a failed renewal. The older `renew_early: true` counts as a request whose id is the twin version.
8. If the twin assigned another firmware version (`desired.firmware`), installs it after the disconnect and restarts into it. See [Firmware updates](#firmware-updates).

The twin keeps desired and reported at 8 KB each. For a one-off action (take a reading now, flash the LED), set a desired field to a fresh request id; the device runs it once and reports the same id back, which empties the delta. After a cold boot (power loss, reset) the SDK asks for the full desired state, because the app kept nothing it applied before; that answer also repeats one-off requests the device already ran, so keep the last handled id in NVS when an action must never run twice (the `led_twin` example does this for `identify_request`).

## Running for years without a reset button

A device in the field has nobody to press its reset button. Make the wake guard the first line of `app_main()`:

```c
ESP_ERROR_CHECK(yngest_guard_start(150)); /* no wake takes longer than 150 s */
```

If a wake hangs, in the SDK, in ESP-IDF or in your own code, the device goes to deep sleep at the deadline for one wake interval and starts over, with its queued readings. Should even that fail, for example with interrupts off, the RTC watchdog resets the chip 30 s later. Choose a time well above a slow wake (Wi-Fi, clock, TLS and an enrolment on the first boot); a firmware update gets its own time on top. `yngest_guard_trips()` counts the wakes the guard ended since power on: report it, above 0 something hangs. A device that never sleeps calls `yngest_guard_start()` again in its main loop.

Also worth doing in your app: after an error, sleep and try again on the next wake instead of `ESP_ERROR_CHECK`, which restarts at once and can loop until the battery is empty, and send `esp_reset_reason()` with your first reading, so a brown-out or a crash shows in your data. `CONFIG_ESP_TASK_WDT_PANIC=y` turns a blocked CPU into a restart; the brown-out detector is on by default.

## When a device crashes

After an unexpected reset the device sends one report with its next connection, before the readings. Your project keeps it, so you can see what happened without a cable:

- **Why it restarted:** `panic`, `abort`, a watchdog (`task_wdt`, `int_wdt`, `rtc_wdt`), `hang` (the wake guard ended the wake), `brownout`, `rollback` (a new firmware went back), or `power_on` for a device that lost its supply (a press on the reset button looks the same).
- **The last steps before it.** The SDK keeps a loop of the last 16 steps (`connect`, `twin`, `send`, ...) and overwrites the oldest. Add your own, then the newest one is where the program stopped:

  ```c
  yngest_step("read sensor");
  ```

- **The last warnings and errors** from the log. They leave the device with the report: do not log secrets.
- **The crash itself:** cause, program counter, backtrace and the SHA-256 of the ELF file (after an update only its beginning). Turn the addresses into lines of code with the ELF of that build: `xtensa-esp32-elf-addr2line -pfiaC -e build/app.elf 0x400d1234` (`riscv32-esp-elf-addr2line` on the -C chips).

Steps and warnings live in RTC memory, which survives a crash, a watchdog and deep sleep, and costs no flash write. A power loss empties it. For that case `yngest_before_sleep()`, called right before `esp_deep_sleep_start()`, leaves one marker in flash, and the report says whether the device was awake or asleep, and since when.

The crash itself needs a `coredump` partition of 64 KB (see the `partitions.csv` of the examples; an update over the air cannot add it later) and these lines in `sdkconfig.defaults`:

```
CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH=y
CONFIG_ESP_COREDUMP_DATA_FORMAT_ELF=y
CONFIG_ESP_COREDUMP_FLASH_NO_OVERWRITE=y
CONFIG_ESP_COREDUMP_STACK_SIZE=1792
```

**Flash wear.** A flash sector takes about 100,000 erases. The marker is written at most twice a minute, at most 8 crashes and 8 power losses are stored in 24 hours, and a core dump stays until it was read, so a device that crashes every few seconds for months does not wear out its flash. `CONFIG_YNGEST_CRASH_REPORTS=n` turns it all off.

## Firmware updates

`firmware.upload` and `firmware.assign` (MCP, or the same over REST) put a signed image into the twin of the devices you choose as `desired.firmware`: version, download URL, size, SHA-256 and a signature. The SDK needs no code in your app for it:

1. On the wake that sees `desired.firmware` with a version other than the running one, it reports `update_state: "downloading"`.
2. After the disconnect it checks the signature over the SHA-256 with `fw_key` from the `yngest_cfg` partition, before it downloads anything. A device without `fw_key` installs nothing.
3. It downloads the image from its device endpoint with its own certificate into the OTA slot it does not run from, and refuses an image whose size, SHA-256 or embedded version differ from `desired.firmware`. ESP-IDF then checks the image itself (chip, format, and the secure boot signature where secure boot is on).
4. It switches the boot partition and restarts. The function `yngest_flush_and_disconnect()` does not return in that case.
5. The new image must connect and get a twin answer on its first wake. Then it is marked valid and reports the new version. If that wake fails, the device goes back to the previous firmware at once; if the new image crashes or never gets that far, the bootloader goes back on the next reset.

`reported.firmware.update_state` tells yngest where the device stands: `idle`, `downloading`, `failed` (bad signature, wrong SHA-256, expired URL, or three broken downloads) or `rolled_back`. `firmware.list` counts the devices per version from it. An image that failed or rolled back is remembered in NVS by its SHA-256 and not tried again on every wake: a rolled-back image never, a failed one when it is assigned again (a new URL).

What your project needs:

- Two OTA slots in the partition table and `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`. Both examples have them. The rollback setting lives in the bootloader, so flash the bootloader once with `idf.py flash` after turning it on.
- The version in the image (`PROJECT_VER`, for the examples the file `version.txt`) is the version you upload with `firmware.upload`. Pass `fw_version = NULL` in `yngest_config_t` and the SDK reports exactly that version. Bump it for every build you upload.
- `fw_key` in `yngest_cfg`: the public key from `signing_key.public_key_pem` in the answer of `firmware.list`. It is the same for every project and no secret. `yngest-provision -fw-key` writes it, or add the line yourself (step 5 of the tutorial).
- Images up to 4 MB. The download URL is valid 7 days; a device asleep longer needs another `firmware.assign`.

Turn updates off with `YNGEST_OTA` in menuconfig; the timeout (`YNGEST_OTA_TIMEOUT_S`) and the number of broken downloads before `failed` (`YNGEST_OTA_TRIES`) are there too.

Key storage: a software key in NVS. With flash encryption and NVS encryption on, the posture reports `nvs_encrypted`, otherwise `nvs_plain`. Hardware-backed keys per chip follow.

## Tutorial: an ESP32 whose LED follows the twin

You flash a plain ESP32 dev board once. After that you never touch the firmware again to change what it does: you (or your agent) set `led` to `on`, `off` or `blink` in the device twin, and the board picks it up on its next wake, even though it spends most of its time in deep sleep. Pressing the BOOT button wakes it at once and sends a reading. Every reading lands as a row in your database.

```
 you / your agent                 yngest                         ESP32 on your desk
 ──────────────────               ──────                         ──────────────────
 twin.set_desired {led:"on"} ──▶  twin, desired v1  ──(next wake)──▶  LED on, reports led:"on"
                                  messages table    ◀── reading ───  {"reason":"button","led":"on",...}
```

Tested on an ESP32-D0WD-V3 board of the "ESP32 DevKit V1 / NodeMCU-32S" kind (blue LED on GPIO2, BOOT and EN buttons, CH9102 USB chip) with ESP-IDF 5.5.1, with a Supabase project as the database. Other chips: see [step 9](#9-other-chips).

### 1. What you need

| What | Why |
|---|---|
| An ESP32 dev board with 4 MB flash and a USB cable **with data lines** | Many cheap cables only charge |
| The USB driver of the board's USB chip | CH9102 / CH340 (WCH driver) or CP2102 (Silicon Labs driver). Windows 11 and macOS usually have them |
| [ESP-IDF 5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5.1/esp32/get-started/) (5.3 or newer works, 6.x does not yet) | Build and flash |
| `pip install esptool esp-idf-nvs-partition-gen` | Write the provisioning partition (both ship with ESP-IDF too) |
| A 2.4 GHz Wi-Fi | The ESP32 does not do 5 GHz (only the -C5 does). A dual-band router with one network name is fine |
| A yngest project with a database route | Your agent sets it up: "Connect my ESP32 to my Supabase with yngest" |

### 2. Find your chip and port

Plug the board in. The port is `COMx` in the Windows Device Manager, `/dev/ttyUSB0` or `/dev/ttyACM0` on Linux, `/dev/cu.usbserial-*` or `/dev/cu.wchusbserial*` on macOS.

```bash
python -m esptool --port PORT flash_id
```

```
Chip is ESP32-D0WD-V3 (revision v3.1)
Features: WiFi, BT, Dual Core, 240MHz, VRef calibration in efuse, Coding Scheme None
Detected flash size: 4MB
```

`ESP32-D0WD` is the classic ESP32, so the target is `esp32`. An `ESP32-C3` means `esp32c3`, and so on.

If it says **`Wrong boot mode detected (0x13)! The chip needs to be in download mode`**, your board does not switch into download mode by itself, which is common with CH9102 boards. Put it into download mode by hand **before** you start esptool, and tell esptool not to reset it:

1. Hold **BOOT**.
2. Press and release **EN** (or RST).
3. Release **BOOT**.

The board now waits for a flasher (a serial monitor shows `waiting for download`). Then run the command with `--before no_reset`:

```bash
python -m esptool --port PORT --before no_reset flash_id
```

Every flash in this tutorial on such a board works the same way: download mode first, then esptool with `--before no_reset`.

### 3. Build the firmware

```bash
cd examples/led_twin
idf.py set-target esp32
idf.py build
```

No clone of this repository? `idf.py create-project-from-example "yngest/yngest^0.2.0:led_twin"` gives you the same project in a folder `led_twin` (see [Install](#install)).

The same build runs on every board of that chip: nothing about your Wi-Fi, your device or the server is compiled in. It all comes from the `yngest_cfg` partition in step 5.

### 4. Get a claim code

A claim code lets exactly one board enrol, once, within 7 days. Ask your agent:

> Create a device "desk-led" in my yngest project, wake interval 30 seconds, and give me its claim code.

It calls `device.create` (you confirm with your passkey) and gives you a `clm_...` code. Over REST it is `POST /v1/projects/{project_id}/devices` with `{"name":"desk-led","expected_wake_interval_s":30}`. The claim code is shown only in that answer.

The same answer carries a `provisioning` block with everything else the board needs:

- `root_pem`: the **device roots**, PEM certificates the board trusts, and nothing else: the current root and a reserve root, in one bundle. Keep both, so the board keeps working if yngest ever moves to the reserve root. The same roots for every region.
- `mqtt_uri`: the MQTT endpoint, for example `mqtts://ingest.eu.yngest.com:8883`.
- `device_uri`: the device endpoint for enrolment, for example `https://device.eu.yngest.com:8443`.

They are public values, no secret. A new claim code (`device.claim_code`) comes with the same block. For firmware updates the board also needs `fw_key`, the public key that signs every image: ask your agent for `firmware.list` and save `signing_key.public_key_pem` from its answer as `fw-key.pem`. It is the same for every board. Only the Wi-Fi credentials come from you. If you run yngest yourself, the endpoints are those of your server, for example `mqtts://192.168.1.20:8883` and `https://192.168.1.20:8443`.

### 5. Write the provisioning partition

Make a folder outside your project (it will hold your Wi-Fi password, never commit it) with `root_pem` from the answer saved as `device-root.pem`, the signing key saved as `fw-key.pem` and this `yngest_cfg.csv` (`mqtt_uri`, `device_uri` and `claim_code` from the answer). Your agent can write both files for you:

```
key,type,encoding,value
yngest,namespace,,
mqtt_uri,data,string,mqtts://ingest.eu.yngest.com:8883
device_uri,data,string,https://device.eu.yngest.com:8443
claim_code,data,string,clm_...
root_pem,file,string,device-root.pem
fw_key,file,string,fw-key.pem
wifi_ssid,data,string,My WiFi
wifi_pass,data,string,my wifi password
```

Turn it into a 24 KB partition image:

```bash
python -m esp_idf_nvs_partition_gen generate yngest_cfg.csv yngest_cfg.bin 0x6000
```

### 6. Flash

The first time, erase the whole chip, so no old data or old identity is left, and write everything in one go: bootloader, partition table, app and your `yngest_cfg`. From the `led_twin` folder, with `CFG` the folder of step 5:

```bash
python -m esptool --chip esp32 --port PORT -b 460800 write_flash --erase-all \
  0x1000 build/bootloader/bootloader.bin \
  0x8000 build/partition_table/partition-table.bin \
  0xf000 build/ota_data_initial.bin \
  0x20000 build/yngest_led_twin.bin \
  0x12000 CFG/yngest_cfg.bin
```

Your board needed download mode by hand in step 2? Do that first (hold BOOT, press and release EN, release BOOT) and add `--before no_reset` after `-b 460800`. One command means you need download mode only once. Every hash ends in `Hash of data verified.`, then esptool resets the board.

Other chips use other bootloader offsets: the end of `idf.py build` prints the esptool command for your target; add `0x12000 CFG/yngest_cfg.bin` and `--erase-all` to it.

Later you can rewrite only `yngest_cfg` (new Wi-Fi, new server) and the board keeps its identity, because key and certificate live in the separate `nvs` partition.

### 7. Watch it enrol

```bash
idf.py -p PORT monitor        # Ctrl+] to leave
```

Press **EN** once. The first boot takes about 15 seconds, because the board makes its key and enrols:

```
I (580) led_twin: wake 1, reason power_on, LED off
I (630) yngest: init, firmware 0.1.0, not enrolled yet, 0 readings queued
I (1840) led_twin: Wi-Fi up, address 192.168.1.25
I (13800) led_twin: reading: {"wake":1,"reason":"power_on","presses":0,"led":"off","rssi":-57,"uptime_ms":13804}
I (13900) yngest: 1 readings sent and acknowledged
I (13970) led_twin: LED off, sleeping for 30 s (press BOOT to wake now)
```

Every wake after that takes about 3 seconds. In your database (for Supabase: the SQL editor of your project):

```sql
select device_id, msg_id, ts, payload from yngest.messages order by ts desc limit 5;
```

```
 device_id            | msg_id | ts                         | payload
 dev_tmqvuoq7o8g464tb | 2      | 2026-11-24 18:24:06.409+00 | {"led": "off", "rssi": -54, "wake": 2, "reason": "timer", "presses": 0, "uptime_ms": 2902}
 dev_tmqvuoq7o8g464tb | 1      | 2026-11-24 18:23:32.734+00 | {"led": "off", "rssi": -57, "wake": 1, "reason": "power_on", "presses": 0, "uptime_ms": 13804}
```

### 8. Change the LED through the twin

Ask your agent:

> Turn the LED of desk-led on.

It calls `twin.set_desired` with `{"led":"on"}` (you confirm with your passkey). Over REST:

```bash
curl -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/merge-patch+json" \
  "$API/v1/projects/$PROJECT/devices/$DEVICE/twin/desired" -d '{"led":"on"}'
```

The board is asleep, so nothing happens yet. That is the point of the twin: yngest keeps the desired value, and the board fetches it when it wakes. Within 30 seconds:

```
I (3440) led_twin: desired: {"led":"on"}
I (3450) led_twin: LED is now on
```

The LED stays on through deep sleep. Read the twin back (`twin.get`, or `GET .../twin`): `reported.led` is `"on"`, `reported.applied_version` equals the desired version, and `meta.status` says whether the board is awake or asleep. Then try:

| Desired | The board |
|---|---|
| `{"led":"blink"}` | Blinks while it is awake (3 s per wake), dark while it sleeps |
| `{"led":"off"}` | LED off |
| `{"wake_interval_s":10}` | Wakes every 10 s (10 to 86400). Shorter means faster reaction and less battery |

Too impatient for the next wake? **Press BOOT.** The board wakes at once, flashes twice, applies the new value and sends a reading with `"reason":"button"`. That is also your first uplink event: a button press that becomes a database row in about three seconds. Press only BOOT: holding BOOT while you tap EN puts the board into download mode, where it waits for a flasher and sends nothing until you tap EN alone.

Tap EN (a reset) and the board forgets the LED state, because reset clears the memory that deep sleep keeps. On the next wake it reports `led: "off"`, finds `desired.led` still `"on"` and switches the LED back on. The twin, not the board, holds what you asked for.

### 9. Other chips

The example builds for every Wi-Fi ESP32. What differs is the board around the chip:

| Target | LED | BOOT wakes from deep sleep | Chip temperature in the reading |
|---|---|---|---|
| esp32 | GPIO2 on most DevKit V1 / NodeMCU-32S boards | yes (GPIO0) | no (not supported in ESP-IDF 5) |
| esp32s2 | depends on the board | yes (GPIO0) | yes, `chip_temp_c` |
| esp32s3 | DevKitC has only an RGB LED (GPIO48): wire a plain LED | yes (GPIO0) | yes |
| esp32c2, esp32c3, esp32c6 | DevKits have only an RGB LED (GPIO8): wire a plain LED | no (GPIO9), the timer wakes it | yes |
| esp32c5 | wire a plain LED | no (GPIO28), the timer wakes it | yes |

A plain LED: GPIO, 330 Ω resistor, LED, GND. Set the pins in `idf.py menuconfig`, menu "led_twin example". The chip temperature is the die, a few degrees above the room, but it moves with it.

### 10. When it does not work

| Symptom | Fix |
|---|---|
| `Wrong boot mode detected (0x13)` | Hold BOOT, press and release EN, release BOOT, then run esptool with `--before no_reset` |
| esptool waits for minutes and never connects | The board is not in download mode, or esptool's own reset pulled it out again. Download mode by hand first, then `--before no_reset` |
| The board went silent after you pressed BOOT and EN together | It waits in download mode: tap EN alone |
| `msg_id` jumps, for example from 130 to 193, after a reset | By design: after a restart the SDK skips to a fresh block of ids, so an id is never used twice. No reading is lost |
| Readings stop while the server is down | The board keeps up to 16 unacknowledged readings across deep sleep and sends them on the next wake that gets through |
| No serial port at all | Data cable, and the CH9102/CH340 or CP2102 driver |
| `no Wi-Fi` in the log | 2.4 GHz network, SSID and password spelled exactly in `yngest_cfg.csv` |
| `clock not set and SNTP ... did not answer` | The network blocks NTP (UDP 123). Set another server with `YNGEST_SNTP_SERVER` in menuconfig |
| Enrolment refused | The claim code was used or is older than 7 days: ask for a new one, write `yngest_cfg` again |
| `transport error` or timeouts with your own server on a laptop | The laptop firewall must let in TCP 8883 and 8443 from the local network (on Windows, the Wi-Fi must be a *Private* network). Some VPN clients block the local network |
| `no fw_key in the yngest_cfg partition` | Firmware updates need the signing key: add `fw_key` to `yngest_cfg.csv` (step 4), write the partition again |
| `the image says version ..., desired.firmware says ...` | Upload the image with the version the build put in: `version.txt` (or `PROJECT_VER`) and `firmware.upload` must agree |
| `update_state` is `rolled_back` | The new firmware did not connect on its first wake. Fix it, bump the version, upload and assign the new one |
| `yngest refuses dev_... (revoked or deleted)`, the LED flashes three times when the board wakes | The device was revoked (`device.revoke`) or deleted. It stays quiet and tries once an hour, up to once a day. To use the board again, create a new device and flash a `yngest_cfg` with its claim code: the board notices the new claim code and enrols as the new device |
| `still awake at the deadline, the app hangs` | The wake guard ended a wake that hung; the board sleeps and starts over. The last steps in the crash report show where. Is the wake only slow, give `yngest_guard_start()` more time |
| `crash report not acknowledged` | The server does not take crash reports yet. The device drops the report after three tries, readings are not affected |
| `Detected boya flash chip but using generic driver` | Harmless |
| The LED never lights | Your board has no LED on GPIO2: set the right pin in menuconfig or wire one |

To start over with the same board: `idf.py erase-flash`, flash again, use a new claim code. The old device stays in your project until you delete it (`device.delete`) or block it (`device.revoke`).

## Help

yngest is in public beta: it works and it is still changing. Questions, trouble or want help setting up? Write to hello@yngest.com.

## Trademarks

Product and company names mentioned here are trademarks of their respective owners. yngest is not affiliated with or endorsed by them. They appear only to say what yngest works with, for example ESP32, ESP-IDF, Supabase, Postgres, Claude Code and Cursor.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The example code in `examples/` is CC0-1.0, so you can copy it into your own project without attribution. Contributions: [CONTRIBUTING.md](CONTRIBUTING.md), every commit signed off (DCO).
