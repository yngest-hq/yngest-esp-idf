# led_twin

The tutorial board: the on-board LED follows the device twin, the BOOT button sends a reading.

Every wake the board connects, syncs the twin, sets the LED to `desired.led` (`"on"`, `"off"` or `"blink"`, `true` and `false` work too), reports it back, sends one reading and goes to deep sleep. The LED keeps its state through deep sleep. BOOT wakes the board at once where the chip allows it (esp32, -S2, -S3).

A reading:

```json
{"wake":7,"reason":"button","presses":1,"led":"on","rssi":-55,"uptime_ms":2911}
```

`reason` is `power_on`, `timer` or `button`. Chips with a supported temperature sensor add `chip_temp_c`.

Desired keys: `led`, `wake_interval_s` (10 to 86400, default 30), and `identify_request`: set it to a fresh id (any short string) and the board flashes its LED once on its next wake and reports the same id back. That is the pattern for every one-off action: a new id runs it once, the reported id shows it ran.

Step by step, from a bare board: the tutorial in the [component README](../../README.md#tutorial-an-esp32-whose-led-follows-the-twin). Provisioning works as in [wake_loop](../wake_loop): endpoints, device root, claim code and Wi-Fi come from the `yngest_cfg` partition at `0x12000`, so one build runs on every board.

If yngest refuses the board (it was revoked or deleted), the LED flashes three times and the board sleeps until its next connection attempt is due (1 hour, doubling up to a day), with Wi-Fi off; BOOT still wakes it. A `yngest_cfg` with a new claim code makes it enrol as a new device.

Pins: `idf.py menuconfig`, menu "led_twin example" (LED GPIO, active low, BOOT GPIO, blink time).

Firmware updates: the board has two OTA slots and a bootloader that goes back to the previous firmware when a new one does not connect. The version is in `version.txt`; bump it, build, then `firmware.upload` the file `build/yngest_led_twin.bin` with that version and `firmware.assign` it to the board. It installs the update on its next wake. Details in the [component README](../../README.md#firmware-updates).
