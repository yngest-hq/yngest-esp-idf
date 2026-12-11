# wake_loop

A sleeping ESP32 sensor on yngest: wake, set the time, enrol on the first boot, connect, sync the twin, send, sleep.

The same build runs on any board. Endpoints, the device root, the claim code and the Wi-Fi credentials come from the NVS partition `yngest_cfg` (offset `0x12000`, 24 KB, see `partitions.csv`), namespace `yngest`:

| Key | Content |
|---|---|
| `mqtt_uri` | `mqtts://<server>:8883` |
| `device_uri` | `https://<server>:8443` |
| `claim_code` | one-time code from device create |
| `root_pem` | the yngest device root (PEM) |
| `fw_key` | public key that signs firmware updates (PEM, `signing_key.public_key_pem` from `firmware.list`). Without it the board installs no update |
| `wifi_ssid`, `wifi_pass` | 2.4 GHz Wi-Fi |

Write it from the laptop, no rebuild needed:

```bash
pip install esptool esp-idf-nvs-partition-gen
python -m esp_idf_nvs_partition_gen generate yngest_cfg.csv yngest_cfg.bin 0x6000
python -m esptool --port PORT write_flash 0x12000 yngest_cfg.bin
```

A `yngest_cfg.csv` looks like this (`root_pem` and `fw_key` are read from files next to it):

```
key,type,encoding,value
yngest,namespace,,
mqtt_uri,data,string,mqtts://192.168.1.20:8883
device_uri,data,string,https://192.168.1.20:8443
claim_code,data,string,clm_...
root_pem,file,string,device-root.pem
fw_key,file,string,fw-key.pem
wifi_ssid,data,string,My WiFi
wifi_pass,data,string,secret
```

The device key and certificate live in the default `nvs` partition, so rewriting `yngest_cfg` never touches the identity. menuconfig values and `main/device_root.crt` are the fallback when `yngest_cfg` is empty.

The firmware version is in `version.txt`. Bump it for every build you hand to `firmware.upload`; the board installs an assigned version on its next wake and goes back to the previous one if the new one does not connect ([Firmware updates](../../README.md#firmware-updates)).

Build it yourself (ESP-IDF 5.3 or newer, tested in CI with 5.5 for esp32, esp32s2, esp32s3, esp32c2, esp32c3, esp32c5 and esp32c6):

```bash
idf.py set-target esp32c3
idf.py build flash monitor
```
