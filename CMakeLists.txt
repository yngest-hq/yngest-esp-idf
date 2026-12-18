# Copyright 2026 The yngest Authors
# SPDX-License-Identifier: Apache-2.0
idf_component_register(
    SRCS "src/yngest.c" "src/yngest_identity.c" "src/yngest_ota.c" "src/yngest_refusal.c" "src/yngest_guard.c" "src/yngest_crash.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "src"
    REQUIRES esp_common
    PRIV_REQUIRES mqtt esp_http_client esp-tls nvs_flash esp_netif json mbedtls app_update esp_app_format bootloader_support esp_hw_support esp_system esp_timer hal soc spi_flash espcoredump esp_partition heap log
)
