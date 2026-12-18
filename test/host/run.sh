#!/usr/bin/env bash
# Host tests of the component's plain C parts. Needs a C compiler and ESP-IDF (IDF_PATH) for
# esp_err.h, for example in the espressif/idf container:
#   docker run --rm -v "$PWD":/c -w /c espressif/idf:v5.5 test/host/run.sh
# Copyright 2026 The yngest Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../../src"
: "${IDF_PATH:?set IDF_PATH (ESP-IDF provides esp_err.h)}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
: > "$out/sdkconfig.h" # esp_compiler.h includes it; the tested code reads no option
${CC:-gcc} -std=c11 -Wall -Wextra -Werror \
  -I"$src" -I"$out" -I"$IDF_PATH/components/esp_common/include" \
  "$here/test_refusal.c" "$src/yngest_refusal.c" -o "$out/test_refusal"
"$out/test_refusal"
