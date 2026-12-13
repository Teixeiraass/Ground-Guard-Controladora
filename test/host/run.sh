#!/bin/sh
# Builds and runs the GG-BLE-1 protocol logic on this computer against the
# reference vectors. It checks gg_ble_core (key schedule, counters, message
# format) with OpenSSL underneath; the controller's own mbedtls backend is
# checked on the device by the `pairing-selftest` serial command (or a
# build with -DGG_BLE_SELFTEST).
set -e
cd "$(dirname "$0")"
OPENSSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || echo /usr)}"
LIB=../../lib/secure_pairing
OUT="${TMPDIR:-/tmp}/gg_ble_host_test"
c++ -std=c++11 -Wall -Wextra -Werror -I "$LIB" -I "$OPENSSL/include" \
    gg_ble_host_test.cpp gg_ble_primitives_openssl.cpp \
    "$LIB/gg_ble_core.cpp" "$LIB/gg_ble_selftest.cpp" \
    -L "$OPENSSL/lib" -lcrypto -o "$OUT"
"$OUT"
