// Runs the GG-BLE-1 protocol logic (lib/secure_pairing/gg_ble_core.cpp) on
// a computer against the reference vectors. See run.sh.
#include <stdio.h>
#include <string.h>

#include "gg_ble_core.h"

int main()
{
    if (!ggble::selfTest()) {
        printf("GG-BLE-1 self-test: FAIL (%s)\n", ggble::selfTestFailure());
        return 1;
    }

    // Two fresh sessions never share keys, and a session talks to itself.
    uint8_t pop[ggble::POP_BYTES] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t appPublic[ggble::KEY_BYTES] = {9};
    uint8_t appNonce[ggble::NONCE_BYTES] = {0};
    uint8_t publicA[ggble::KEY_BYTES];
    uint8_t publicB[ggble::KEY_BYTES];
    uint8_t nonce[ggble::NONCE_BYTES];
    uint8_t macA[ggble::KEY_BYTES];
    uint8_t macB[ggble::KEY_BYTES];
    ggble::DeviceSession a;
    ggble::DeviceSession b;
    if (!a.accept(pop, appPublic, appNonce, publicA, nonce, macA) ||
        !b.accept(pop, appPublic, appNonce, publicB, nonce, macB) ||
        memcmp(publicA, publicB, sizeof(publicA)) == 0 || memcmp(macA, macB, sizeof(macA)) == 0) {
        printf("GG-BLE-1 self-test: FAIL (ephemeral keys repeat)\n");
        return 1;
    }

    printf("GG-BLE-1 self-test: PASS\n");
    return 0;
}
