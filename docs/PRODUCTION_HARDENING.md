# Production hardening: secure boot and flash encryption

Status: **not enabled.** This document says what is exposed today, what
these two features change, and how to turn them on for a production batch.
Read it to the end before touching a board: both are one-way.

## What is exposed today

Anyone with physical access to a controller and a USB cable can:

- read the whole flash, including the NVS partition, which holds the Wi-Fi
  password, the controller's MQTT secret, its claim token and its pairing
  code in clear;
- write any firmware to it.

Everything that happens over the network is already protected (TLS with
pinned certificates, signed updates, encrypted pairing). The gap is the
device in someone's hands.

## What the features do

| Feature | Protects against | Cost |
|---|---|---|
| Flash encryption | Reading secrets or firmware out of the flash chip | Irreversible. Plaintext flashing over USB stops working in release mode. |
| NVS encryption | Reading the NVS partition specifically (needs flash encryption for its key partition) | A `nvs_keys` partition in the table. |
| Secure boot | Running firmware that wasn't signed with your key, even when written over USB | Irreversible. Losing the signing key means the batch can never be updated. |

OTA signature checks (already in the firmware) decide what the controller
*accepts over the air*. Secure boot decides what the chip *will run at
all*. They use different keys and both are needed.

## This board

The development controller is an **ESP32-D0WD revision v1.0**.

- It supports Secure Boot **V1** only. Secure Boot V2 (RSA) needs chip
  revision v3.0 or later.
- Revisions before v3.0 have published fault-injection attacks against both
  secure boot and flash encryption (voltage glitching with physical
  access). On this chip the features raise the cost of an attack; they do
  not close it.

For a product, use ESP32 revision v3.0+ (ESP32-D0WD-V3) or an ESP32-S3 /
ESP32-C3, where Secure Boot V2 and the current flash encryption scheme are
available. Do not burn the fuses of the development board: it gains little
and loses the ability to be reflashed freely.

## Why it isn't a build flag

The Arduino framework ships a prebuilt bootloader with these features
compiled out (`CONFIG_SECURE_BOOT` and `CONFIG_FLASH_ENCRYPTION_ENABLED`
are off in its sdkconfig). Enabling them means building the bootloader
from ESP-IDF, with Arduino as an ESP-IDF component, so the options below
exist in `menuconfig`.

## Procedure for a production batch

Rehearse every step on one sacrificial board of the same chip revision.

1. **Move the build to ESP-IDF + Arduino component** (`framework = espidf,
   arduino` in PlatformIO) and confirm the firmware behaves the same
   before enabling anything.
2. **Keys.** Generate the secure boot signing key on an offline machine
   (`espsecure.py generate_signing_key`). Store it like the OTA signing
   key: offline, backed up, never on a build server that isn't trusted
   with it.
3. **menuconfig**
   - `CONFIG_SECURE_BOOT` (V2 where the chip supports it).
   - `CONFIG_SECURE_FLASH_ENC_ENABLED`, mode **Release** for the batch
     (Development mode leaves a way to reflash in clear and is only for
     the rehearsal).
   - `CONFIG_NVS_ENCRYPTION`, with an `nvs_keys` partition added to the
     partition table.
   - Disable UART download mode / ROM basic in the same menu, as offered
     for the chip.
4. **Partition table.** The current table (`min_spiffs.csv`) has no room
   for `nvs_keys` and the larger secure bootloader moves the table offset.
   A custom table is needed; the two OTA slots must keep fitting the image
   (1.77 MB today, 89.9 % of a slot).
5. **First flash** burns the eFuses. Check the result with
   `espefuse.py summary` and keep the output with the batch record.
6. **From then on** every image, including OTA images, must be signed for
   secure boot in addition to the OTA signature. Add that to the release
   procedure next to `make firmware-sign`.

## After enabling

- The serial command `pairing-code` keeps working (it prints over UART,
  which is not what the fuses lock), so labels can still be generated.
- A board can no longer be recovered by flashing in clear. A bricked unit
  is replaced, not repaired.
- Keep one board of each batch unburned for debugging.

Espressif's own guides for the chip in use are the reference for exact
commands: "Secure Boot V2", "Flash Encryption" and "NVS Encryption" in the
ESP-IDF Programming Guide.
