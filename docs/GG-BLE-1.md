# GG-BLE-1: encrypted, authenticated BLE pairing

Replaces the plaintext Wi-Fi provisioning exchange between the app and the
controller. Same GATT service and characteristic as today (write + notify +
read); only what travels over them changes.

## What it protects against

- Someone in radio range reading the Wi-Fi password, the MQTT password or
  the claim token (everything secret is encrypted with a key only the two
  ends can derive).
- A fake device advertising the controller's service to collect Wi-Fi
  passwords (the device must prove it knows the pairing code).
- Someone in range provisioning a controller they don't own during an open
  window (the app must prove it knows the pairing code).

## Pairing code (PoP)

- 16 random bytes generated once by the controller (`esp_fill_random`, radio
  on), stored in NVS namespace `pair`, key `pop`. Never rotated, never sent
  over BLE, never printed except in answer to the serial command below.
- Text form: RFC 4648 base32, uppercase, no padding: 26 characters.
- Label payload (what the QR code holds): `GG1:<UID>:<POP>` where `<UID>` is
  the 12 uppercase hex characters of the device UID.
  Example: `GG1:246F28F074DC:B4PC2PCLLJUXRB4WUW2MHUXB6A`
- Serial command `pairing-code` + newline (115200 baud) makes the controller
  print one line: `PAIRING_LABEL GG1:<UID>:<POP>`. USB access is physical
  possession, which is what the code stands for.

## Framing

Every message is one line of JSON terminated by `\n`. A message may be split
across several writes (app → device) or notifications (device → app); each
chunk is at most 150 bytes. The receiver accumulates bytes until `\n`.
Maximum message size 512 bytes; larger input is dropped and the buffer reset.

The characteristic's readable value is never a secret: it is
`{"status":"ready","device_uid":"…","firmware_version":"…","firmware_build":"…","sec":1}`
when idle, and `{"status":"busy"}` otherwise. `"sec":1` tells the app this
firmware speaks GG-BLE-1 (absent = old firmware: the app refuses to send
Wi-Fi credentials and asks the user to update the controller).

## Handshake

1. App → device:
   `{"t":"hello","v":1,"pk":"<b64 app X25519 public key, 32 bytes>","n":"<b64 app nonce, 16 random bytes>"}`
2. Device → app (notification):
   `{"t":"hello","v":1,"pk":"<b64 device public key>","n":"<b64 device nonce>","mac":"<b64 32 bytes>"}`

Both sides use fresh ephemeral X25519 keys per handshake and compute:

```
shared   = X25519(own_private, peer_public)        # reject an all-zero result
PRK      = HKDF-Extract(SHA-256, salt = pop_raw_16_bytes, ikm = shared)
info     = "gg-ble-v1" || app_pk(32) || dev_pk(32) || app_nonce(16) || dev_nonce(16)
OKM      = HKDF-Expand(SHA-256, PRK, info, 96)
k_a2d    = OKM[0:32]     # app → device
k_d2a    = OKM[32:64]    # device → app
k_confirm= OKM[64:96]
mac      = HMAC-SHA256(k_confirm, "device")        # ASCII, 6 bytes
```

(HKDF is RFC 5869. The ESP32 Arduino mbedtls build has no HKDF module:
implement Extract/Expand with HMAC-SHA256 directly.)

3. The app verifies `mac` in constant time. A mismatch means the device does
   not know the pairing code (wrong code scanned, or not a real controller):
   the app disconnects and sends nothing else.

## Encrypted messages

After the handshake every message in both directions is:

`{"t":"data","c":"<b64(ciphertext || 16-byte tag)>"}`

- AES-256-GCM, key `k_a2d` or `k_d2a` by direction.
- Nonce (12 bytes) = 4 zero bytes || 64-bit big-endian counter. Each
  direction has its own counter, starting at 0, +1 per message.
- AAD = ASCII `gg-ble-v1:a2d` or `gg-ble-v1:d2a`.
- The receiver decrypts with its expected counter; a failure (wrong key,
  replay, reordering, tampering) ends the session.

Plaintexts are the existing JSON messages:

- app → device: `{"ssid":"…","password":"…"}`
- device → app: `{"status":"connecting"}`, `{"status":"error","reason":"wifi_failed"|"api_unreachable"|"invalid_wifi_credentials"|…}`,
  and finally `{"status":"saved","mqtt_password":"…","claim_token":"…"}`
  (no `device_uid` inside: the app already knows it).

The first valid encrypted message proves the app knows the pairing code.

## Errors before/without a session (plaintext)

`{"t":"error","reason":"handshake_failed"|"bad_message"|"locked"}`

The device accepts at most 5 failed handshakes or failed decryptions per
pairing window, then answers `locked` until the window closes. A session
dies on disconnect; a new connection needs a new handshake.

## Test vectors

`vectors.json` next to this file (deterministic keys and nonces). An
implementation is correct when, fed the private keys, nonces and pairing
code from the file, it reproduces `shared`, `prk`, the three keys, the
device mac and every ciphertext, and decrypts them back.
