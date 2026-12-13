#pragma once

#include <Arduino.h>
#include <HTTPClient.h>

// Every HTTP request the controller makes to the API starts here, so the
// transport rules live in one place:
//   - an https:// API_BASE_URL goes over TLS, verified against the roots in
//     api_root_ca.h and the host name; there is no insecure fallback;
//   - an http:// API_BASE_URL is accepted in development builds only. A
//     build with REQUIRE_HTTPS_API doesn't compile with one.
namespace ApiClient {
// Points `http` at API_BASE_URL + path. False when the connection can't be
// set up. Use from loop() only: the TLS client is shared.
bool begin(HTTPClient& http, const String& path);

// True when requests go over TLS.
bool usesTls();
}
