#pragma once

// Task watchdog for the main loop.
//
// A controller sits in a garden for months with nobody watching it. If the
// loop ever hangs (a socket that never returns, a deadlock, a bug), the
// valve state stops being managed and nothing reports it. The watchdog
// turns that into a reboot: when the loop goes TIMEOUT_SECONDS without
// calling feed(), the chip panics and restarts.
//
// That reset is ESP_RST_TASK_WDT, which OtaUpdater::guardBoot() counts as a
// crash: a freshly installed firmware that keeps hanging is rolled back.
namespace Watchdog {

// Longer than the slowest legitimate blocking step in the loop (a TLS
// handshake or an HTTP call, 15 s each), with margin. Long operations that
// make progress (OTA download, Wi-Fi join) feed it as they go.
constexpr unsigned int TIMEOUT_SECONDS = 60;

// Starts watching the calling task. Call once, at the end of setup().
void begin();

// Tells the watchdog the loop is alive. Cheap; call it wherever the loop
// may legitimately spend seconds.
void feed();

}  // namespace Watchdog
