#include "watchdog.h"

#include <esp_task_wdt.h>

namespace {
bool started = false;
}

namespace Watchdog {

void begin()
{
    // panic = true: a timeout resets the chip instead of only logging.
    if (esp_task_wdt_init(TIMEOUT_SECONDS, true) != ESP_OK) {
        return;
    }
    started = esp_task_wdt_add(nullptr) == ESP_OK;
}

void feed()
{
    if (started) {
        esp_task_wdt_reset();
    }
}

}  // namespace Watchdog
