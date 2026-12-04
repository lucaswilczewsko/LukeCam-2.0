#pragma once
#include "lc_common.h"

/* On-board WS2812 RGB status LED (LC_STATUS_LED_GPIO). */
void lc_led_init(void);
/* Re-reads g_cfg.status_led and lights or darkens the LED. */
void lc_led_apply(void);
