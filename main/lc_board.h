#pragma once
/*
 * Board pin map.
 * Default: Freenove ESP32-S3-WROOM CAM / generic "ESP32-S3-CAM N16R8" boards
 * (CH343 USB-UART, OV2640/OV3660/OV5640 on the ESP32-S3-EYE camera pinout,
 * microSD wired to SDMMC slot 1 in 1-bit mode).
 * Change these values (or select another set via `idf.py menuconfig` -> LukeCam)
 * if your board is wired differently.
 */
#include "sdkconfig.h"

#define LC_CAM_PIN_PWDN    -1
#define LC_CAM_PIN_RESET   -1
#define LC_CAM_PIN_XCLK    15
#define LC_CAM_PIN_SIOD    4
#define LC_CAM_PIN_SIOC    5
#define LC_CAM_PIN_D7      16
#define LC_CAM_PIN_D6      17
#define LC_CAM_PIN_D5      18
#define LC_CAM_PIN_D4      12
#define LC_CAM_PIN_D3      10
#define LC_CAM_PIN_D2      8
#define LC_CAM_PIN_D1      9
#define LC_CAM_PIN_D0      11
#define LC_CAM_PIN_VSYNC   6
#define LC_CAM_PIN_HREF    7
#define LC_CAM_PIN_PCLK    13

#define LC_SD_PIN_CLK      39
#define LC_SD_PIN_CMD      38
#define LC_SD_PIN_D0       40

#define LC_BTN_RESET_GPIO  0     /* BOOT button: hold 10 s for factory reset */
#define LC_STATUS_LED_GPIO 48    /* on-board WS2812 RGB LED; -1 if the board has none */
