#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

typedef enum {
    LED_MODE_UNPROVISIONED = 0,  /* Slow 0.5Hz breathe/toggle */
    LED_MODE_CONNECTING,         /* 2Hz steady blink */
    LED_MODE_READY_CONNECTED,    /* Short 150ms pulse every 10s */
    LED_MODE_READY_DISCONNECTED, /* Double pulse every 4s */
    LED_MODE_PAIRING,            /* Rapid double pulse every 1s */
    LED_MODE_FUSE_LOCKED,        /* SOS rapid blink */
} led_mode_t;

esp_err_t btn_led_init(int led_gpio, bool led_active_low);
void btn_led_set_mode(led_mode_t mode);
void btn_led_flash_ack(int count);
