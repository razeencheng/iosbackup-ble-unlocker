#include "btn_led.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "app_state.h"
#include "btn_policy.h"

static const char *TAG = "btn_led";

#define BOOT_GPIO CONFIG_IOSBK_BOOT_GPIO

static int s_led_gpio = CONFIG_IOSBK_LED_GPIO;
static bool s_led_active_low =
#ifdef CONFIG_IOSBK_LED_ACTIVE_LOW
    true;
#else
    false;
#endif

static volatile led_mode_t s_mode = LED_MODE_UNPROVISIONED;
static volatile int s_ack_flashes = 0;

static void led_write(bool on)
{
    if (s_led_gpio < 0) return;
    gpio_set_level((gpio_num_t)s_led_gpio, (on ^ s_led_active_low) ? 1 : 0);
}

void btn_led_set_mode(led_mode_t mode)
{
    s_mode = mode;
}

void btn_led_flash_ack(int count)
{
    if (count > 0 && count <= 10) {
        s_ack_flashes = count;
    }
}

/*
 * Physical BOOT button state machine (active-low, 50ms debounce):
 *  -  50ms .. 1.49s (< 1.5s) : Status echo (LED blink x1 + serial status summary)
 *  - 1.50s .. 2.49s          : 1.0s anti-accidental dead zone (no-op)
 *  - 2.50s .. 5.99s          : Reset 2-strike fuse + open 120s serial write gate (LED blink x3)
 *  - 6.00s .. 9.99s          : Clear old BLE bond + open 60s BLE pairing window (does NOT clear fuse_locked, LED blink x2)
 *  - >= 10.0s                : Factory wipe (erases NVS, keeps eFuse HMAC_UP) + reboot
 */
static void btn_led_task(void *arg)
{
    (void)arg;
    bool pressed = false;
    int64_t press_start_us = 0;
    uint32_t tick = 0;

    for (;;) {
        bool level_low = (gpio_get_level((gpio_num_t)BOOT_GPIO) == 0);
        int64_t now = esp_timer_get_time();

        if (level_low && !pressed) {
            vTaskDelay(pdMS_TO_TICKS(50));
            if (gpio_get_level((gpio_num_t)BOOT_GPIO) == 0) {
                pressed = true;
                press_start_us = now;
            }
        } else if (pressed && level_low) {
            int64_t held_ms = (now - press_start_us) / 1000LL;
            switch (btn_policy_hold_preview(held_ms)) {
            case BTN_PREVIEW_FACTORY_WIPE:
                /* 10Hz rapid warning: factory wipe threshold reached (>= 10.0s) */
                led_write((tick % 2) == 0);
                break;
            case BTN_PREVIEW_BLE_PAIR:
                /* Double-pulse preview: BLE pairing threshold (6.0s .. 9.99s) */
                led_write((tick % 8) == 0 || (tick % 8) == 2);
                break;
            case BTN_PREVIEW_FUSE_RESET:
                /* Exact 4Hz steady blink (5 * 50ms = 250ms period): fuse reset + serial gate (2.5s .. 5.99s) */
                led_write((tick % 5) < 2);
                break;
            case BTN_PREVIEW_HOLDING:
            default:
                /* Solid indicator while holding before 2.5s */
                led_write(true);
                break;
            }
        } else if (pressed && !level_low) {
            int64_t held_ms = (now - press_start_us) / 1000LL;
            pressed = false;
            led_write(false);

            switch (btn_policy_classify_release(held_ms)) {
            case BTN_ACTION_FACTORY_WIPE:
                ESP_LOGW(TAG, "BOOT held %lld ms -> FACTORY WIPE", (long long)held_ms);
                app_factory_wipe_and_reboot();
                break;
            case BTN_ACTION_BLE_PAIR:
                ESP_LOGI(TAG, "BOOT held %lld ms -> 60s BLE pairing window", (long long)held_ms);
                if (app_start_ble_pair_window(60) == ESP_OK) {
                    btn_led_flash_ack(2);
                } else {
                    ESP_LOGW(TAG, "BOOT BLE pairing window failed to start");
                }
                break;
            case BTN_ACTION_FUSE_RESET:
                ESP_LOGI(TAG, "BOOT held %lld ms -> FUSE RESET + 120s physical serial gate", (long long)held_ms);
                app_open_physical_serial_gate(IOSBK_SERIAL_GATE_SEC);
                if (app_physical_fuse_reset() == ESP_OK) {
                    btn_led_flash_ack(3);
                } else {
                    ESP_LOGE(TAG, "BOOT physical fuse reset failed");
                }
                break;
            case BTN_ACTION_STATUS_ECHO:
                ESP_LOGI(TAG, "BOOT short press (%lld ms) -> status echo", (long long)held_ms);
                app_log_status_echo();
                btn_led_flash_ack(1);
                break;
            case BTN_ACTION_NONE:
            default:
                ESP_LOGI(TAG, "BOOT held %lld ms -> dead zone (no-op)", (long long)held_ms);
                break;
            }
        } else {
            /* Idle LED pattern (50ms tick) */
            if (s_ack_flashes > 0) {
                int f = s_ack_flashes;
                s_ack_flashes = 0;
                for (int i = 0; i < f; i++) {
                    led_write(true);
                    vTaskDelay(pdMS_TO_TICKS(100));
                    led_write(false);
                    vTaskDelay(pdMS_TO_TICKS(100));
                }
            } else {
                switch (s_mode) {
                case LED_MODE_UNPROVISIONED:
                    led_write((tick % 40) < 20);
                    break;
                case LED_MODE_CONNECTING:
                    led_write((tick % 10) < 5);
                    break;
                case LED_MODE_READY_CONNECTED:
                    led_write((tick % 200) < 3);
                    break;
                case LED_MODE_READY_DISCONNECTED:
                    led_write((tick % 80) == 0 || (tick % 80) == 4);
                    break;
                case LED_MODE_PAIRING:
                    led_write((tick % 20) == 0 || (tick % 20) == 3);
                    break;
                case LED_MODE_FUSE_LOCKED: {
                    /* SOS pattern: ... --- ... */
                    uint32_t m = tick % 44;
                    bool on = (m == 0 || m == 2 || m == 4 ||
                               (m >= 8 && m <= 10) || (m >= 13 && m <= 15) || (m >= 18 && m <= 20) ||
                               m == 24 || m == 26 || m == 28);
                    led_write(on);
                    break;
                }
                }
            }
        }

        tick++;
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

esp_err_t btn_led_init(int led_gpio, bool led_active_low)
{
    if (led_gpio >= 0) {
        s_led_gpio = led_gpio;
        s_led_active_low = led_active_low;
    }

    gpio_config_t btn_cfg = {
        .pin_bit_mask = 1ULL << BOOT_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&btn_cfg);
    if (err != ESP_OK) return err;

    if (s_led_gpio >= 0) {
        gpio_config_t led_cfg = {
            .pin_bit_mask = 1ULL << s_led_gpio,
            .mode = GPIO_MODE_OUTPUT,
            .pull_up_en = GPIO_PULLUP_DISABLE,
            .pull_down_en = GPIO_PULLDOWN_DISABLE,
            .intr_type = GPIO_INTR_DISABLE,
        };
        err = gpio_config(&led_cfg);
        if (err != ESP_OK) return err;
        led_write(false);
    }

    if (xTaskCreate(btn_led_task, "btn_led", 3072, NULL, 5, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
