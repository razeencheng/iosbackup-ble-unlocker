#pragma once

#include <stdbool.h>
#include "esp_err.h"

esp_err_t https_srv_start(void);
esp_err_t https_srv_stop(void);
esp_err_t https_srv_reload(void);
bool https_srv_is_running(void);
