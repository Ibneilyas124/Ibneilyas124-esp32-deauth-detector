#pragma once
#include "esp_err.h"
typedef int gpio_num_t;
#define GPIO_NUM_0 0
#define GPIO_NUM_2 2
#define GPIO_MODE_OUTPUT 2
#define GPIO_MODE_INPUT 1
#define GPIO_PULLUP_ONLY 0
esp_err_t gpio_reset_pin(gpio_num_t p); esp_err_t gpio_set_direction(gpio_num_t p, int m);
esp_err_t gpio_set_pull_mode(gpio_num_t p, int m); esp_err_t gpio_set_level(gpio_num_t p, uint32_t l);
int gpio_get_level(gpio_num_t p);
