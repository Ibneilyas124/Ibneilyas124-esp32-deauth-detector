#pragma once
#include <stdio.h>
/* host build: arguments are type-checked (-Wformat) but nothing is printed */
#define ESP_LOGI(t, ...) do { if (0) printf(__VA_ARGS__); } while (0)
#define ESP_LOGW(t, ...) do { if (0) printf(__VA_ARGS__); } while (0)
