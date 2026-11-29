#pragma once
#include "FreeRTOS.h"
#define pdMS_TO_TICKS(x) ((TickType_t)(x))
void vTaskDelay(TickType_t t);
BaseType_t xTaskCreate(void (*f)(void *), const char *n, uint32_t s, void *a, unsigned p, void *h);
