/* Host-side fakes for the ESP-IDF functions used by main.c (see test_handlers.c). */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_wifi.h"

extern int64_t g_now_us;                       /* fake clock, microseconds                    */
extern void (*g_delay_hook)(uint32_t ms);      /* called by vTaskDelay; must advance g_now_us */
extern char   g_out[1 << 16];                  /* everything the HTTP handlers sent           */
extern size_t g_out_len;
extern int    g_tuned_ch;                      /* last esp_wifi_set_channel()                 */
extern wifi_mode_t g_wifi_mode;
extern int    g_ap_channel;
extern int    g_promisc;
extern wifi_promiscuous_cb_t g_sniffer_cb;
extern int    g_led;
extern int    g_btn;                           /* level returned for the BOOT button (1 = up) */
extern int    g_tasks_created;
extern int    g_uri_count;
extern char   g_uris[16][32];
extern int    g_blob_writes;
extern uint32_t g_nvs_boot;
extern int    g_nvs_fail_blob;
