#pragma once
#include <stdint.h>
#include "esp_err.h"
typedef enum { WIFI_PKT_MGMT, WIFI_PKT_CTRL, WIFI_PKT_DATA, WIFI_PKT_MISC } wifi_promiscuous_pkt_type_t;
typedef struct { signed rssi:8; unsigned channel:4; unsigned sig_len:12; } wifi_pkt_rx_ctrl_t;
typedef struct { wifi_pkt_rx_ctrl_t rx_ctrl; uint8_t payload[0]; } wifi_promiscuous_pkt_t;
typedef struct { uint32_t filter_mask; } wifi_promiscuous_filter_t;
#define WIFI_PROMIS_FILTER_MASK_MGMT (1)
typedef void (*wifi_promiscuous_cb_t)(void *buf, wifi_promiscuous_pkt_type_t type);
typedef struct { uint8_t ssid[32]; uint8_t password[64]; uint8_t ssid_len; uint8_t channel; int authmode; uint8_t max_connection; } wifi_ap_config_t;
typedef union { wifi_ap_config_t ap; } wifi_config_t;
typedef struct { int x; } wifi_init_config_t;
#define WIFI_INIT_CONFIG_DEFAULT() { 0 }
typedef struct { char cc[3]; uint8_t schan; uint8_t nchan; int8_t max_tx_power; int policy; } wifi_country_t;
typedef enum { WIFI_MODE_NULL, WIFI_MODE_STA, WIFI_MODE_AP } wifi_mode_t;
typedef enum { WIFI_IF_STA, WIFI_IF_AP } wifi_interface_t;
#define WIFI_STORAGE_RAM 1
#define WIFI_SECOND_CHAN_NONE 0
#define WIFI_AUTH_WPA2_PSK 3
#define WIFI_COUNTRY_POLICY_MANUAL 1
esp_err_t esp_wifi_init(const wifi_init_config_t *c); esp_err_t esp_wifi_set_storage(int s);
esp_err_t esp_wifi_set_country(const wifi_country_t *c); esp_err_t esp_wifi_set_mode(wifi_mode_t m);
esp_err_t esp_wifi_start(void); esp_err_t esp_wifi_set_channel(uint8_t p, int s);
esp_err_t esp_wifi_set_config(wifi_interface_t i, wifi_config_t *c);
esp_err_t esp_wifi_set_promiscuous(int en); esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb);
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *f);
