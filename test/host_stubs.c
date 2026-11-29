#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "driver/gpio.h"
#include "host_stubs.h"

int64_t g_now_us = 0;
void (*g_delay_hook)(uint32_t ms) = NULL;
char   g_out[1 << 16];
size_t g_out_len = 0;
int    g_tuned_ch = 0;
wifi_mode_t g_wifi_mode = WIFI_MODE_NULL;
int    g_ap_channel = 0;
int    g_promisc = 0;
wifi_promiscuous_cb_t g_sniffer_cb = NULL;
int    g_led = 0;
int    g_btn = 1;
int    g_tasks_created = 0;
int    g_uri_count = 0;
char   g_uris[16][32];
int    g_blob_writes = 0;
uint32_t g_nvs_boot = 0;
int    g_nvs_fail_blob = 0;

static uint8_t g_blob[8192];
static size_t  g_blob_len = 0;
static int     g_blob_has = 0;

void vTaskDelay(TickType_t t)
{
    if (g_delay_hook) g_delay_hook((uint32_t)t);
    else g_now_us += (int64_t)t * 1000;
}
BaseType_t xTaskCreate(void (*f)(void *), const char *n, uint32_t s, void *a, unsigned p, void *h)
{ (void)f; (void)n; (void)s; (void)a; (void)p; (void)h; g_tasks_created++; return 1; }
int64_t esp_timer_get_time(void) { return g_now_us; }

esp_err_t esp_wifi_init(const wifi_init_config_t *c) { (void)c; return ESP_OK; }
esp_err_t esp_wifi_set_storage(int s) { (void)s; return ESP_OK; }
esp_err_t esp_wifi_set_country(const wifi_country_t *c) { return (c->schan == 1 && c->nchan == 13) ? ESP_OK : ESP_FAIL; }
esp_err_t esp_wifi_set_mode(wifi_mode_t m) { g_wifi_mode = m; return ESP_OK; }
esp_err_t esp_wifi_start(void) { return ESP_OK; }
esp_err_t esp_wifi_set_channel(uint8_t p, int s) { (void)s; if (p < 1 || p > 13) return ESP_FAIL; g_tuned_ch = p; return ESP_OK; }
esp_err_t esp_wifi_set_config(wifi_interface_t i, wifi_config_t *c)
{
    if (i != WIFI_IF_AP) return ESP_FAIL;
    if (c->ap.ssid_len == 0 || strlen((const char *)c->ap.password) < 8) return ESP_FAIL;   /* WPA2 needs >= 8 chars */
    g_ap_channel = c->ap.channel;
    g_tuned_ch = c->ap.channel;
    return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous(int en) { g_promisc = en; return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) { g_sniffer_cb = cb; return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *f) { return f ? ESP_OK : ESP_FAIL; }
esp_err_t esp_event_loop_create_default(void) { return ESP_OK; }
esp_err_t esp_netif_init(void) { return ESP_OK; }
void *esp_netif_create_default_wifi_ap(void) { return (void *)1; }

esp_err_t httpd_start(httpd_handle_t *h, const httpd_config_t *c) { (void)c; *h = (void *)1; return ESP_OK; }
esp_err_t httpd_register_uri_handler(httpd_handle_t h, const httpd_uri_t *u)
{
    (void)h;
    if (g_uri_count < 16) { snprintf(g_uris[g_uri_count], sizeof(g_uris[0]), "%s", u->uri); g_uri_count++; }
    return ESP_OK;
}
esp_err_t httpd_resp_set_type(httpd_req_t *r, const char *t) { (void)r; (void)t; return ESP_OK; }
static esp_err_t put(const char *b, long l)
{
    if (!b) return ESP_OK;
    size_t n = l < 0 ? strlen(b) : (size_t)l;
    if (g_out_len + n >= sizeof(g_out)) return ESP_FAIL;
    memcpy(g_out + g_out_len, b, n);
    g_out_len += n;
    g_out[g_out_len] = '\0';
    return ESP_OK;
}
esp_err_t httpd_resp_send(httpd_req_t *r, const char *b, long l) { (void)r; return put(b, l); }
esp_err_t httpd_resp_sendstr(httpd_req_t *r, const char *s) { (void)r; return put(s, -1); }
esp_err_t httpd_resp_send_chunk(httpd_req_t *r, const char *b, long l) { (void)r; return put(b, l); }
esp_err_t httpd_req_get_url_query_str(httpd_req_t *r, char *b, size_t l)
{
    if (!r->query) return ESP_FAIL;
    if (strlen(r->query) + 1 > l) return ESP_FAIL;
    strcpy(b, r->query);
    return ESP_OK;
}
esp_err_t httpd_query_key_value(const char *q, const char *k, char *v, size_t l)
{
    const size_t kl = strlen(k);
    const char *p = q;
    while (p && *p) {
        if (strncmp(p, k, kl) == 0 && p[kl] == '=') {
            const char *s = p + kl + 1;
            size_t n = strcspn(s, "&");
            if (n + 1 > l) return ESP_FAIL;
            memcpy(v, s, n); v[n] = '\0';
            return ESP_OK;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return ESP_FAIL;
}

esp_err_t nvs_flash_init(void) { return ESP_OK; }
esp_err_t nvs_flash_erase(void) { g_blob_has = 0; g_nvs_boot = 0; return ESP_OK; }
esp_err_t nvs_open(const char *n, int m, nvs_handle_t *h) { (void)n; (void)m; *h = 1; return ESP_OK; }
esp_err_t nvs_get_u32(nvs_handle_t h, const char *k, uint32_t *v) { (void)h; if (strcmp(k, "boot")) return ESP_FAIL; if (!g_nvs_boot) return ESP_FAIL; *v = g_nvs_boot; return ESP_OK; }
esp_err_t nvs_set_u32(nvs_handle_t h, const char *k, uint32_t v) { (void)h; if (strcmp(k, "boot")) return ESP_FAIL; g_nvs_boot = v; return ESP_OK; }
esp_err_t nvs_get_blob(nvs_handle_t h, const char *k, void *v, size_t *l)
{
    (void)h;
    if (strcmp(k, "ev") || !g_blob_has) return ESP_FAIL;
    if (*l < g_blob_len) return ESP_FAIL;
    memcpy(v, g_blob, g_blob_len);
    *l = g_blob_len;
    return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h, const char *k, const void *v, size_t l)
{
    (void)h;
    if (strcmp(k, "ev") || l > sizeof(g_blob) || g_nvs_fail_blob) return ESP_FAIL;
    memcpy(g_blob, v, l); g_blob_len = l; g_blob_has = 1; g_blob_writes++;
    return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h) { (void)h; return ESP_OK; }
void nvs_close(nvs_handle_t h) { (void)h; }

esp_err_t gpio_reset_pin(gpio_num_t p) { (void)p; return ESP_OK; }
esp_err_t gpio_set_direction(gpio_num_t p, int m) { (void)p; (void)m; return ESP_OK; }
esp_err_t gpio_set_pull_mode(gpio_num_t p, int m) { (void)p; (void)m; return ESP_OK; }
esp_err_t gpio_set_level(gpio_num_t p, uint32_t l) { if (p == GPIO_NUM_2) g_led = (int)l; return ESP_OK; }
int gpio_get_level(gpio_num_t p) { return p == GPIO_NUM_0 ? g_btn : 0; }
