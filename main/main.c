/*
 * ESP32 Deauth / WiFi-jam detector  (DevKit V1, no extra hardware)
 *
 * SCAN mode  : promiscuous mode, hops channels 1..13, holds on a channel
 *              while deauth/disassoc frames are arriving. LED = status.
 * REPORT mode: BOOT button (GPIO0). Hopping stops, SoftAP "DeauthDetector"
 *              + dashboard at http://192.168.4.1 . Detection keeps running
 *              on the AP's channel, so the dashboard doubles as a live
 *              signal-strength meter for walking towards the source.
 * All detection logic lives in detector.c (unit tested on a PC).
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "driver/gpio.h"
#include "detector.h"

#define TAG        "deauthdet"
#define PIN_LED    GPIO_NUM_2
#define PIN_BOOT   GPIO_NUM_0
#define DWELL_MS   250
#define AP_SSID    "DeauthDetector"
#define AP_PASS    "detector123"
#define NVS_NS     "detector"
#define BLOB_MAGIC 0x44455433u            /* change if det_event_t layout changes */
#define PERSIST_MIN_MS 60000u

typedef enum { MODE_SCAN = 0, MODE_REPORT = 1, MODE_BUSY = 2 } run_mode_t;
enum { REQ_NONE = 0, REQ_REPORT = 1, REQ_SCAN = 2 };

typedef struct {
    uint32_t    magic;
    uint16_t    head;
    uint16_t    count;
    uint32_t    next_id;
    det_event_t ev[DET_MAX_EVENTS];
} ev_blob_t;

extern const char index_html_start[] asm("_binary_index_html_start");

static volatile run_mode_t s_mode = MODE_SCAN;
static volatile int        s_req = REQ_NONE;
static volatile uint8_t    s_cur_ch = 1;
static volatile uint8_t    s_ap_ch = 1;
static volatile bool       s_time_set = false;
static volatile bool       s_force_persist = false;
static volatile uint32_t   s_seen_id = 0;          /* newest event id the user has looked at */
static detector_t          s_det;
static portMUX_TYPE        s_mux = portMUX_INITIALIZER_UNLOCKED;
static httpd_handle_t      s_httpd = NULL;
static uint32_t            s_boot_no = 0;
static ev_blob_t           s_blob;
static bool                s_have_blob = false;

static inline uint32_t ms_now(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

/* ------------------------------------------------------------------------ */
/* NVS persistence                                                          */
/* ------------------------------------------------------------------------ */
static void load_state(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    uint32_t boot = 0;
    nvs_get_u32(h, "boot", &boot);
    boot++;
    nvs_set_u32(h, "boot", boot);
    nvs_commit(h);
    s_boot_no = boot;
    size_t sz = sizeof(s_blob);
    if (nvs_get_blob(h, "ev", &s_blob, &sz) == ESP_OK && sz == sizeof(s_blob) &&
        s_blob.magic == BLOB_MAGIC) {
        s_have_blob = true;
    }
    nvs_close(h);
}

static void save_events(void)
{
    portENTER_CRITICAL(&s_mux);
    s_blob.magic   = BLOB_MAGIC;
    s_blob.head    = s_det.ev_head;
    s_blob.count   = s_det.ev_count;
    s_blob.next_id = s_det.next_id;
    memcpy(s_blob.ev, s_det.events, sizeof(s_blob.ev));
    portEXIT_CRITICAL(&s_mux);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "ev", &s_blob, sizeof(s_blob));
        nvs_commit(h);
        nvs_close(h);
    }
}

/* ------------------------------------------------------------------------ */
/* Sniffer callback (runs in the WiFi task: keep it short)                  */
/* ------------------------------------------------------------------------ */
static void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT) return;
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const int len = (int)pkt->rx_ctrl.sig_len;
    const uint8_t ch = (uint8_t)pkt->rx_ctrl.channel;
    const int8_t rssi = (int8_t)pkt->rx_ctrl.rssi;
    const uint32_t now = ms_now();
    portENTER_CRITICAL(&s_mux);
    det_on_frame(&s_det, pkt->payload, len, rssi, ch, now);
    portEXIT_CRITICAL(&s_mux);
}

static void sniffer_start(void)
{
    wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filt));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(&sniffer_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
}

/* ------------------------------------------------------------------------ */
/* Mode switching (only ever called from maint_task)                        */
/* ------------------------------------------------------------------------ */
static void ap_config_apply(uint8_t ch)
{
    wifi_config_t ap;
    memset(&ap, 0, sizeof(ap));
    memcpy(ap.ap.ssid, AP_SSID, strlen(AP_SSID));
    ap.ap.ssid_len = (uint8_t)strlen(AP_SSID);
    memcpy(ap.ap.password, AP_PASS, strlen(AP_PASS));
    ap.ap.channel = ch;
    ap.ap.max_connection = 4;
    ap.ap.authmode = WIFI_AUTH_WPA2_PSK;
    esp_wifi_set_config(WIFI_IF_AP, &ap);
    s_ap_ch = ch;
}

static esp_err_t h_index(httpd_req_t *req);
static esp_err_t h_status(httpd_req_t *req);
static esp_err_t h_events(httpd_req_t *req);
static esp_err_t h_aps(httpd_req_t *req);
static esp_err_t h_time(httpd_req_t *req);
static esp_err_t h_channel(httpd_req_t *req);
static esp_err_t h_resume(httpd_req_t *req);
static esp_err_t h_clear(httpd_req_t *req);

static void start_httpd(void)
{
    if (s_httpd) return;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 6144;
    cfg.max_uri_handlers = 10;
    cfg.lru_purge_enable = true;
    if (httpd_start(&s_httpd, &cfg) != ESP_OK) { s_httpd = NULL; return; }
    const httpd_uri_t uris[] = {
        { .uri = "/",            .method = HTTP_GET, .handler = h_index,   .user_ctx = NULL },
        { .uri = "/api/status",  .method = HTTP_GET, .handler = h_status,  .user_ctx = NULL },
        { .uri = "/api/events",  .method = HTTP_GET, .handler = h_events,  .user_ctx = NULL },
        { .uri = "/api/aps",     .method = HTTP_GET, .handler = h_aps,     .user_ctx = NULL },
        { .uri = "/api/time",    .method = HTTP_GET, .handler = h_time,    .user_ctx = NULL },
        { .uri = "/api/channel", .method = HTTP_GET, .handler = h_channel, .user_ctx = NULL },
        { .uri = "/api/resume",  .method = HTTP_GET, .handler = h_resume,  .user_ctx = NULL },
        { .uri = "/api/clear",   .method = HTTP_GET, .handler = h_clear,   .user_ctx = NULL },
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) httpd_register_uri_handler(s_httpd, &uris[i]);
}

static void enter_report(void)
{
    uint8_t ch;
    portENTER_CRITICAL(&s_mux);
    ch = det_hint_channel(&s_det, s_cur_ch);
    portEXIT_CRITICAL(&s_mux);
    if (ch < 1 || ch > 13) ch = 1;
    s_mode = MODE_BUSY;
    vTaskDelay(pdMS_TO_TICKS(100));
    esp_wifi_set_mode(WIFI_MODE_AP);
    ap_config_apply(ch);
    esp_wifi_set_promiscuous(true);
    start_httpd();
    s_mode = MODE_REPORT;
    ESP_LOGI(TAG, "REPORT mode: SSID %s, channel %u, http://192.168.4.1", AP_SSID, (unsigned)ch);
}

static void enter_scan(void)
{
    portENTER_CRITICAL(&s_mux);
    s_seen_id = s_det.next_id;
    portEXIT_CRITICAL(&s_mux);
    s_mode = MODE_BUSY;
    vTaskDelay(pdMS_TO_TICKS(100));
    esp_wifi_set_mode(WIFI_MODE_NULL);
    esp_wifi_set_promiscuous(true);
    s_mode = MODE_SCAN;
    ESP_LOGI(TAG, "SCAN mode: hopping channels 1-13");
}

/* ------------------------------------------------------------------------ */
/* Tasks                                                                    */
/* ------------------------------------------------------------------------ */
static void hop_task(void *arg)
{
    (void)arg;
    uint8_t ch = 1;
    for (;;) {
        if (s_mode != MODE_SCAN) { vTaskDelay(pdMS_TO_TICKS(100)); continue; }
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
        s_cur_ch = ch;
        const uint32_t t0 = ms_now();
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(50));
            if (s_mode != MODE_SCAN) break;
            const uint32_t now = ms_now();
            portENTER_CRITICAL(&s_mux);
            const bool held = det_wants_hold(&s_det, ch, now);
            portEXIT_CRITICAL(&s_mux);
            if (!held && (uint32_t)(now - t0) >= DWELL_MS) break;
        }
        if (s_mode != MODE_SCAN) continue;
        if (++ch > 13) {
            ch = 1;
            const uint32_t now = ms_now();
            portENTER_CRITICAL(&s_mux);
            det_sweep_end(&s_det, now);
            portEXIT_CRITICAL(&s_mux);
        }
    }
}

static int led_level(const det_status_t *st, uint32_t now, bool unseen)
{
    uint32_t period, on;
    if (st->attack_active) {
        /* Geiger style: stronger attack signal = faster blinking (hunting aid) */
        int r = st->atk_rssi_valid ? st->atk_rssi : -90;
        if (r > -30) r = -30;
        if (r < -95) r = -95;
        period = 100u + (uint32_t)(((-30 - r) * 900) / 65);
        on = period / 2u;
    } else if (s_mode == MODE_REPORT) {
        period = 1000u; on = 500u;                 /* slow even blink = report mode */
    } else if (unseen) {
        const uint32_t t = now % 2000u;            /* double flash = something happened while nobody watched */
        return (t < 60u) || (t >= 220u && t < 280u);
    } else {
        period = 2000u; on = 60u;                  /* short heartbeat = scanning    */
    }
    return (now % period) < on;
}

static void maint_task(void *arg)
{
    (void)arg;
    uint32_t last_persist = 0;
    bool persist_pending = false;
    bool prev_active = false;
    bool btn_down = false;
    uint32_t btn_since = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(50));
        const uint32_t now = ms_now();
        const time_t tt = time(NULL);
        const uint32_t epoch = (tt > 1700000000) ? (uint32_t)tt : 0u;

        det_status_t st;
        portENTER_CRITICAL(&s_mux);
        det_tick(&s_det, now, epoch);
        if (det_take_dirty(&s_det)) persist_pending = true;
        det_snapshot(&s_det, &st);
        portEXIT_CRITICAL(&s_mux);

        if (st.attack_active != prev_active) {
            prev_active = st.attack_active;
            if (prev_active) ESP_LOGW(TAG, "ATTACK started on channel %u", (unsigned)st.atk_channel);
            else ESP_LOGI(TAG, "attack ended");
        }

        /* BOOT button: short press toggles SCAN <-> REPORT */
        const bool pressed = gpio_get_level(PIN_BOOT) == 0;
        if (pressed && !btn_down) { btn_down = true; btn_since = now; }
        if (!pressed && btn_down) {
            btn_down = false;
            if ((uint32_t)(now - btn_since) >= 40u && s_req == REQ_NONE)
                s_req = (s_mode == MODE_REPORT) ? REQ_SCAN : REQ_REPORT;
        }

        const int req = s_req;
        if (req != REQ_NONE) {
            s_req = REQ_NONE;
            if (req == REQ_REPORT && s_mode == MODE_SCAN) enter_report();
            else if (req == REQ_SCAN && s_mode == MODE_REPORT) enter_scan();
        }

        const bool unseen = st.last_event_id > s_seen_id;
        gpio_set_level(PIN_LED, led_level(&st, now, unseen));

        if (s_force_persist) { s_force_persist = false; persist_pending = true; last_persist = 0; }
        if (persist_pending && (last_persist == 0 || (uint32_t)(now - last_persist) >= PERSIST_MIN_MS)) {
            save_events();
            persist_pending = false;
            last_persist = now ? now : 1u;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* HTTP handlers                                                            */
/* ------------------------------------------------------------------------ */
static void mac_str(char *out, const uint8_t *m)
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static bool query_get(httpd_req_t *req, const char *key, char *val, size_t n)
{
    char q[96];
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK) return false;
    return httpd_query_key_value(q, key, val, n) == ESP_OK;
}

static esp_err_t send_ok(httpd_req_t *req)
{
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":1}");
}

static esp_err_t h_index(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, index_html_start, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t h_status(httpd_req_t *req)
{
    det_status_t st;
    portENTER_CRITICAL(&s_mux);
    det_snapshot(&s_det, &st);
    portEXIT_CRITICAL(&s_mux);
    char src[18];
    mac_str(src, st.atk_src);
    char buf[640];
    const int n = snprintf(buf, sizeof(buf),
        "{\"mode\":\"%s\",\"ch\":%u,\"uptime_s\":%u,\"boot\":%u,\"time_set\":%d,"
        "\"attack\":%d,\"atk_ch\":%u,\"atk_frames\":%u,\"atk_ms\":%u,"
        "\"atk_rssi\":%d,\"atk_rssi_valid\":%d,\"atk_spoof\":%u,\"atk_checked\":%u,"
        "\"atk_src\":\"%s\",\"deauth\":%u,\"disassoc\":%u,\"protected\":%u,"
        "\"events\":%u,\"aps\":%u}",
        s_mode == MODE_REPORT ? "report" : "scan",
        (unsigned)(s_mode == MODE_REPORT ? s_ap_ch : s_cur_ch),
        (unsigned)(ms_now() / 1000u), (unsigned)s_boot_no, s_time_set ? 1 : 0,
        st.attack_active, (unsigned)st.atk_channel, (unsigned)st.atk_frames,
        (unsigned)st.atk_duration_ms, st.atk_rssi, st.atk_rssi_valid,
        (unsigned)st.atk_spoof, (unsigned)st.atk_checked, src,
        (unsigned)st.total_deauth, (unsigned)st.total_disassoc, (unsigned)st.total_protected,
        (unsigned)st.ev_count, (unsigned)st.aps_known);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1);
}

static esp_err_t h_events(httpd_req_t *req)
{
    portENTER_CRITICAL(&s_mux);
    s_seen_id = s_det.next_id;
    portEXIT_CRITICAL(&s_mux);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_send_chunk(req, "[", 1);
    for (int i = 0;; i++) {
        det_event_t e;
        portENTER_CRITICAL(&s_mux);
        const bool ok = det_get_event(&s_det, i, &e);
        portEXIT_CRITICAL(&s_mux);
        if (!ok) break;
        char mac[18];
        mac_str(mac, e.src);
        char b[384];
        const int n = snprintf(b, sizeof(b),
            "%s{\"id\":%u,\"t\":%u,\"up\":%u,\"boot\":%u,\"type\":%u,\"ch\":%u,"
            "\"dur\":%u,\"frames\":%u,\"spoof\":%u,\"checked\":%u,\"reason\":%u,"
            "\"src\":\"%s\",\"rmin\":%d,\"ravg\":%d,\"rmax\":%d,\"ap\":%d,"
            "\"on\":%u,\"flags\":%u}",
            i ? "," : "", (unsigned)e.id, (unsigned)e.t_epoch, (unsigned)e.uptime_s,
            (unsigned)e.boot, (unsigned)e.type, (unsigned)e.channel, (unsigned)e.duration_ms,
            (unsigned)e.frames, (unsigned)e.spoof_frames, (unsigned)e.checked_frames,
            (unsigned)e.reason, mac, (int)e.rssi_min, (int)e.rssi_avg, (int)e.rssi_max,
            (int)e.ap_rssi, (unsigned)e.ongoing, (unsigned)e.flags);
        if (n <= 0) break;
        httpd_resp_send_chunk(req, b, n < (int)sizeof(b) ? n : (int)sizeof(b) - 1);
    }
    httpd_resp_send_chunk(req, "]", 1);
    return httpd_resp_send_chunk(req, NULL, 0);
}

static void json_escape(char *out, size_t cap, const char *in)
{
    size_t n = 0;
    for (; *in && n + 7 < cap; in++) {
        const unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[n++] = '\\'; out[n++] = (char)c; }
        else if (c < 0x20 || c == 0x7f) { n += (size_t)snprintf(out + n, cap - n, "\\u%04x", (unsigned)c); }
        else out[n++] = (char)c;
    }
    out[n] = '\0';
}

static esp_err_t h_aps(httpd_req_t *req)
{
    const uint32_t now = ms_now();
    httpd_resp_set_type(req, "application/json");
    httpd_resp_send_chunk(req, "[", 1);
    int sent = 0;
    for (int slot = 0; slot < DET_MAX_APS; slot++) {
        det_ap_info_t a;
        portENTER_CRITICAL(&s_mux);
        const bool ok = det_get_ap_slot(&s_det, slot, now, &a);
        portEXIT_CRITICAL(&s_mux);
        if (!ok) continue;
        char mac[18];
        mac_str(mac, a.bssid);
        char esc[208];
        json_escape(esc, sizeof(esc), a.ssid);
        char b[384];
        const int n = snprintf(b, sizeof(b),
            "%s{\"bssid\":\"%s\",\"ssid\":\"%s\",\"ch\":%u,\"rssi\":%d,\"age\":%u}",
            sent ? "," : "", mac, esc, (unsigned)a.ch, (int)a.rssi, (unsigned)a.age_s);
        if (n <= 0) continue;
        httpd_resp_send_chunk(req, b, n < (int)sizeof(b) ? n : (int)sizeof(b) - 1);
        sent++;
    }
    httpd_resp_send_chunk(req, "]", 1);
    return httpd_resp_send_chunk(req, NULL, 0);
}

static esp_err_t h_time(httpd_req_t *req)
{
    char v[24];
    if (query_get(req, "t", v, sizeof(v))) {
        const long long t = atoll(v);
        if (t > 1700000000LL) {
            struct timeval tv = { .tv_sec = (time_t)t, .tv_usec = 0 };
            settimeofday(&tv, NULL);
            s_time_set = true;
        }
    }
    return send_ok(req);
}

static esp_err_t h_channel(httpd_req_t *req)
{
    char v[8];
    if (s_mode == MODE_REPORT && query_get(req, "c", v, sizeof(v))) {
        const int c = atoi(v);
        if (c >= 1 && c <= 13) ap_config_apply((uint8_t)c);
    }
    return send_ok(req);
}

static esp_err_t h_resume(httpd_req_t *req)
{
    s_req = REQ_SCAN;
    return send_ok(req);
}

static esp_err_t h_clear(httpd_req_t *req)
{
    portENTER_CRITICAL(&s_mux);
    det_clear_events(&s_det);
    s_seen_id = s_det.next_id;
    portEXIT_CRITICAL(&s_mux);
    s_force_persist = true;
    return send_ok(req);
}

/* ------------------------------------------------------------------------ */
void app_main(void)
{
    esp_err_t r = nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        r = nvs_flash_init();
    }
    ESP_ERROR_CHECK(r);
    load_state();
    det_init(&s_det, s_boot_no);
    if (s_have_blob) det_restore(&s_det, s_blob.ev, s_blob.head, s_blob.count, s_blob.next_id);

    gpio_reset_pin(PIN_LED);
    gpio_set_direction(PIN_LED, GPIO_MODE_OUTPUT);
    gpio_reset_pin(PIN_BOOT);
    gpio_set_direction(PIN_BOOT, GPIO_MODE_INPUT);
    gpio_set_pull_mode(PIN_BOOT, GPIO_PULLUP_ONLY);

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    wifi_country_t country = { .cc = "CN", .schan = 1, .nchan = 13,
                               .max_tx_power = 20, .policy = WIFI_COUNTRY_POLICY_MANUAL };
    ESP_ERROR_CHECK(esp_wifi_set_country(&country));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    ESP_ERROR_CHECK(esp_wifi_start());
    sniffer_start();

    ESP_LOGI(TAG, "Deauth detector v1.1.0 boot #%u. BOOT button = report mode.", (unsigned)s_boot_no);
    xTaskCreate(hop_task, "hop", 3072, NULL, 5, NULL);
    xTaskCreate(maint_task, "maint", 5120, NULL, 4, NULL);
}
