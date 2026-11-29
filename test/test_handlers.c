/*
 * Host test of the real firmware file main/main.c (included below) against fake ESP-IDF calls:
 * boot sequence, channel hopping, neighbour-channel refinement, jam heuristic, BOOT button, LED patterns,
 * persistence throttle, NVS save/restore, every HTTP handler (JSON must parse), query handling.
 * Optional argv[1] = directory where the JSON the handlers produced is written (used by the dashboard test).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include "host_stubs.h"

static long long g_set_time = 0;
static int fake_settimeofday(const struct timeval *tv, const void *tz) { (void)tz; g_set_time = tv->tv_sec; return 0; }
#define settimeofday fake_settimeofday
#include "../main/main.c"
const char index_html_start[] asm("_binary_index_html_start") = "<!doctype html><title>stub</title>";

static int g_fail = 0, g_checks = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_fail++; printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

static const uint8_t AP1[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
static const uint8_t AP2[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x61};
static const uint8_t AP3[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x62};
static const uint8_t AP4[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x63};
static const uint8_t BC[6]  = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void advance_ms(uint32_t ms) { g_now_us += (int64_t)ms * 1000; }

static void rx(const uint8_t *f, int len, int rssi, int ch)
{
    wifi_promiscuous_pkt_t *p = calloc(1, sizeof(*p) + (size_t)len);
    p->rx_ctrl.rssi = rssi;
    p->rx_ctrl.channel = (unsigned)ch;
    p->rx_ctrl.sig_len = (unsigned)len;
    memcpy(p->payload, f, (size_t)len);
    g_sniffer_cb(p, WIFI_PKT_MGMT);
    free(p);
}
static void hdr(uint8_t *b, uint8_t fc0, const uint8_t *a1, const uint8_t *a2, const uint8_t *a3, unsigned seq)
{
    memset(b, 0, 160);
    b[0] = fc0;
    memcpy(b + 4, a1, 6); memcpy(b + 10, a2, 6); memcpy(b + 16, a3, 6);
    const unsigned sc = (seq & 0xFFFu) << 4;
    b[22] = (uint8_t)(sc & 0xFF); b[23] = (uint8_t)(sc >> 8);
}
static void send_beacon(const uint8_t *ap, const uint8_t *ssid, int sl, int ds, int rssi, int rx_ch)
{
    uint8_t b[160];
    hdr(b, 0x80, BC, ap, ap, 100);
    int n = 36;
    if (sl >= 0) { b[n++] = 0; b[n++] = (uint8_t)sl; memcpy(b + n, ssid, (size_t)sl); n += sl; }
    if (ds) { b[n++] = 3; b[n++] = 1; b[n++] = (uint8_t)ds; }
    n += 4;
    rx(b, n, rssi, rx_ch);
}
static void send_deauth(const uint8_t *src, const uint8_t *bssid, int rssi, int ch, unsigned reason)
{
    uint8_t b[160];
    hdr(b, 0xC0, BC, src, bssid, 3000);
    b[24] = (uint8_t)(reason & 0xFF); b[25] = (uint8_t)(reason >> 8);
    rx(b, 30, rssi, ch);
}

/* ---- simulated radio environment, driven from vTaskDelay() --------------------------------- */
static struct { int attack, true_ch, rssi, beacons; } sim;
static unsigned sim_n;
static void sim_hook(uint32_t ms)
{
    for (uint32_t t = 0; t < ms; t += 10) {
        advance_ms(10);
        sim_n++;
        const int ch = g_tuned_ch;
        if (sim.beacons && sim_n % 10 == 0 && ch == 6) {
            send_beacon(AP1, (const uint8_t *)"HomeNet", 7, 6, -50, 6);
            send_beacon(AP2, (const uint8_t *)"Other", 5, 6, -60, 6);
        }
        if (sim.attack) {
            const int d = abs(ch - sim.true_ch);
            const unsigned period = d == 0 ? 1u : d == 1 ? 3u : d == 2 ? 6u : 0u;   /* neighbours hear fewer, weaker frames */
            if (period && sim_n % period == 0) send_deauth(AP1, AP1, sim.rssi - (d == 0 ? 0 : d == 1 ? 15 : 22), ch, 7);
        }
    }
}
static void run(hop_state_t *h, maint_state_t *m, int ms)
{
    for (int t = 0; t < ms; t += 50) {
        sim_hook(50);
        if (h) hop_step(h);
        if (m) maint_once(m);
    }
}
static void reset_state(void)
{
    memset(&sim, 0, sizeof(sim));
    sim_n = 0;
    det_init(&s_det, 1);
    s_mode = MODE_SCAN; s_req = REQ_NONE; s_cur_ch = 1; s_ap_ch = 1; s_seen_id = 0;
    s_force_persist = false; s_time_set = false;
    g_led = 0; g_btn = 1; g_ap_channel = 0; g_now_us = 10LL * 1000000; g_tuned_ch = 0; g_wifi_mode = WIFI_MODE_NULL;
    g_out_len = 0; g_out[0] = '\0';
    g_delay_hook = sim_hook;
}
static int count_edges(maint_state_t *m, int steps)
{
    int edges = 0, prev = g_led;
    for (int i = 0; i < steps; i++) { advance_ms(50); maint_once(m); if (g_led && !prev) edges++; prev = g_led; }
    if (getenv("EDGEDBG")) printf("   edges over %d steps = %d (t=%lld ms)\n", steps, edges, (long long)(g_now_us / 1000));
    return edges;
}

/* ------------------------------------------------------------------------------------------------ */
static void test_boot(void)
{
    g_delay_hook = NULL;
    nvs_flash_erase();
    g_now_us = 1000000;
    app_main();
    CHECK(g_tasks_created == 2 && g_promisc == 1 && g_sniffer_cb == sniffer_cb);
    CHECK(g_wifi_mode == WIFI_MODE_NULL && s_boot_no == 1 && !s_have_blob && s_mode == MODE_SCAN);
}

static void test_sniffer_channel_fallback(void)
{
    reset_state();
    s_cur_ch = 6;
    send_deauth(AP1, AP1, -60, 0, 7);                                  /* channel field 0 / 15: must not be dropped */
    CHECK(s_det.ch[6].total_dd == 1);
    s_mode = MODE_REPORT; s_ap_ch = 11;
    send_deauth(AP1, AP1, -60, 15, 7);
    CHECK(s_det.ch[11].total_dd == 1);
    s_mode = MODE_SCAN;
}

static void test_sweep(void)
{
    reset_state();
    hop_state_t h = { .ch = 1, .t0 = 0, .tuned = false };
    int seq[64], ns = 0, last = -1;
    for (int i = 0; i < 250; i++) {
        sim_hook(50); hop_step(&h);
        if (g_tuned_ch != last) { if (ns < 64) seq[ns++] = g_tuned_ch; last = g_tuned_ch; }
    }
    CHECK(ns >= 38 && ns <= 44);
    for (int i = 0; i < 13; i++) CHECK(seq[i] == i + 1);
    CHECK(seq[13] == 1);                                               /* wraps after channel 13 */
}

static void test_jam_through_hopping(void)
{
    reset_state();
    hop_state_t h = { .ch = 1, .t0 = 0, .tuned = false };
    sim.beacons = 1;
    run(&h, NULL, 20000);
    CHECK(s_det.ev_count == 0);
    det_status_t st; det_snapshot(&s_det, &st);
    CHECK(st.aps_known == 2);
    sim.beacons = 0;                                                   /* both routers go silent on channel 6 */
    run(&h, NULL, 25000);
    det_event_t e;
    CHECK(s_det.ev_count == 1 && det_get_event(&s_det, 0, &e) && e.type == DET_EV_JAM_SUSPECT && e.channel == 6);
}

static int attack_case(int start_ch, int true_ch, int rssi)
{
    reset_state();
    hop_state_t h = { .ch = (uint8_t)start_ch, .t0 = 0, .tuned = false };
    maint_state_t m; memset(&m, 0, sizeof(m));
    sim.beacons = 1;
    if (true_ch == 6) run(&h, &m, 8000);                               /* learn the routers first */
    sim.attack = 1; sim.true_ch = true_ch; sim.rssi = rssi;
    run(&h, &m, 12000);
    det_event_t e;
    const int ok = s_det.atk.active && s_det.atk.channel == true_ch && s_det.atk.refined &&
                   s_cur_ch == true_ch && g_tuned_ch == true_ch && s_det.ev_count == 1 &&
                   det_get_event(&s_det, 0, &e) && e.channel == true_ch && e.ongoing == 1 && e.frames > 50 &&
                   e.rssi_avg == rssi && e.rssi_min == rssi && e.rssi_max == rssi;
    if (!ok) printf("   attack_case(start %d, true %d): atk.channel=%d refined=%d ev_count=%d\n", start_ch, true_ch,
                    s_det.atk.channel, s_det.atk.refined, s_det.ev_count);
    return ok;
}

static void test_attack_refine_and_verdict(void)
{
    const int starts[] = { 1, 4, 5, 6, 7, 8, 12 };
    for (unsigned i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) CHECK(attack_case(starts[i], 6, -72));
    CHECK(attack_case(11, 13, -60));                                   /* band edge */
    CHECK(attack_case(2, 1, -60));
    CHECK(attack_case(1, 3, -55));

    /* verdict: forged frames (weaker than the real router), channel corrected, then the attack ends */
    reset_state();
    hop_state_t h = { .ch = 5, .t0 = 0, .tuned = false };
    maint_state_t m; memset(&m, 0, sizeof(m));
    sim.beacons = 1;
    run(&h, &m, 8000);
    sim.attack = 1; sim.true_ch = 6; sim.rssi = -72;
    run(&h, &m, 10000);
    det_event_t e;
    CHECK(det_get_event(&s_det, 0, &e) && e.channel == 6 && e.checked_frames > 0 && e.spoof_frames == e.checked_frames);
    CHECK(e.ap_rssi == -50 && e.reason == 7 && (e.flags & DET_FLAG_BROADCAST));
    sim.attack = 0;
    int changes = 0, last = g_tuned_ch;
    for (int i = 0; i < 120; i++) { sim_hook(50); hop_step(&h); maint_once(&m); if (g_tuned_ch != last) { changes++; last = g_tuned_ch; } }
    CHECK(!s_det.atk.active && det_get_event(&s_det, 0, &e) && e.ongoing == 0);
    CHECK(changes >= 10);                                              /* hopping resumed after the attack */
}

static int g_probe_dwells;
static void abort_hook(uint32_t ms)
{
    sim_hook(ms);
    if (++g_probe_dwells == 2) s_mode = MODE_REPORT;                    /* user pressed BOOT during the check */
}
static void test_refine_interrupted(void)
{
    reset_state();
    g_tuned_ch = 6; s_cur_ch = 6;
    sim.attack = 1; sim.true_ch = 6; sim.rssi = -60;
    for (int i = 0; i < 30; i++) sim_hook(10);                          /* attack heard on channel 6       */
    CHECK(s_det.atk.active && s_det.atk.channel == 6);
    s_det.atk.start_ms = (uint32_t)(g_now_us / 1000) - 2000;            /* pretend it has been running 2 s  */
    CHECK(det_needs_refine(&s_det, (uint32_t)(g_now_us / 1000)) == 6);
    g_probe_dwells = 0; g_delay_hook = abort_hook;
    const uint8_t r = refine_attack_channel(6);
    g_delay_hook = sim_hook;
    CHECK(r == 6 && g_probe_dwells == 2 && s_mode == MODE_REPORT);      /* stopped after the 2nd dwell       */
    CHECK(!s_det.atk.refined && s_det.atk.channel == 6);                /* nothing was changed               */
}

static void test_button_and_leds(void)
{
    reset_state();
    maint_state_t m; memset(&m, 0, sizeof(m));
    advance_ms(50); maint_once(&m);                                    /* settle: the first pulse is already running */
    CHECK(count_edges(&m, 80) == 2);                                   /* idle heartbeat: one pulse per 2 s */
    int on_samples = 0;
    for (int i = 0; i < 40; i++) { advance_ms(50); maint_once(&m); on_samples += g_led; }
    CHECK(on_samples >= 1 && on_samples <= 3);                         /* a short flash, 2 s window         */

    g_btn = 0; for (int i = 0; i < 2; i++) { advance_ms(50); maint_once(&m); }
    CHECK(s_mode == MODE_SCAN);                                        /* nothing before release           */
    g_btn = 1; advance_ms(50); maint_once(&m);
    CHECK(s_mode == MODE_REPORT && g_wifi_mode == WIFI_MODE_AP && g_ap_channel >= 1 && g_ap_channel <= 13 && g_promisc == 1);
    CHECK(count_edges(&m, 80) == 4);                                   /* report mode: slow even blink     */

    g_btn = 0; advance_ms(20); maint_once(&m); g_btn = 1; advance_ms(20); maint_once(&m);
    CHECK(s_mode == MODE_REPORT);                                      /* 20 ms glitch ignored             */

    g_btn = 0; for (int i = 0; i < 60; i++) { advance_ms(50); maint_once(&m); }   /* long hold: still one toggle */
    g_btn = 1; advance_ms(50); maint_once(&m);
    CHECK(s_mode == MODE_SCAN && g_wifi_mode == WIFI_MODE_NULL && g_promisc == 1);

    /* attack in progress: fast blinking, faster when stronger */
    for (int i = 0; i < 10; i++) send_deauth(AP1, AP1, -40, 6, 7);
    advance_ms(50); maint_once(&m);
    CHECK(s_det.atk.active);
    const int e_strong = count_edges(&m, 20);                          /* 1 s */
    det_init(&s_det, 1); advance_ms(5000); maint_once(&m);
    for (int i = 0; i < 10; i++) send_deauth(AP1, AP1, -90, 6, 7);
    for (int i = 0; i < 20; i++) { advance_ms(50); maint_once(&m); }   /* keep the attack alive without new frames: <3 s */
    const int e_weak = count_edges(&m, 20);
    CHECK(e_strong >= 3 && e_weak >= 1 && e_strong > e_weak);

    /* an event nobody looked at: double flash, cleared after the log was opened */
    reset_state(); memset(&m, 0, sizeof(m));
    for (int i = 0; i < 10; i++) send_deauth(AP1, AP1, -60, 6, 7);
    advance_ms(5000); maint_once(&m);
    CHECK(!s_det.atk.active && s_det.ev_count == 1);
    CHECK(count_edges(&m, 80) == 4);                                   /* 2 pulses of 2 flashes            */
    httpd_req_t req = { .query = NULL };
    CHECK(h_events(&req) == ESP_OK);
    advance_ms(50); maint_once(&m);
    CHECK(count_edges(&m, 80) == 2);                                   /* back to the plain heartbeat      */
}

static void test_persist_throttle_and_restore(void)
{
    reset_state();
    maint_state_t m; memset(&m, 0, sizeof(m));
    const int w0 = g_blob_writes;
    for (int i = 0; i < 10; i++) send_deauth(AP1, AP1, -60, 6, 7);
    advance_ms(50); maint_once(&m);
    CHECK(g_blob_writes == w0 + 1);                                    /* first save at once               */
    advance_ms(4000); maint_once(&m);                                  /* attack ends -> dirty             */
    advance_ms(30000); maint_once(&m);
    CHECK(g_blob_writes == w0 + 1);                                    /* < 60 s since the last save       */
    advance_ms(31000); maint_once(&m);
    CHECK(g_blob_writes == w0 + 2);
    advance_ms(120000); maint_once(&m);
    CHECK(g_blob_writes == w0 + 2);                                    /* nothing new: no more writes      */

    /* power cycle: the log comes back, ids continue, "ongoing" is cleared, boot counter rises */
    for (int i = 0; i < 10; i++) send_deauth(AP2, AP2, -60, 11, 7);    /* second attack, still running     */
    advance_ms(50); maint_once(&m);
    save_events();
    const uint16_t n = s_det.ev_count; const uint32_t next = s_det.next_id;
    det_event_t before, after;
    CHECK(n == 2 && det_get_event(&s_det, 0, &before));
    memset(&s_det, 0, sizeof(s_det)); memset(&s_blob, 0, sizeof(s_blob)); s_have_blob = false;
    load_state();
    det_init(&s_det, s_boot_no);
    if (s_have_blob) det_restore(&s_det, s_blob.ev, s_blob.head, s_blob.count, s_blob.next_id);
    CHECK(s_have_blob && s_boot_no == 2 && s_det.ev_count == n && s_det.next_id == next);
    CHECK(det_get_event(&s_det, 0, &after) && after.id == before.id && after.channel == 11 && after.frames == before.frames);
    CHECK(before.ongoing == 1 && after.ongoing == 0);
    CHECK(memcmp(after.src, before.src, 6) == 0 && after.rssi_avg == before.rssi_avg);
}

/* ---- HTTP handlers and the JSON they produce ------------------------------------------------- */
static void dump(const char *dir, const char *name)
{
    if (!dir) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(g_out, 1, g_out_len, f); fclose(f); }
}
static int has(const char *needle) { return strstr(g_out, needle) != NULL; }

static void test_handlers(const char *dir)
{
    reset_state();
    maint_state_t m; memset(&m, 0, sizeof(m));
    const uint8_t ssid1[] = "Home\"Net\\";
    const uint8_t ssid2[] = "<script>alert(1)</script>";
    const uint8_t ssid4[] = { 'A', 0x01, 'B' };
    for (int i = 0; i < 5; i++) {
        send_beacon(AP1, ssid1, (int)sizeof(ssid1) - 1, 6, -50, 6);
        send_beacon(AP2, ssid2, (int)sizeof(ssid2) - 1, 11, -70, 11);
        send_beacon(AP3, (const uint8_t *)"\0\0\0\0", 4, 1, -80, 1);
        send_beacon(AP4, ssid4, 3, 3, -85, 3);
        send_beacon(AP4, ssid4, 3, 3, -60, 2);                         /* leakage: ignored */
        advance_ms(100);
    }
    for (int i = 0; i < 12; i++) { send_deauth(AP1, AP1, -72, 6, 7); advance_ms(20); }
    advance_ms(100); maint_once(&m);
    advance_ms(4000); maint_once(&m);                                  /* attack 1 over */
    for (int i = 0; i < 12; i++) { send_deauth(AP2, AP2, -40, 11, 4); advance_ms(20); }
    advance_ms(100); maint_once(&m);                                   /* attack 2 running */

    httpd_req_t req = { .query = NULL };
    g_out_len = 0; CHECK(h_status(&req) == ESP_OK);
    CHECK(has("\"mode\":\"scan\"") && has("\"attack\":1") && has("\"atk_ch\":11") && has("\"events\":2") && has("\"aps\":4"));
    CHECK(has("\"atk_src\":\"10:20:30:40:50:61\"") && has("\"atk_rssi\":-40"));
    dump(dir, "status_attack.json");

    g_out_len = 0; CHECK(h_events(&req) == ESP_OK);
    CHECK(g_out[0] == '[' && g_out[g_out_len - 1] == ']');
    CHECK(has("\"ch\":6") && has("\"ch\":11") && has("\"on\":1") && has("\"on\":0") && has("\"src\":\"10:20:30:40:50:60\""));
    dump(dir, "events.json");

    g_out_len = 0; CHECK(h_aps(&req) == ESP_OK);
    CHECK(has("Home\\\"Net\\\\") && has("<script>alert(1)</script>") && has("\\u0001") && has("\"ssid\":\"\""));
    CHECK(has("\"ch\":3") && !has("\"ch\":2,"));                       /* AP4 only on its own channel      */
    dump(dir, "aps.json");

    /* query handling */
    httpd_req_t t1 = { .query = "t=1800000000" };
    g_out_len = 0; CHECK(h_time(&t1) == ESP_OK); CHECK(g_set_time == 1800000000LL && s_time_set && has("\"ok\":1"));
    g_set_time = 0; s_time_set = false;
    httpd_req_t t2 = { .query = "t=5" };       h_time(&t2);
    httpd_req_t t3 = { .query = "t=abc&x=1" }; h_time(&t3);
    httpd_req_t t4 = { .query = NULL };        h_time(&t4);
    CHECK(g_set_time == 0 && !s_time_set);

    httpd_req_t c1 = { .query = "c=9" };
    g_out_len = 0; CHECK(h_channel(&c1) == ESP_OK); CHECK(g_ap_channel == 0);   /* scan mode: ignored */
    advance_ms(50); s_req = REQ_REPORT; maint_once(&m);
    CHECK(s_mode == MODE_REPORT && g_ap_channel == 11);                /* started on the attacked channel   */
    CHECK(g_uri_count == 8);
    const char *want[] = { "/", "/api/status", "/api/events", "/api/aps", "/api/time", "/api/channel", "/api/resume", "/api/clear" };
    for (unsigned i = 0; i < 8; i++) { int found = 0; for (int j = 0; j < g_uri_count; j++) if (!strcmp(g_uris[j], want[i])) found++; CHECK(found == 1); }
    h_channel(&c1);                                CHECK(g_ap_channel == 9 && s_ap_ch == 9);
    httpd_req_t c2 = { .query = "c=99" };          h_channel(&c2); CHECK(g_ap_channel == 9);
    httpd_req_t c3 = { .query = "c=0" };           h_channel(&c3); CHECK(g_ap_channel == 9);
    httpd_req_t c4 = { .query = "c=abc" };         h_channel(&c4); CHECK(g_ap_channel == 9);
    httpd_req_t c5 = { .query = "c=13&junk=1" };   h_channel(&c5); CHECK(g_ap_channel == 13);
    g_out_len = 0; h_status(&req);
    CHECK(has("\"mode\":\"report\"") && has("\"ch\":13"));
    dump(dir, "status_report.json");

    g_out_len = 0; CHECK(h_index(&req) == ESP_OK && has("<title>stub</title>"));
    CHECK(h_resume(&req) == ESP_OK && s_req == REQ_SCAN);
    advance_ms(50); maint_once(&m);
    CHECK(s_mode == MODE_SCAN && s_seen_id == s_det.next_id);          /* leaving report mode = log was seen */

    g_out_len = 0; CHECK(h_clear(&req) == ESP_OK);
    CHECK(s_det.ev_count == 0 && s_force_persist && s_seen_id == s_det.next_id);
    g_out_len = 0; h_events(&req); CHECK(!strcmp(g_out, "[]"));
    g_out_len = 0; h_status(&req); CHECK(has("\"events\":0") && has("\"attack\":0"));
    dump(dir, "status_idle.json");
    g_out_len = 0; CHECK(h_aps(&req) == ESP_OK && g_out[0] == '[');     /* APs survive a log clear */
}

static void test_report_channel_clamp(void)
{
    reset_state();
    maint_state_t m; memset(&m, 0, sizeof(m));
    s_cur_ch = 0;
    s_req = REQ_REPORT; maint_once(&m);
    CHECK(s_mode == MODE_REPORT && g_ap_channel == 1);                 /* never an invalid AP channel */
    s_req = REQ_SCAN; maint_once(&m);
    s_req = REQ_SCAN; maint_once(&m);                                  /* a second scan request while scanning: no-op */
    CHECK(s_mode == MODE_SCAN);
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : NULL;
    test_boot();
    test_sniffer_channel_fallback();
    test_sweep();
    test_jam_through_hopping();
    test_attack_refine_and_verdict();
    test_refine_interrupted();
    test_button_and_leds();
    test_persist_throttle_and_restore();
    test_handlers(dir);
    test_report_channel_clamp();
    printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
