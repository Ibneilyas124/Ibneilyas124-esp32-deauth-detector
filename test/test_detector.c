/* Host unit tests for main/detector.c  (run by GitHub Actions before the firmware build) */
#include <stdio.h>
#include <string.h>
#include "detector.h"

static int g_fail = 0, g_checks = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_fail++; \
    printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

static const uint8_t AP1[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
static const uint8_t AP2[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x61};
static const uint8_t AP3[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x62};
static const uint8_t CLI[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
static const uint8_t BC[6]  = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static int mk(uint8_t *b, uint8_t fc0, uint8_t fc1, const uint8_t *a1, const uint8_t *a2,
              const uint8_t *a3, unsigned seq, unsigned reason)
{
    memset(b, 0, 64);
    b[0] = fc0; b[1] = fc1;
    memcpy(b + 4, a1, 6); memcpy(b + 10, a2, 6); memcpy(b + 16, a3, 6);
    unsigned sc = (seq & 0xFFFu) << 4;
    b[22] = (uint8_t)(sc & 0xFF); b[23] = (uint8_t)(sc >> 8);
    b[24] = (uint8_t)(reason & 0xFF); b[25] = (uint8_t)(reason >> 8);
    return 26;
}
static int deauth(detector_t *d, const uint8_t *src, const uint8_t *bssid, const uint8_t *dst,
                  int8_t rssi, uint8_t ch, uint32_t t, unsigned seq, unsigned reason)
{
    uint8_t f[64]; int n = mk(f, 0xC0, 0x00, dst, src, bssid, seq, reason);
    return det_on_frame(d, f, n, rssi, ch, t);
}
static int disassoc(detector_t *d, const uint8_t *src, const uint8_t *bssid, const uint8_t *dst,
                    int8_t rssi, uint8_t ch, uint32_t t)
{
    uint8_t f[64]; int n = mk(f, 0xA0, 0x00, dst, src, bssid, 1, 8);
    return det_on_frame(d, f, n, rssi, ch, t);
}
static void beacon(detector_t *d, const uint8_t *ap, int8_t rssi, uint8_t ch, uint32_t t, unsigned seq)
{
    uint8_t f[64]; int n = mk(f, 0x80, 0x00, BC, ap, ap, seq, 0);
    det_on_frame(d, f, n, rssi, ch, t);
}
static void baseline(detector_t *d, const uint8_t *ap, int8_t rssi, uint8_t ch)
{
    for (int i = 0; i < 5; i++) beacon(d, ap, rssi, ch, 100u + (uint32_t)i * 100u, 100u + (unsigned)i);
}

static void test_frame_types(void)
{
    detector_t d; det_init(&d, 1);
    CHECK(deauth(&d, AP1, AP1, BC, -60, 6, 1000, 1, 7) == 1);      /* 0xC0 deauth   */
    CHECK(disassoc(&d, AP1, AP1, BC, -60, 6, 1001) == 1);          /* 0xA0 disassoc */
    CHECK(d.total_deauth == 1 && d.total_disassoc == 1);
    uint8_t f[64]; int n;
    const uint8_t other[] = {0xB0, 0xD0, 0x40, 0x50, 0x00, 0x20}; /* auth, action, probe req/resp, assoc req */
    for (unsigned i = 0; i < sizeof(other); i++) {
        n = mk(f, other[i], 0, BC, AP1, AP1, 1, 1);
        CHECK(det_on_frame(&d, f, n, -60, 6, 1002) == 0);
    }
    n = mk(f, 0x08, 0, BC, AP1, AP1, 1, 1);                        /* data frame    */
    CHECK(det_on_frame(&d, f, n, -60, 6, 1003) == 0);
    n = mk(f, 0xC1, 0, BC, AP1, AP1, 1, 1);                        /* bad version   */
    CHECK(det_on_frame(&d, f, n, -60, 6, 1004) == 0);
    n = mk(f, 0xC0, 0, BC, AP1, AP1, 1, 1);
    CHECK(det_on_frame(&d, f, 25, -60, 6, 1005) == 0);             /* too short     */
    CHECK(det_on_frame(&d, f, n, -60, 0, 1006) == 0);              /* bad channel   */
    CHECK(det_on_frame(&d, f, n, -60, 14, 1007) == 0);
    CHECK(d.total_deauth == 1 && d.total_disassoc == 1);
}

static void test_protected(void)
{
    detector_t d; det_init(&d, 1);
    uint8_t f[64]; int n = mk(f, 0xC0, 0x40, BC, AP1, AP1, 1, 7);  /* Protected bit */
    for (int i = 0; i < 20; i++) CHECK(det_on_frame(&d, f, n, -50, 6, 1000u + (uint32_t)i * 10u) == 0);
    CHECK(d.total_protected == 20 && d.total_deauth == 0 && !d.atk.active && d.ev_count == 0);
}

static void test_flood_and_end(void)
{
    detector_t d; det_init(&d, 7);
    for (int i = 0; i < 7; i++) deauth(&d, AP1, AP1, BC, -55, 6, 1000u + (uint32_t)i * 50u, 5, 7);
    CHECK(!d.atk.active && d.ev_count == 0);                       /* 7 frames: below threshold */
    deauth(&d, AP1, AP1, BC, -55, 6, 1350, 5, 7);                  /* 8th frame in window       */
    CHECK(d.atk.active && d.atk.channel == 6 && d.ev_count == 1);
    for (int i = 0; i < 2; i++) deauth(&d, AP1, AP1, BC, -55, 6, 1400u + (uint32_t)i * 50u, 5, 7);
    det_event_t e; CHECK(det_get_event(&d, 0, &e));
    CHECK(e.type == DET_EV_DEAUTH && e.channel == 6 && e.frames == 10 && e.ongoing == 1);
    CHECK(e.reason == 7 && (e.flags & DET_FLAG_BROADCAST) && memcmp(e.src, AP1, 6) == 0);
    CHECK(e.rssi_avg == -55 && e.rssi_min == -55 && e.rssi_max == -55 && e.boot == 7);
    det_tick(&d, 2000, 0);
    CHECK(d.atk.active);                                           /* only 0.5 s quiet */
    det_tick(&d, 1450u + DET_END_QUIET_MS + 10u, 0);
    CHECK(!d.atk.active);
    CHECK(det_get_event(&d, 0, &e) && e.ongoing == 0 && e.duration_ms == 450);
    CHECK(det_take_dirty(&d) == 1 && det_take_dirty(&d) == 0);
}

static void test_trickle_and_hold(void)
{
    detector_t d; det_init(&d, 1);
    for (int i = 0; i < 10; i++) deauth(&d, AP1, AP1, CLI, -60, 6, 1000u + (uint32_t)i * 2000u, 1, 1);
    CHECK(!d.atk.active && d.ev_count == 0);                       /* slow kicks are normal */
    detector_t h; det_init(&h, 1);
    deauth(&h, AP1, AP1, BC, -60, 6, 1000, 1, 1);
    CHECK(!det_wants_hold(&h, 6, 1010));                           /* 1 frame: no hold      */
    deauth(&h, AP1, AP1, BC, -60, 6, 1100, 1, 1);
    CHECK(det_wants_hold(&h, 6, 1200));
    CHECK(!det_wants_hold(&h, 5, 1200));
    CHECK(!det_wants_hold(&h, 6, 3000));                           /* quiet again           */
    CHECK(!det_wants_hold(&h, 0, 1200) && !det_wants_hold(&h, 14, 1200));
}

static int flood(detector_t *d, const uint8_t *src, const uint8_t *bssid, int8_t rssi,
                 unsigned seq, int n, uint32_t t0)
{
    int c = 0;
    for (int i = 0; i < n; i++) c += deauth(d, src, bssid, BC, rssi, 6, t0 + (uint32_t)i * 20u, seq, 7);
    return c;
}

static void test_spoof_fingerprint(void)
{
    detector_t d; det_init(&d, 1);                                 /* far attacker, forged AP MAC */
    baseline(&d, AP1, -50, 6);
    flood(&d, AP1, AP1, -80, 3000, 12, 600);
    det_event_t e; CHECK(det_get_event(&d, 0, &e));
    CHECK(e.checked_frames > 0 && e.spoof_frames == e.checked_frames);
    CHECK(e.ap_rssi == -50 && e.rssi_avg == -80);

    detector_t l; det_init(&l, 1);                                 /* looks like the real AP      */
    baseline(&l, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&l, AP1, AP1, BC, -52, 6, 600u + (uint32_t)i * 20u, 105u + (unsigned)i, 7);
    CHECK(det_get_event(&l, 0, &e));
    CHECK(e.checked_frames > 0 && e.spoof_frames == 0);

    detector_t s1; det_init(&s1, 1);                               /* moderate gap + odd seq      */
    baseline(&s1, AP1, -50, 6);
    flood(&s1, AP1, AP1, -60, 3000, 12, 600);
    CHECK(det_get_event(&s1, 0, &e) && e.checked_frames > 0 && e.spoof_frames == e.checked_frames);
    detector_t s2; det_init(&s2, 1);                               /* moderate gap + normal seq   */
    baseline(&s2, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&s2, AP1, AP1, BC, -60, 6, 600u + (uint32_t)i * 20u, 106u + (unsigned)i, 7);
    CHECK(det_get_event(&s2, 0, &e) && e.checked_frames > 0 && e.spoof_frames == 0);

    detector_t s3; det_init(&s3, 1);                               /* RSSI alone: far, normal seq */
    baseline(&s3, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&s3, AP1, AP1, BC, -80, 6, 600u + (uint32_t)i * 20u, 106u + (unsigned)i, 7);
    CHECK(det_get_event(&s3, 0, &e) && e.checked_frames > 0 && e.spoof_frames == e.checked_frames);
    detector_t s4; det_init(&s4, 1);                               /* gap 11 dB + normal seq: ok  */
    baseline(&s4, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&s4, AP1, AP1, BC, -61, 6, 600u + (uint32_t)i * 20u, 106u + (unsigned)i, 7);
    CHECK(det_get_event(&s4, 0, &e) && e.checked_frames > 0 && e.spoof_frames == 0);

    detector_t c; det_init(&c, 1);                                 /* client-origin: no baseline  */
    baseline(&c, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&c, CLI, AP1, AP1, -80, 6, 600u + (uint32_t)i * 20u, 9, 1);
    CHECK(det_get_event(&c, 0, &e) && e.checked_frames == 0);

    detector_t u; det_init(&u, 1);                                 /* AP never heard: no baseline */
    flood(&u, AP2, AP2, -80, 5, 12, 600);
    CHECK(det_get_event(&u, 0, &e) && e.checked_frames == 0 && e.spoof_frames == 0);

    detector_t t; det_init(&t, 1);                                 /* only 2 beacons: too few     */
    beacon(&t, AP1, -50, 6, 100, 1); beacon(&t, AP1, -50, 6, 200, 2);
    flood(&t, AP1, AP1, -80, 5, 12, 600);
    CHECK(det_get_event(&t, 0, &e) && e.checked_frames == 0);
}

static void test_jam_suspect(void)
{
    detector_t d; det_init(&d, 1);
    baseline(&d, AP1, -50, 6); baseline(&d, AP2, -60, 6);
    det_sweep_end(&d, 1000);                                       /* beacons were heard     */
    det_sweep_end(&d, 4000); det_sweep_end(&d, 7000);
    CHECK(d.ev_count == 0);                                        /* 2 silent sweeps        */
    det_sweep_end(&d, 10000);
    det_event_t e; CHECK(d.ev_count == 1 && det_get_event(&d, 0, &e));
    CHECK(e.type == DET_EV_JAM_SUSPECT && e.channel == 6 && e.ongoing == 0);
    det_sweep_end(&d, 13000);
    CHECK(d.ev_count == 1);                                        /* not repeated           */
    beacon(&d, AP1, -50, 6, 13500, 200);
    det_sweep_end(&d, 16000);                                      /* recovered              */
    CHECK(d.ch[6].silent_sweeps == 0 && d.ch[6].jam_flagged == 0);

    detector_t one; det_init(&one, 1);                             /* single AP: not enough  */
    baseline(&one, AP3, -50, 11);
    for (uint32_t t = 1000; t < 30000; t += 3000) det_sweep_end(&one, t);
    CHECK(one.ev_count == 0);
}

static void test_ring_hint_clear_restore(void)
{
    detector_t d; det_init(&d, 1);
    CHECK(det_hint_channel(&d, 3) == 3);
    for (int k = 0; k < 60; k++) {
        uint32_t t0 = 100000u * (uint32_t)(k + 1);
        flood(&d, AP1, AP1, -70, 5, 8, t0);
        det_tick(&d, t0 + 5000, 0);
    }
    det_event_t e;
    CHECK(d.ev_count == DET_MAX_EVENTS);
    CHECK(det_get_event(&d, 0, &e) && e.id == 60);
    CHECK(det_get_event(&d, DET_MAX_EVENTS - 1, &e) && e.id == 13);
    CHECK(!det_get_event(&d, DET_MAX_EVENTS, &e) && !det_get_event(&d, -1, &e));

    detector_t h; det_init(&h, 1);
    for (int i = 0; i < 9; i++) deauth(&h, AP1, AP1, BC, -70, 11, 500u + (uint32_t)i * 10u, 5, 7);
    CHECK(det_hint_channel(&h, 1) == 11);                          /* ongoing                */
    det_tick(&h, 20000, 0);
    CHECK(det_hint_channel(&h, 1) == 11);                          /* from newest event      */
    det_status_t st; det_snapshot(&h, &st);
    CHECK(!st.attack_active && st.ev_count == 1 && st.total_deauth == 9);

    detector_t r; det_init(&r, 2);                                 /* restore after reboot   */
    flood(&r, AP1, AP1, -70, 5, 9, 1000);                          /* attack still "ongoing" */
    det_event_t copy[DET_MAX_EVENTS]; memcpy(copy, r.events, sizeof(copy));
    CHECK(copy[0].ongoing == 1);
    detector_t n; det_init(&n, 3);
    det_restore(&n, copy, r.ev_head, r.ev_count, r.next_id);
    CHECK(n.ev_count == 1 && det_get_event(&n, 0, &e) && e.ongoing == 0 && e.frames == 9);
    det_restore(&n, copy, DET_MAX_EVENTS, 1, 5);                   /* corrupt head: ignored  */
    CHECK(n.ev_count == 1);

    det_clear_events(&n);
    CHECK(n.ev_count == 0 && !det_get_event(&n, 0, &e));
}

static void test_status(void)
{
    detector_t d; det_init(&d, 1);
    baseline(&d, AP1, -50, 6);
    flood(&d, AP1, AP1, -77, 5, 12, 600);
    det_status_t st; det_snapshot(&d, &st);
    CHECK(st.attack_active && st.atk_channel == 6 && st.atk_rssi_valid && st.atk_rssi == -77);
    CHECK(st.aps_known == 1 && st.atk_frames == 12 && memcmp(st.atk_src, AP1, 6) == 0);
    CHECK(st.last_event_id == 1);
}

/* beacon with real tagged parameters: SSID tag + DS Parameter Set tag + 4 byte FCS */
static void beacon_ie(detector_t *d, const uint8_t *ap, int8_t rssi, uint8_t rx_ch, uint32_t t,
                      unsigned seq, const uint8_t *ssid, int ssid_len, int ds_ch)
{
    uint8_t f[128];
    memset(f, 0, sizeof(f));
    mk(f, 0x80, 0x00, BC, ap, ap, seq, 0);
    int n = 36;
    if (ssid_len >= 0) { f[n++] = 0; f[n++] = (uint8_t)ssid_len; memcpy(f + n, ssid, (size_t)ssid_len); n += ssid_len; }
    if (ds_ch) { f[n++] = 3; f[n++] = 1; f[n++] = (uint8_t)ds_ch; }
    n += 4;
    det_on_frame(d, f, n, rssi, rx_ch, t);
}
#define S(x) ((const uint8_t *)(x))

static int ap_count(const detector_t *d, uint32_t now, det_ap_info_t *last)
{
    int c = 0;
    for (int i = 0; i < DET_MAX_APS; i++) { det_ap_info_t t; if (det_get_ap_slot(d, i, now, &t)) { c++; *last = t; } }
    return c;
}

static void test_beacon_ies_and_leakage(void)
{
    det_ap_info_t info; memset(&info, 0, sizeof(info));
    detector_t d; det_init(&d, 1);
    beacon_ie(&d, AP1, -50, 6, 100, 1, S("HomeNet"), 7, 6);
    CHECK(ap_count(&d, 1000, &info) == 1);
    CHECK(info.ch == 6 && strcmp(info.ssid, "HomeNet") == 0 && info.rssi == -50 && info.age_s == 0);
    CHECK(d.ch[6].beacons_sweep == 1);

    beacon_ie(&d, AP1, -80, 5, 200, 2, S("HomeNet"), 7, 6);        /* leakage from channel 6 heard on 5 */
    CHECK(d.ch[5].beacons_sweep == 0 && d.aps[0].samples == 1);
    CHECK(ap_count(&d, 1000, &info) == 1 && info.rssi == -50);

    beacon_ie(&d, AP1, -50, 6, 300, 3, S(""), 0, 6);               /* empty SSID must not erase the name */
    CHECK(ap_count(&d, 1000, &info) == 1 && strcmp(info.ssid, "HomeNet") == 0);

    beacon_ie(&d, AP2, -60, 11, 400, 1, S("\0\0\0\0"), 4, 11);     /* hidden network: zero bytes        */
    CHECK(ap_count(&d, 1000, &info) == 2);
    for (int i = 0; i < DET_MAX_APS; i++) {
        det_ap_info_t t;
        if (det_get_ap_slot(&d, i, 1000, &t) && memcmp(t.bssid, AP2, 6) == 0) CHECK(t.ssid[0] == '\0' && t.ch == 11);
    }

    uint8_t big[40]; memset(big, 'A', sizeof(big));                /* over-long SSID is clipped to 32   */
    beacon_ie(&d, AP3, -55, 1, 500, 1, big, 40, 1);
    for (int i = 0; i < DET_MAX_APS; i++) {
        det_ap_info_t t;
        if (det_get_ap_slot(&d, i, 1000, &t) && memcmp(t.bssid, AP3, 6) == 0) CHECK(strlen(t.ssid) == 32);
    }

    uint8_t bad[64];                                               /* tag length runs past the frame    */
    memset(bad, 0, sizeof(bad));
    mk(bad, 0x80, 0, BC, CLI, CLI, 1, 0);
    bad[36] = 0; bad[37] = 200; bad[38] = 'x';
    CHECK(det_on_frame(&d, bad, 45, -60, 3, 600) == 0);            /* no crash, no over-read (ASAN)     */
    CHECK(!det_get_ap_slot(&d, -1, 0, &info) && !det_get_ap_slot(&d, DET_MAX_APS, 0, &info));

    /* leakage must not poison the RSSI baseline */
    detector_t p; det_init(&p, 1);
    for (int i = 0; i < 5; i++) beacon_ie(&p, AP1, -50, 6, 100u + (uint32_t)i * 100u, 100u + (unsigned)i, S("A"), 1, 6);
    for (int i = 0; i < 20; i++) beacon_ie(&p, AP1, -85, 5, 1000u + (uint32_t)i * 10u, 110u + (unsigned)i, S("A"), 1, 6);
    CHECK(ap_count(&p, 2000, &info) == 1 && info.rssi == -50);
    flood(&p, AP1, AP1, -50, 105, 12, 2000);                       /* same strength as real router: genuine */
    det_event_t e;
    CHECK(det_get_event(&p, 0, &e) && e.checked_frames > 0 && e.spoof_frames == 0);

    /* real silence on channel 6 is flagged, neighbour channels hearing leakage are not */
    detector_t j; det_init(&j, 1);
    for (int i = 0; i < 5; i++) {
        beacon_ie(&j, AP1, -50, 6, 100u + (uint32_t)i * 100u, 100u + (unsigned)i, S("A"), 1, 6);
        beacon_ie(&j, AP2, -60, 6, 150u + (uint32_t)i * 100u, 100u + (unsigned)i, S("B"), 1, 6);
    }
    det_sweep_end(&j, 1000);
    for (uint32_t k = 0; k < 4; k++) {
        const uint32_t t = 4000u + 3000u * k;
        beacon_ie(&j, AP1, -85, 5, t, 200, S("A"), 1, 6);
        beacon_ie(&j, AP2, -88, 7, t + 10u, 200, S("B"), 1, 6);
        det_sweep_end(&j, t + 100u);
    }
    CHECK(j.ch[6].jam_flagged == 1 && j.ev_count == 1);
    CHECK(j.ch[5].silent_sweeps == 0 && j.ch[7].silent_sweeps == 0 && !j.ch[5].jam_flagged);
}

static void test_default_channel_hint(void)
{
    detector_t h; det_init(&h, 1);
    CHECK(det_hint_channel(&h, 3) == 3);                           /* nothing known: caller fallback    */
    baseline(&h, AP1, -50, 6);
    baseline(&h, AP2, -70, 11);
    CHECK(det_hint_channel(&h, 3) == 6);                           /* strongest router wins             */
    flood(&h, AP2, AP2, -70, 5, 9, 5000);
    CHECK(det_hint_channel(&h, 3) == 6);                           /* attack seen on 6 (flood uses ch 6) */
}

static void radio(detector_t *d, uint8_t ch, int n, int8_t rssi, uint32_t t0)
{
    for (int i = 0; i < n; i++) deauth(d, AP1, AP1, BC, rssi, ch, t0 + (uint32_t)i * 10u, 5, 7);
}

static void test_neighbour_channel_refine(void)
{
    detector_t d; det_init(&d, 1);
    radio(&d, 5, 12, -75, 1000);                                   /* attack (really on 6) first heard on 5 */
    CHECK(d.atk.active && d.atk.channel == 5);
    CHECK(det_needs_refine(&d, 1200) == 0);                        /* too early                             */
    CHECK(det_needs_refine(&d, 2600) == 0 || d.atk.last_ms + 1000 < 2600); /* quiet for a second: fading     */
    d.atk.last_ms = 2500;
    CHECK(det_needs_refine(&d, 2600) == 5);
    det_probe_reset(&d);
    radio(&d, 5, 12, -75, 3000); radio(&d, 6, 30, -50, 3400); radio(&d, 7, 10, -78, 3800);
    radio(&d, 4, 1, -90, 4200);
    CHECK(det_probe_best(&d, 5) == 6);
    det_event_t e; CHECK(det_get_event(&d, 0, &e) && e.channel == 5);
    det_attack_move(&d, 6, 4300);
    CHECK(d.atk.channel == 6 && d.atk.refined && d.atk.stat_frames == 0 && !d.atk.rssi_valid);
    CHECK(det_get_event(&d, 0, &e) && e.channel == 6 && e.rssi_avg == 0 && e.checked_frames == 0);
    CHECK(det_needs_refine(&d, 9999) == 0);                        /* only once per attack                  */
    CHECK(det_hint_channel(&d, 1) == 6);

    detector_t c; det_init(&c, 1);                                 /* centre already right: stays            */
    radio(&c, 6, 12, -50, 1000);
    det_probe_reset(&c);
    radio(&c, 6, 30, -50, 3000); radio(&c, 5, 9, -70, 3400); radio(&c, 7, 9, -72, 3800);
    CHECK(det_probe_best(&c, 6) == 6);
    det_attack_move(&c, 6, 4000);
    CHECK(c.atk.refined && c.atk.channel == 6 && c.atk.stat_frames > 0);   /* same channel: stats kept        */

    detector_t h; det_init(&h, 1);                                 /* neighbour only 1 dB stronger: hysteresis */
    det_probe_reset(&h);
    radio(&h, 6, 20, -60, 3000); radio(&h, 7, 20, -59, 3400);
    CHECK(det_probe_best(&h, 6) == 6);
    det_probe_reset(&h);
    radio(&h, 6, 20, -60, 3000); radio(&h, 7, 20, -50, 3400);
    CHECK(det_probe_best(&h, 6) == 7);                             /* clearly stronger: wins                */

    detector_t f; det_init(&f, 1);                                 /* too little evidence: unchanged         */
    det_probe_reset(&f); radio(&f, 7, 2, -40, 3000);
    CHECK(det_probe_best(&f, 6) == 6);
    CHECK(det_probe_best(&f, 0) == 0 && det_probe_best(&f, 14) == 14);

    detector_t b; det_init(&b, 1);                                 /* window clipped at the band edges       */
    det_probe_reset(&b); radio(&b, 2, 10, -70, 3000); radio(&b, 1, 20, -50, 3400); radio(&b, 3, 10, -75, 3800);
    CHECK(det_probe_best(&b, 2) == 1);
    det_probe_reset(&b); radio(&b, 12, 10, -75, 3000); radio(&b, 13, 20, -50, 3400);
    CHECK(det_probe_best(&b, 12) == 13);

    detector_t g; det_init(&g, 1);                                 /* leaked frames are not judged           */
    baseline(&g, AP1, -50, 6);
    flood(&g, AP1, AP1, -80, 3000, 12, 600);                       /* flood() uses channel 6: judged         */
    CHECK(det_get_event(&g, 0, &e) && e.checked_frames > 0);
    detector_t l; det_init(&l, 1);
    baseline(&l, AP1, -50, 6);
    for (int i = 0; i < 12; i++) deauth(&l, AP1, AP1, BC, -80, 5, 600u + (uint32_t)i * 20u, 3000, 7);
    CHECK(det_get_event(&l, 0, &e) && e.channel == 5 && e.checked_frames == 0 && e.spoof_frames == 0);
}

static void test_elapsed_clamp(void)
{
    detector_t d; det_init(&d, 1);
    baseline(&d, AP1, -60, 6);                       /* last beacon stamped at t=500 */
    det_ap_info_t a; int found = 0;
    memset(&a, 0, sizeof(a));
    for (int i = 0; i < DET_MAX_APS && !found; i++) found = det_get_ap_slot(&d, i, 400, &a);
    CHECK(found);
    CHECK(a.age_s == 0);                             /* now slightly BEHIND last_ms: no wrap */
    found = 0;
    for (int i = 0; i < DET_MAX_APS && !found; i++) found = det_get_ap_slot(&d, i, 90500u, &a);
    CHECK(found && a.age_s == 90);                   /* normal age */
    found = 0;
    for (int i = 0; i < DET_MAX_APS && !found; i++) found = det_get_ap_slot(&d, i, 500u + 2592000000u, &a);
    CHECK(found && a.age_s == 2592000u);             /* 30 days old must NOT be clamped to 0 */
}

int main(void)
{
    test_elapsed_clamp();
    test_frame_types();
    test_protected();
    test_flood_and_end();
    test_trickle_and_hold();
    test_spoof_fingerprint();
    test_jam_suspect();
    test_ring_hint_clear_restore();
    test_status();
    test_beacon_ies_and_leakage();
    test_default_channel_hint();
    test_neighbour_channel_refine();
    printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
