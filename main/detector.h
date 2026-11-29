/*
 * detector.h - platform independent WiFi attack detection logic.
 *
 * No ESP-IDF dependency on purpose: this file is unit-tested on a normal
 * PC (gcc) in GitHub Actions before the firmware is even built.
 * All time values are milliseconds since boot, passed in by the caller.
 * The caller is responsible for locking (one lock around every call).
 */
#pragma once
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DET_MAX_CH            14   /* index 1..13 used                          */
#define DET_MAX_APS           32
#define DET_MAX_EVENTS        48

/* ---- tunables ---------------------------------------------------------- */
#define DET_WINDOW_MS         1000 /* sliding window for the flood counter     */
#define DET_ALERT_FRAMES      8    /* deauth+disassoc frames per window = attack */
#define DET_HOLD_FRAMES       2    /* stay on a channel once this many seen    */
#define DET_HOLD_MS           1500
#define DET_END_QUIET_MS      3000 /* no frames for this long = attack ended   */
#define DET_RSSI_SPOOF_DB     12   /* frame RSSI vs real AP beacon RSSI        */
#define DET_RSSI_SPOOF_SEQ_DB 8    /* lower RSSI gap if sequence number is odd */
#define DET_SEQ_WINDOW        64   /* normal forward gap of seq numbers        */
#define DET_AP_MIN_SAMPLES    3    /* beacons needed before an AP is a baseline */
#define DET_AP_FRESH_MS       30000
#define DET_AP_EXPIRE_MS      300000
#define DET_JAM_KNOWN_MS      120000
#define DET_JAM_MIN_APS       2
#define DET_JAM_SILENT_SWEEPS 3
#define DET_REFINE_AFTER_MS   1500 /* attack must run this long before neighbour channels are probed */
#define DET_PROBE_DWELL_MS    300  /* listening time per probed channel                     */
#define DET_REFINE_MIN_FRAMES 3
#define DET_REFINE_MARGIN_DB  2    /* a neighbour must be this much stronger to win          */

typedef enum {
    DET_EV_DEAUTH      = 1,   /* deauth / disassoc flood                  */
    DET_EV_JAM_SUSPECT = 2    /* known APs on a channel went silent       */
} det_ev_type_t;

#define DET_FLAG_BROADCAST  0x01  /* frames addressed to ff:ff:ff:ff:ff:ff   */
#define DET_FLAG_PMF_SEEN   0x02  /* protected (PMF) frames seen on channel  */

typedef struct {
    uint32_t id;
    uint32_t t_epoch;        /* 0 = wall clock unknown                      */
    uint32_t uptime_s;
    uint32_t boot;
    uint32_t duration_ms;
    uint32_t frames;
    uint32_t spoof_frames;   /* judged spoof-like by RSSI / sequence check  */
    uint32_t checked_frames; /* frames that had a real-AP baseline          */
    uint16_t reason;         /* 802.11 reason code of the last frame        */
    uint8_t  type;
    uint8_t  channel;
    uint8_t  src[6];         /* source MAC claimed by the frames            */
    int8_t   rssi_avg;
    int8_t   rssi_min;
    int8_t   rssi_max;
    int8_t   ap_rssi;        /* beacon RSSI of the real AP, 0 = unknown     */
    uint8_t  ongoing;
    uint8_t  flags;
    uint8_t  pad[2];
} det_event_t;

typedef struct {
    uint8_t  bssid[6];
    uint8_t  used;
    uint8_t  ch;
    uint8_t  samples;
    uint8_t  pad;
    int16_t  rssi_x8;        /* EMA of beacon RSSI * 8                      */
    uint16_t last_seq;
    uint32_t last_ms;
    char     ssid[33];       /* empty = hidden / not seen yet                */
} det_ap_t;

typedef struct {
    uint32_t win_start_ms;
    uint32_t last_dd_ms;
    uint32_t total_dd;
    uint16_t win_cnt;
    uint16_t beacons_sweep;
    uint8_t  silent_sweeps;
    uint8_t  jam_flagged;
    uint8_t  pad[2];
    uint32_t probe_frames;   /* deauth/disassoc frames since det_probe_reset()  */
    int32_t  probe_rssi_sum;
} det_chan_t;

typedef struct {
    int      active;
    uint8_t  channel;
    uint8_t  flags;
    uint8_t  refined;        /* neighbour channels already compared            */
    int8_t   rssi_min;
    int8_t   rssi_max;
    int      ev_idx;
    uint32_t start_ms;
    uint32_t last_ms;
    uint32_t frames;
    uint32_t stat_frames;    /* frames that contributed to rssi_sum         */
    int32_t  rssi_sum;
    uint32_t spoof;
    uint32_t checked;
    int16_t  rssi_x8;        /* smoothed RSSI of attack frames (hunting)    */
    int      rssi_valid;
    uint8_t  src[6];
    uint16_t reason;
    int8_t   ap_rssi;
} det_attack_t;

typedef struct {
    det_ap_t     aps[DET_MAX_APS];
    det_chan_t   ch[DET_MAX_CH];
    det_attack_t atk;
    det_event_t  events[DET_MAX_EVENTS];
    uint16_t     ev_head;
    uint16_t     ev_count;
    uint32_t     next_id;
    uint32_t     boot_no;
    uint32_t     epoch_s;
    uint32_t     total_deauth;
    uint32_t     total_disassoc;
    uint32_t     total_protected;
    int          dirty;
} detector_t;

/* small copy for the dashboard so callers never copy the whole detector */
typedef struct {
    int      attack_active;
    uint8_t  atk_channel;
    uint32_t atk_frames;
    uint32_t atk_duration_ms;
    int      atk_rssi;
    int      atk_rssi_valid;
    uint32_t atk_spoof;
    uint32_t atk_checked;
    uint8_t  atk_src[6];
    uint32_t total_deauth;
    uint32_t total_disassoc;
    uint32_t total_protected;
    uint16_t ev_count;
    uint32_t aps_known;
    uint32_t last_event_id;  /* id of the newest event, 0 = none ever        */
} det_status_t;

/* one nearby network, for the dashboard */
typedef struct {
    uint8_t  bssid[6];
    uint8_t  ch;             /* the AP's own channel (from its beacon)       */
    int8_t   rssi;
    uint32_t age_s;          /* seconds since the last beacon                */
    char     ssid[33];
} det_ap_info_t;

void     det_init(detector_t *d, uint32_t boot_no);
/* returns 1 if the frame was a (non protected) deauth/disassoc, else 0 */
int      det_on_frame(detector_t *d, const uint8_t *f, int len, int8_t rssi,
                      uint8_t ch, uint32_t now_ms);
void     det_tick(detector_t *d, uint32_t now_ms, uint32_t epoch_s);
bool     det_wants_hold(const detector_t *d, uint8_t ch, uint32_t now_ms);
void     det_sweep_end(detector_t *d, uint32_t now_ms);
uint8_t  det_hint_channel(const detector_t *d, uint8_t fallback);
void     det_snapshot(const detector_t *d, det_status_t *st);
/* slot 0..DET_MAX_APS-1; false if the slot is empty */
bool     det_get_ap_slot(const detector_t *d, int slot, uint32_t now_ms, det_ap_info_t *out);
/* i = 0 is the newest event */
bool     det_get_event(const detector_t *d, int i, det_event_t *out);
void     det_clear_events(detector_t *d);
int      det_take_dirty(detector_t *d);
/*
 * A strong attacker is also heard on the neighbouring channels (weaker), and deauth frames carry no
 * channel tag. So after a short while the caller listens on center-2..center+2 for DET_PROBE_DWELL_MS
 * each and asks which one hears the attack strongest.
 */
uint8_t  det_needs_refine(const detector_t *d, uint32_t now_ms);   /* attack channel, or 0 */
void     det_probe_reset(detector_t *d);
uint8_t  det_probe_best(const detector_t *d, uint8_t center);
void     det_attack_move(detector_t *d, uint8_t new_ch, uint32_t now_ms);
void     det_restore(detector_t *d, const det_event_t *ev, uint16_t head,
                     uint16_t count, uint32_t next_id);

#ifdef __cplusplus
}
#endif
