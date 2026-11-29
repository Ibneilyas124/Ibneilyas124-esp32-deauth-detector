/*
 * detector.c - deauth / disassoc flood detection, spoof fingerprinting,
 * RF-silence (jam suspect) heuristic. Pure C, no ESP-IDF calls.
 *
 * IMPORTANT (read before trusting the output):
 *  - A deauth frame's source MAC is trivially forged, so the MAC never
 *    identifies the attacker. The only physical evidence is the RSSI at
 *    which the frame arrives, compared with the RSSI of the real AP's
 *    beacons. A big gap = "this frame did not come from that AP".
 *  - Sequence numbers are a weaker second hint (some APs use separate
 *    counters for beacons), so they only lower the RSSI gap required.
 *  - Silence of known APs on a channel can also mean the AP was switched
 *    off. It is reported as "jam suspect", never as proof.
 */
#include "detector.h"
#include <string.h>
#include <stdlib.h>

/* Elapsed ms from `then` to `now`. The sniffer task can stamp a frame a moment
 * after the caller read the clock, so `then` may be slightly in the future;
 * plain unsigned subtraction would wrap to ~49 days. Clamp that to 0. */
static inline uint32_t det_elapsed(uint32_t now, uint32_t then)
{
    const uint32_t diff = now - then;
    /* `then` at most 1 hour ahead of `now` = clock-read race: age 0. Anything
     * else is a genuine (possibly very old) age and must not be clamped. */
    return (diff > 0u - 3600000u) ? 0u : diff;
}

static const uint8_t BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static int ev_new(detector_t *d, uint8_t type, uint8_t ch, uint32_t now_ms)
{
    int idx = d->ev_head;
    det_event_t *e = &d->events[idx];
    memset(e, 0, sizeof(*e));
    e->id       = ++d->next_id;
    e->t_epoch  = d->epoch_s;
    e->uptime_s = now_ms / 1000u;
    e->boot     = d->boot_no;
    e->type     = type;
    e->channel  = ch;
    d->ev_head  = (uint16_t)((d->ev_head + 1) % DET_MAX_EVENTS);
    if (d->ev_count < DET_MAX_EVENTS) d->ev_count++;
    d->dirty = 1;
    return idx;
}

static det_ap_t *ap_find(detector_t *d, const uint8_t *mac)
{
    for (int i = 0; i < DET_MAX_APS; i++) {
        if (d->aps[i].used && memcmp(d->aps[i].bssid, mac, 6) == 0) return &d->aps[i];
    }
    return NULL;
}

static void ap_update(detector_t *d, const uint8_t *bssid, int8_t rssi,
                      uint16_t seq, uint8_t ch, const char *ssid, uint32_t now)
{
    if (bssid[0] & 1u) return;                       /* multicast source */
    det_ap_t *a = ap_find(d, bssid);
    if (!a) {
        int slot = 0;
        uint32_t oldest = 0xFFFFFFFFu;
        for (int i = 0; i < DET_MAX_APS; i++) {
            if (!d->aps[i].used) { slot = i; break; }
            if (d->aps[i].last_ms < oldest) { oldest = d->aps[i].last_ms; slot = i; }
        }
        a = &d->aps[slot];
        memset(a, 0, sizeof(*a));
        memcpy(a->bssid, bssid, 6);
        a->used    = 1;
        a->rssi_x8 = (int16_t)(rssi * 8);
        a->samples = 1;
    } else {
        a->rssi_x8 = (int16_t)(a->rssi_x8 + ((rssi * 8 - a->rssi_x8) / 8));
        if (a->samples < 255) a->samples++;
    }
    a->last_seq = seq;
    a->last_ms  = now;
    a->ch       = ch;
    if (ssid[0]) {                                   /* hidden SSIDs never overwrite a known name */
        strncpy(a->ssid, ssid, sizeof(a->ssid) - 1);
        a->ssid[sizeof(a->ssid) - 1] = '\0';
    }
}

static int ap_base_rssi(const det_ap_t *a)
{
    int v = a->rssi_x8;
    return v >= 0 ? (v + 4) / 8 : -((-v + 4) / 8);
}

/*
 * Walk the tagged parameters of a beacon (they start after the 24 byte header
 * and 12 fixed bytes). len comes from the ESP32 and includes the 4 byte FCS,
 * so the last 4 bytes are never parsed. Every read is bounds checked.
 * ds_ch = channel from the DS Parameter Set (0 if absent), ssid = network name.
 */
static void parse_beacon_ies(const uint8_t *f, int len, int *ds_ch, char *ssid)
{
    *ds_ch = 0;
    ssid[0] = '\0';
    const int end = len - 4;
    int i = 36;
    while (i + 2 <= end) {
        const int tag = f[i];
        const int tl  = f[i + 1];
        if (i + 2 + tl > end) break;
        const uint8_t *v = f + i + 2;
        if (tag == 0) {
            const int n = tl > 32 ? 32 : tl;
            int nonzero = 0;
            for (int k = 0; k < n; k++) { ssid[k] = (char)v[k]; if (v[k]) nonzero = 1; }
            ssid[nonzero ? n : 0] = '\0';            /* hidden networks send zero bytes */
        } else if (tag == 3 && tl == 1 && v[0] >= 1 && v[0] <= 14) {
            *ds_ch = v[0];
        }
        i += 2 + tl;
    }
}

int det_on_frame(detector_t *d, const uint8_t *f, int len, int8_t rssi,
                 uint8_t ch, uint32_t now_ms)
{
    if (!f || len < 24 || ch < 1 || ch >= DET_MAX_CH) return 0;

    const uint8_t fc0 = f[0];
    const uint8_t fc1 = f[1];
    if ((fc0 & 0x03u) != 0) return 0;                /* protocol version   */
    const unsigned type    = (fc0 >> 2) & 0x3u;      /* 0 = management     */
    const unsigned subtype = (fc0 >> 4) & 0xFu;      /* 8 beacon,10 disassoc,12 deauth */
    if (type != 0) return 0;

    const uint8_t *a1 = f + 4;                       /* destination        */
    const uint8_t *a2 = f + 10;                      /* source             */
    const uint8_t *a3 = f + 16;                      /* BSSID              */
    const uint16_t seq = (uint16_t)(((unsigned)f[22] | ((unsigned)f[23] << 8)) >> 4);

    if (subtype == 8) {                              /* beacon             */
        int ds = 0;
        char ssid[33];
        parse_beacon_ies(f, len, &ds, ssid);
        /* A beacon heard on a neighbouring channel is leakage (weaker, and it would
         * poison the RSSI baseline and the jam heuristic): only the AP's own channel counts. */
        if (ds != 0 && ds != (int)ch) return 0;
        ap_update(d, a2, rssi, seq, ch, ssid, now_ms);
        if (d->ch[ch].beacons_sweep < 0xFFFF) d->ch[ch].beacons_sweep++;
        return 0;
    }
    if (subtype != 12 && subtype != 10) return 0;    /* deauth / disassoc  */
    if (len < 26) return 0;                          /* reason code missing */

    if (fc1 & 0x40u) {                               /* protected (PMF): harmless */
        d->total_protected++;
        if (d->atk.active && d->atk.channel == ch) {
            d->atk.flags |= DET_FLAG_PMF_SEEN;
            d->events[d->atk.ev_idx].flags |= DET_FLAG_PMF_SEEN;
        }
        return 0;
    }

    if (subtype == 12) d->total_deauth++; else d->total_disassoc++;

    det_chan_t *c = &d->ch[ch];
    if (c->win_cnt == 0 || det_elapsed(now_ms, c->win_start_ms) > DET_WINDOW_MS) {
        c->win_start_ms = now_ms;
        c->win_cnt = 0;
    }
    if (c->win_cnt < 0xFFFF) c->win_cnt++;
    c->last_dd_ms = now_ms;
    c->total_dd++;
    c->probe_frames++;
    c->probe_rssi_sum += rssi;

    /* ---- spoof fingerprint: compare with the real AP's beacons --------- */
    int judged = 0, spoof = 0, base = 0;
    if (memcmp(a2, a3, 6) == 0) {                    /* frame claims to be the AP */
        det_ap_t *ap = ap_find(d, a2);
        if (ap && ap->ch == ch && ap->samples >= DET_AP_MIN_SAMPLES &&   /* leaked frames are weaker: not comparable */
            det_elapsed(now_ms, ap->last_ms) <= DET_AP_FRESH_MS) {
            judged = 1;
            base = ap_base_rssi(ap);
            const int delta = abs((int)rssi - base);
            int seq_odd = 0;
            if (det_elapsed(now_ms, ap->last_ms) <= 2000u) {
                const unsigned sd = ((unsigned)seq - (unsigned)ap->last_seq) & 0xFFFu;
                seq_odd = sd > DET_SEQ_WINDOW;
            }
            if (delta >= DET_RSSI_SPOOF_DB || (seq_odd && delta >= DET_RSSI_SPOOF_SEQ_DB))
                spoof = 1;
        }
    }

    /* ---- attack aggregator ---------------------------------------------- */
    det_attack_t *k = &d->atk;
    if (!k->active && c->win_cnt >= DET_ALERT_FRAMES) {
        memset(k, 0, sizeof(*k));
        k->active   = 1;
        k->channel  = ch;
        k->start_ms = c->win_start_ms;
        k->frames   = (uint32_t)(c->win_cnt - 1u);
        k->ev_idx   = ev_new(d, DET_EV_DEAUTH, ch, now_ms);
    }
    if (k->active && k->channel == ch) {
        k->frames++;
        k->last_ms = now_ms;
        if (k->stat_frames == 0) { k->rssi_min = rssi; k->rssi_max = rssi; }
        if (rssi < k->rssi_min) k->rssi_min = rssi;
        if (rssi > k->rssi_max) k->rssi_max = rssi;
        k->rssi_sum += rssi;
        k->stat_frames++;
        if (!k->rssi_valid) { k->rssi_x8 = (int16_t)(rssi * 8); k->rssi_valid = 1; }
        else k->rssi_x8 = (int16_t)(k->rssi_x8 + ((rssi * 8 - k->rssi_x8) / 4));
        memcpy(k->src, a2, 6);
        k->reason = (uint16_t)((unsigned)f[24] | ((unsigned)f[25] << 8));
        if (memcmp(a1, BCAST, 6) == 0) k->flags |= DET_FLAG_BROADCAST;
        k->checked += (uint32_t)judged;
        k->spoof   += (uint32_t)spoof;
        if (judged) k->ap_rssi = (int8_t)base;

        det_event_t *e = &d->events[k->ev_idx];
        e->frames         = k->frames;
        e->duration_ms    = det_elapsed(now_ms, k->start_ms);
        e->rssi_min       = k->rssi_min;
        e->rssi_max       = k->rssi_max;
        e->rssi_avg       = (int8_t)(k->rssi_sum / (int32_t)k->stat_frames);
        e->spoof_frames   = k->spoof;
        e->checked_frames = k->checked;
        e->reason         = k->reason;
        e->flags          = k->flags;
        e->ap_rssi        = k->ap_rssi;
        e->ongoing        = 1;
        memcpy(e->src, k->src, 6);
    }
    return 1;
}

uint8_t det_needs_refine(const detector_t *d, uint32_t now_ms)
{
    const det_attack_t *k = &d->atk;
    if (!k->active || k->refined) return 0;
    if (det_elapsed(now_ms, k->start_ms) < DET_REFINE_AFTER_MS) return 0;
    if (det_elapsed(now_ms, k->last_ms) > 1000u) return 0;   /* attack seems to be fading */
    return k->channel;
}

void det_probe_reset(detector_t *d)
{
    for (int i = 0; i < DET_MAX_CH; i++) { d->ch[i].probe_frames = 0; d->ch[i].probe_rssi_sum = 0; }
}

uint8_t det_probe_best(const detector_t *d, uint8_t center)
{
    if (center < 1 || center >= DET_MAX_CH) return center;
    const int lo = center > 2 ? center - 2 : 1;
    const int hi = center < 11 ? center + 2 : 13;
    uint32_t maxf = 0;
    for (int n = lo; n <= hi; n++) if (d->ch[n].probe_frames > maxf) maxf = d->ch[n].probe_frames;
    if (maxf < DET_REFINE_MIN_FRAMES) return center;           /* not enough evidence */
    uint32_t need = maxf / 2u;
    if (need < DET_REFINE_MIN_FRAMES) need = DET_REFINE_MIN_FRAMES;
    int center_avg = -1000;
    const int center_ok = d->ch[center].probe_frames >= need;
    if (center_ok) center_avg = d->ch[center].probe_rssi_sum / (int32_t)d->ch[center].probe_frames;
    int best_ch = center, best_avg = -1000;
    for (int n = lo; n <= hi; n++) {
        if (n == center || d->ch[n].probe_frames < need) continue;
        const int avg = d->ch[n].probe_rssi_sum / (int32_t)d->ch[n].probe_frames;
        if (avg > best_avg) { best_avg = avg; best_ch = n; }
    }
    if (best_ch == center) return center;
    if (center_ok && best_avg < center_avg + DET_REFINE_MARGIN_DB) return center;   /* keep centre unless clearly weaker */
    return (uint8_t)best_ch;
}

void det_attack_move(detector_t *d, uint8_t new_ch, uint32_t now_ms)
{
    det_attack_t *k = &d->atk;
    if (!k->active) return;
    k->refined = 1;
    if (new_ch == k->channel || new_ch < 1 || new_ch >= DET_MAX_CH) return;
    k->channel     = new_ch;
    k->last_ms     = now_ms;
    k->stat_frames = 0;                                        /* RSSI/verdict were measured on the wrong channel */
    k->rssi_sum    = 0;
    k->rssi_min    = 0;
    k->rssi_max    = 0;
    k->rssi_valid  = 0;
    k->spoof       = 0;
    k->checked     = 0;
    k->ap_rssi     = 0;
    det_event_t *e = &d->events[k->ev_idx];
    e->channel        = new_ch;
    e->rssi_avg = e->rssi_min = e->rssi_max = 0;
    e->spoof_frames   = 0;
    e->checked_frames = 0;
    e->ap_rssi        = 0;
    d->dirty = 1;
}

void det_tick(detector_t *d, uint32_t now_ms, uint32_t epoch_s)
{
    d->epoch_s = epoch_s;
    det_attack_t *k = &d->atk;
    if (k->active && det_elapsed(now_ms, k->last_ms) > DET_END_QUIET_MS) {
        det_event_t *e = &d->events[k->ev_idx];
        e->ongoing     = 0;
        e->duration_ms = det_elapsed(k->last_ms, k->start_ms);
        k->active      = 0;
        k->rssi_valid  = 0;
        d->dirty       = 1;
    }
    for (int i = 0; i < DET_MAX_APS; i++) {
        if (d->aps[i].used && det_elapsed(now_ms, d->aps[i].last_ms) > DET_AP_EXPIRE_MS)
            d->aps[i].used = 0;
    }
}

bool det_wants_hold(const detector_t *d, uint8_t ch, uint32_t now_ms)
{
    if (ch < 1 || ch >= DET_MAX_CH) return false;
    if (d->atk.active && d->atk.channel == ch) return true;
    const det_chan_t *c = &d->ch[ch];
    return c->win_cnt >= DET_HOLD_FRAMES &&
           det_elapsed(now_ms, c->last_dd_ms) < DET_HOLD_MS;
}

void det_sweep_end(detector_t *d, uint32_t now_ms)
{
    for (uint8_t ch = 1; ch < DET_MAX_CH; ch++) {
        det_chan_t *c = &d->ch[ch];
        int known = 0;
        for (int i = 0; i < DET_MAX_APS; i++) {
            const det_ap_t *a = &d->aps[i];
            if (a->used && a->ch == ch && a->samples >= DET_AP_MIN_SAMPLES &&
                det_elapsed(now_ms, a->last_ms) <= DET_JAM_KNOWN_MS) known++;
        }
        if (known >= DET_JAM_MIN_APS && c->beacons_sweep == 0) {
            if (c->silent_sweeps < 255) c->silent_sweeps++;
        } else {
            c->silent_sweeps = 0;
            c->jam_flagged   = 0;
        }
        if (c->silent_sweeps >= DET_JAM_SILENT_SWEEPS && !c->jam_flagged) {
            c->jam_flagged = 1;
            ev_new(d, DET_EV_JAM_SUSPECT, ch, now_ms);
        }
        c->beacons_sweep = 0;
    }
}

uint8_t det_hint_channel(const detector_t *d, uint8_t fallback)
{
    if (d->atk.active) return d->atk.channel;
    for (int i = 0; i < d->ev_count; i++) {
        const int idx = (d->ev_head + DET_MAX_EVENTS - 1 - i) % DET_MAX_EVENTS;
        if (d->events[idx].type == DET_EV_DEAUTH) return d->events[idx].channel;
    }
    /* no attack seen yet: the strongest known router is most likely the user's own */
    int best = -1000;
    uint8_t best_ch = 0;
    for (int i = 0; i < DET_MAX_APS; i++) {
        const det_ap_t *a = &d->aps[i];
        if (!a->used || a->samples < DET_AP_MIN_SAMPLES || a->ch < 1 || a->ch > 13) continue;
        const int r = ap_base_rssi(a);
        if (r > best) { best = r; best_ch = a->ch; }
    }
    return best_ch ? best_ch : fallback;
}

void det_snapshot(const detector_t *d, det_status_t *st)
{
    memset(st, 0, sizeof(*st));
    st->attack_active   = d->atk.active;
    st->atk_channel     = d->atk.channel;
    st->atk_frames      = d->atk.frames;
    st->atk_duration_ms = d->atk.active ? det_elapsed(d->atk.last_ms, d->atk.start_ms) : 0;
    st->atk_rssi_valid  = d->atk.active && d->atk.rssi_valid;
    {
        const int v = d->atk.rssi_x8;
        st->atk_rssi = v >= 0 ? (v + 4) / 8 : -((-v + 4) / 8);
    }
    st->atk_spoof       = d->atk.spoof;
    st->atk_checked     = d->atk.checked;
    memcpy(st->atk_src, d->atk.src, 6);
    st->total_deauth    = d->total_deauth;
    st->total_disassoc  = d->total_disassoc;
    st->total_protected = d->total_protected;
    st->ev_count        = d->ev_count;
    st->last_event_id   = d->next_id;
    for (int i = 0; i < DET_MAX_APS; i++)
        if (d->aps[i].used && d->aps[i].samples >= DET_AP_MIN_SAMPLES) st->aps_known++;
}

bool det_get_ap_slot(const detector_t *d, int slot, uint32_t now_ms, det_ap_info_t *out)
{
    if (slot < 0 || slot >= DET_MAX_APS || !d->aps[slot].used) return false;
    const det_ap_t *a = &d->aps[slot];
    memcpy(out->bssid, a->bssid, 6);
    out->ch    = a->ch;
    out->rssi  = (int8_t)ap_base_rssi(a);
    out->age_s = det_elapsed(now_ms, a->last_ms) / 1000u;
    memcpy(out->ssid, a->ssid, sizeof(out->ssid));
    return true;
}

bool det_get_event(const detector_t *d, int i, det_event_t *out)
{
    if (i < 0 || i >= d->ev_count) return false;
    const int idx = (d->ev_head + DET_MAX_EVENTS - 1 - i) % DET_MAX_EVENTS;
    *out = d->events[idx];
    return true;
}

void det_clear_events(detector_t *d)
{
    memset(d->events, 0, sizeof(d->events));
    d->ev_head  = 0;
    d->ev_count = 0;
    d->atk.active = 0;
    d->atk.rssi_valid = 0;
    d->dirty = 1;
}

int det_take_dirty(detector_t *d)
{
    const int r = d->dirty;
    d->dirty = 0;
    return r;
}

void det_restore(detector_t *d, const det_event_t *ev, uint16_t head,
                 uint16_t count, uint32_t next_id)
{
    if (head >= DET_MAX_EVENTS || count > DET_MAX_EVENTS) return;
    memcpy(d->events, ev, sizeof(d->events));
    d->ev_head  = head;
    d->ev_count = count;
    d->next_id  = next_id;
    for (int i = 0; i < DET_MAX_EVENTS; i++) d->events[i].ongoing = 0;
}

void det_init(detector_t *d, uint32_t boot_no)
{
    memset(d, 0, sizeof(*d));
    d->boot_no = boot_no;
}
