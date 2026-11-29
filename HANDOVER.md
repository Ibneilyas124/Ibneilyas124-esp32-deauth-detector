# HANDOVER: ESP32 deauth / WiFi-jam detector

Read this first in a new chat. Everything needed to continue is here.

## Goal
ESP32 DevKit V1 only (no extra circuit). Detect deauth/disassoc floods ("WiFi jamming" attacks), tell forged
frames from real ones, and help walk towards the attacker with a live signal-strength meter.
Own firmware (not Marauder or other GitHub firmware). Repo: https://github.com/Ibneilyas124/Ibneilyas124-esp32-deauth-detector
The same DevKit V1 board that ran the repeater is reflashed for this. Repeater repo: Ibneilyas124/esp32-wifi-repeater.

## Who and how (rules for the assistant)
- User: Ibneilyas, Android phone + Termux only (no PC). Replies in Hinglish / Roman Urdu. Usage limit is tight, so solve things in as few messages as possible.
- Every Termux command must auto-copy its output: `{ ...; } 2>&1 | tee ~/work-tmp/last_out.txt; termux-clipboard-set < ~/work-tmp/last_out.txt` (never for secrets).
- One bash block per step, explanation outside the block. CHECKPOINT (`bash tools/ckpt.sh "..."`) goes inside the same block as the step.
- git: `pull --rebase` before push, check push exit code, never force push, never say "synced" without a fetch (ckpt.sh does all of this).
- Edit scripts must abort unless every anchor matches exactly once. Wait for a green Actions build before the next phase. Admit own mistakes immediately.
- Every move is saved to the phone's Downloads/deauth-detector/ (HANDOVER.md, CHECKPOINTS.md, README.md, source zip, firmware) so work continues in another chat after the limit ends.
- Times shown to the user use 12-hour AM/PM.

## Status
- v1.0.0 and v1.1.0 (update 1): Actions builds were green. Not flashed, not tested on hardware.
- v1.2.0 (update 2, after a second self-audit): 123 detector unit tests, 102 firmware-level host tests (main.c run against fake ESP-IDF calls,
  mutation-checked) and 38 browser checks of the dashboard against the JSON the real handlers produce all pass locally. Needs its own
  green Actions build before flashing. The latest state is in the checkpoint list at the bottom.

## Architecture
- main/detector.c, detector.h: all logic, no ESP-IDF calls. Frame parsing (mgmt type, subtype 0xC0 deauth, 0xA0 disassoc, 0x80 beacon),
  beacon tagged parameters (SSID, DS Parameter Set = the AP's real channel, bounds checked), flood window (8 frames / 1 s = attack,
  quiet 3 s = ended), protected (PMF) frames ignored for flooding, spoof fingerprint (claimed-AP frames vs the AP's beacon RSSI baseline:
  gap >= 12 dB, or >= 8 dB with an odd sequence number), jam-suspect (>= 2 known APs on a channel silent for 3 sweeps), event ring (48),
  smoothed attack RSSI for hunting, nearby-network table (32), default report channel (attacked channel, else strongest router).
- main/main.c: promiscuous sniffer + channel hop task (250 ms dwell, holds while frames arrive), maintenance task (LED, BOOT button,
  NVS persistence at most every 60 s), SoftAP "DeauthDetector" / password "detector123" + HTTP dashboard at http://192.168.4.1 in REPORT mode.
  Endpoints: / , /api/status, /api/events, /api/aps, /api/time, /api/channel, /api/resume, /api/clear.
- main/index.html: dashboard (live dBm needle + trend, nearby networks with tap-to-select channel, channel picker, log with victim network name,
  copy report, CSV, clear). SSIDs are rendered with textContent / HTML escaping. Phone sends its clock to /api/time.
- test/test_detector.c: unit tests of detector.c. test/test_handlers.c + host_stubs.c + stubs/: compile the real main.c on a PC against fake ESP-IDF
  calls (hop_step, maint_once, enter_report/scan, refine_attack_channel, all HTTP handlers, NVS save/restore). Both run in CI before the ESP build.
- .github/workflows/build.yml: unit tests, idf.py build (espressif/idf:v5.2.2 container), merge to one 4 MB image `full-flash-0x0.bin`,
  publish to release tag `latest` (+ build.log). Docs-only pushes do not trigger it.
- tools/ckpt.sh: checkpoint + git + Downloads copy. tools/ci_status.sh: waits for the build, downloads firmware, verifies SHA-256.

## Controls
LED (GPIO2): short heartbeat every 2 s = scanning. Double flash every 2 s = an attack/jam event happened that the user has not looked at yet
(cleared by opening the log or leaving report mode). Slow even blink = report mode. Fast blink = attack running; blink rate rises with attack
signal strength (Geiger counter for walking). BOOT button short press: toggle SCAN <-> REPORT.

## Self-audit notes (update 2)
Found and fixed: (1) a strong attacker is also heard on the neighbouring channels and deauth frames have no channel tag, so the attack could be logged
one or two channels off, with a weaker RSSI and a wrong "forged" verdict. Now: leaked frames are never judged against the router baseline, and after
1.5 s of attack the hop task listens 0.3 s each on centre-2..centre+2, keeps the strongest (2 dB hysteresis) and corrects the event (once per attack).
(2) sniffer callback now never drops a frame whose channel field is odd (falls back to the tuned channel). (3) hop and maintenance loops were refactored
into hop_step / maint_once so they could be tested. Verified on a PC only: the radio is a simulated model (neighbours hear fewer, weaker frames), real
RF behaviour is unconfirmed until it runs on the board.

## Self-audit notes (update 1)
Found and fixed: (1) beacons heard on a neighbouring channel (leakage) were counted for that channel and averaged into the RSSI baseline.
That could cause false "forged" verdicts and false jam-suspect events. Now a beacon only counts on its own channel (DS Parameter Set).
(2) Nothing told the user about an event that happened while nobody watched: added the double-flash LED pattern. (3) Dashboard had no
list of networks / victim network name and the report-mode start channel was arbitrary: added nearby networks and a better default.
Checked and OK: locking, buffer sizes, bounds checks (ASAN), JSON/HTML escaping of SSIDs, NVS write rate.

## Honest limits (keep telling the user)
- Source MAC of a deauth is forged; only RSSI and sequence hints separate real from forged. Not proof.
- Location = rough direction by RSSI (walk and watch), several meters of error indoors. Exact tracing needs several nodes or directional gear.
- Jam-suspect also fires when APs are simply switched off. Pure RF noise jamming is only guessed indirectly.
- While holding on an attacked channel the detector does not scan other channels.
- Not built: beacon-flood and evil-twin detection, captive portal (Android shows "no internet"), multi-node trilateration.
- Neighbour-channel correction is tested against a simulated radio only. Nothing has run on real hardware yet. Biggest unknown: whether this ESP32 + IDF delivers deauth frames in promiscuous mode (test: counters on the dashboard).
- Testing against a real attack must only happen on the user's own network and devices.

## Next steps
1. Apply update 1, wait for green build (tools/ci_status.sh), fix any compile errors from build.log.
2. Flash full-flash-0x0.bin at offset 0x0 with the ESP32 Flash/Erase app, check LED heartbeat, BOOT button, dashboard, nearby networks.
3. Reception test: set the router's channel in report mode, disconnect/reconnect another phone, the deauth/disassoc counters must increase.
4. Calibrate thresholds in detector.h on real traffic (false alarms from normal router behaviour).
5. Optional: beacon-flood / evil-twin detection; Phase 3 several boards sending RSSI over ESP-NOW for trilateration (3+ boards).

## Resume prompt for a new chat
"Deauth detector project: read HANDOVER.md and CHECKPOINTS.md (attached from Downloads/deauth-detector) and the source zip, then continue from the last checkpoint. Reply in Hinglish. Every Termux command must auto-copy its output to the clipboard."

## Latest checkpoints (auto-filled by tools/ckpt.sh)
<!-- CKPT-START -->
- 28 Nov 2026  Phase 1+2 source written (detector logic, 84 host tests pass, firmware main.c, dashboard, CI). Not compiled for ESP32 yet, not flashed yet.
- 28 Nov 2026, 11:54:40 PM  Imported Phase 1+2 source from chat zip, first push, Actions build pending
- 28 Nov 2026, 11:58:36 PM  Repo is Ibneilyas124-esp32-deauth-detector: remote and scripts updated, first push
- 29 Nov 2026, 12:01:29 AM  Actions result for 53b1aa3: ci_status exit 1
- 29 Nov 2026, 12:15:08 AM  Update 1 (v1.1.0) after self-audit: beacon leakage fix, nearby networks, unseen-event LED, default channel; 103 host tests
- 29 Nov 2026, 12:17:50 AM  Actions result for 5f657f3: ci_status exit 1
- 29 Nov 2026, 08:25:40 AM  Fixed ci_status.sh (SHA check matched the ls line, now skips tools commits) and build.yml ignores tools/**; build 5f657f3 green, firmware verified, exit 0 [skip ci]
- 29 Nov 2026, 02:20:01 PM  Update 2 (v1.2.0) second audit: neighbour-channel refine, leakage-safe verdicts, testable hop/maint loops; 123+102 host tests, 38 browser checks
- 29 Nov 2026, 02:22:29 PM  Actions result for 2f1b4e6: ci_status exit 0
- 29 Nov 2026, 09:39:39 PM  Fix unsigned wrap when last_ms is slightly ahead of now (det_elapsed clamp, 11 sites)
- 29 Nov 2026, 09:43:17 PM  Actions result for 0a9c612: ci_status exit 0
- 29 Nov 2026, 09:45:35 PM  Clamp last two elapsed-time subtractions (event duration, status duration)
<!-- CKPT-END -->
