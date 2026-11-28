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
- Every move is saved to the phone's Downloads/deauth-detector/ (HANDOVER.md, CHECKPOINTS.md, README.md, source zip) so work continues in another chat after the limit ends.
- Times shown to the user use 12-hour AM/PM.

## Status
See the checkpoint list at the bottom. Phase 1+2 source is written and the pure-C detector logic passes 84 host unit tests
(also a mutation check: breaking the logic makes tests fail). main.c / index.html were NOT compiled against real ESP-IDF yet:
the first GitHub Actions build (ESP-IDF v5.2.2 container) is the first real compile. Nothing is flashed or tested on hardware yet.

## Architecture
- main/detector.c, detector.h: all logic, no ESP-IDF calls. Frame parsing (mgmt type, subtype 0xC0 deauth, 0xA0 disassoc, 0x80 beacon),
  flood window (8 frames / 1 s = attack, quiet 3 s = ended), protected (PMF) frames ignored for flooding, spoof fingerprint
  (claimed-AP frames vs the AP's beacon RSSI baseline: gap >= 12 dB, or >= 8 dB with an odd sequence number), jam-suspect
  (>= 2 known APs on a channel silent for 3 sweeps), event ring (48) , hunting RSSI (smoothed).
- main/main.c: promiscuous sniffer + channel hop task (250 ms dwell, holds while frames arrive), maintenance task (LED, BOOT button,
  NVS persistence at most every 60 s), SoftAP "DeauthDetector" / password "detector123" + HTTP dashboard at http://192.168.4.1 in REPORT mode.
- main/index.html: dashboard (live dBm needle + trend, channel picker, log, copy report, CSV, clear). Phone sends its clock to /api/time.
- test/test_detector.c: host tests, run in CI before the ESP build.
- .github/workflows/build.yml: unit tests, idf.py build, merge to one 4 MB image `full-flash-0x0.bin`, publish to release tag `latest` (+ build.log).
- tools/ckpt.sh: checkpoint + git + Downloads copy. tools/ci_status.sh: waits for the build, downloads firmware, verifies SHA-256.

## Controls
LED (GPIO2): short heartbeat every 2 s = scanning. Slow even blink = report mode. Fast blink = attack; blink rate rises with attack signal strength (Geiger counter for walking).
BOOT button short press: toggle SCAN <-> REPORT.

## Honest limits (keep telling the user)
- Source MAC of a deauth is forged; only RSSI and sequence hints separate real from forged. Not proof.
- Location = rough direction by RSSI (walk and watch), several meters of error indoors. Exact tracing needs several nodes or directional gear.
- Jam-suspect also fires when APs are simply switched off. Pure RF noise jamming is only guessed indirectly.
- While holding on an attacked channel the detector does not scan other channels.
- Testing against a real attack must only happen on the user's own network and devices.

## Next steps
1. Push repo, wait for green build (tools/ci_status.sh), fix any compile errors from build.log.
2. Flash full-flash-0x0.bin at offset 0x0 with the ESP32 Flash/Erase app, check LED heartbeat, BOOT button, dashboard.
3. Calibrate thresholds in detector.h on real traffic (false alarms from normal router behaviour).
4. Optional Phase 3: several boards sending RSSI over ESP-NOW for trilateration (needs 3+ boards).

## Resume prompt for a new chat
"Deauth detector project: read HANDOVER.md and CHECKPOINTS.md (attached from Downloads/deauth-detector) and the source zip, then continue from the last checkpoint. Reply in Hinglish. Every Termux command must auto-copy its output to the clipboard."

## Latest checkpoints (auto-filled by tools/ckpt.sh)
<!-- CKPT-START -->
- 28 Nov 2026  Phase 1+2 source written (detector logic, 84 host tests pass, firmware main.c, dashboard, CI). Not compiled for ESP32 yet, not flashed yet.
- 28 Nov 2026, 11:54:40 PM  Imported Phase 1+2 source from chat zip, first push, Actions build pending
- 28 Nov 2026, 11:58:36 PM  Repo is Ibneilyas124-esp32-deauth-detector: remote and scripts updated, first push
- 29 Nov 2026, 12:01:29 AM  Actions result for 53b1aa3: ci_status exit 1
<!-- CKPT-END -->
