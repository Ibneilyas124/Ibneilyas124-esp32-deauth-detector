# ESP32 Deauth Detector

Detects WiFi deauthentication / disassociation floods (the usual "WiFi jammer" attack) with only an ESP32 DevKit V1.
It also checks whether the frames really come from your router, and gives a live signal meter to walk towards the source.

## Flash (Android, no PC)
Download `full-flash-0x0.bin` from the latest release (or from Downloads/deauth-detector after `tools/ci_status.sh`),
open the ESP32 Flash/Erase app, flash it at offset `0x0`. Note: this replaces whatever firmware is on the board.

## Use
- Power the board. LED heartbeat (short flash every 2 s) = scanning channels 1 to 13.
- When an attack is seen the detector stays on that channel and the LED blinks fast. Stronger attack signal = faster blinking.
- Double flash every 2 s = something happened while nobody was watching (attack or channel silence). Open the log to clear the signal.
- Press BOOT once = report mode (slow even blink). Connect your phone to WiFi `DeauthDetector`, password `detector123`,
  open `http://192.168.4.1`. Android may say "no internet": choose to stay connected.
- The page shows the live attack signal, nearby networks (tap one to listen on its channel), the log with the name of the
  attacked network, and buttons to copy the report or download a CSV.
- Press BOOT again, or use the button on the page, to go back to scanning.
- If the page does not open, switch mobile data off for a moment: some phones send traffic for a WiFi without internet over mobile data.

## Which channel was attacked
A strong attacker is also heard, weaker, on the channels next to its own, and deauth frames carry no channel tag. So after an attack
has run for about 1.5 s the detector listens for 0.3 s each on the two channels on either side, keeps the strongest one, and
corrects the log. Frames that were only heard through a neighbouring channel are never compared with the router's signal.

## Walking towards the source (fox hunting)
1. Attack running, board in report mode, dashboard open, pick the attacked channel.
2. Walk slowly with the board and phone. Pause 5 seconds at each spot and watch the dBm number and the trend line.
3. Closer to -30 dBm means nearer. Body, walls and orientation change it by 5 to 10 dB, so confirm from two sides.
4. This gives a direction and a rough area, not an exact position.

## What the verdicts mean
- Likely forged: most deauth frames claiming to be your router arrived at a very different strength than the router's own beacons (or with odd sequence numbers).
- Mixed evidence / Looks like the real router: the attacker may be physically close to the router, or the router itself sent them. Not proof either way.
- Channel went silent: known routers stopped being heard for several sweeps. Possible radio jamming, but also a switched-off router.
- Protected frames: if the router uses 802.11w (PMF), forged deauth frames are ignored by devices. Turning PMF on in the router is the real fix.

## Tuning
All thresholds are in `main/detector.h` (alert frames per second, spoof RSSI gap, quiet time, jam sweeps).

## Build and test
Three test layers run in every build: unit tests of the detection logic (`test/test_detector.c`), a test that compiles the real
`main/main.c` against fake ESP-IDF calls and exercises hopping, BOOT button, LED patterns, persistence, every HTTP handler and the
JSON they return (`test/test_handlers.c`), and the ESP-IDF build itself.
Push to GitHub. The workflow runs the host unit tests (`test/test_detector.c`), builds with ESP-IDF v5.2.2 and publishes
`full-flash-0x0.bin` and `build.log` to the `latest` release. Locally on a PC:
`gcc -std=c11 -Wall -Wextra -I main -o t test/test_detector.c main/detector.c && ./t`
