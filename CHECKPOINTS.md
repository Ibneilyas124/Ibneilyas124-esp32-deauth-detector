# Checkpoints (newest at the bottom)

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
- 29 Nov 2026, 09:47:33 PM  Fix det_elapsed: clamp only small future skew (not >24d ages); add elapsed test
- 29 Nov 2026, 09:51:49 PM  Actions result for 58db3d8: ci_status exit 0
