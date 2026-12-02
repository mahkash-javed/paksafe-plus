# PakSafe+ — TEST_LOG.md

How this app was tested, what passed, and what is still honest.
Test date: 2 December 2026. Tested from clean copies of the exact folder
the user receives (copied to /tmp, never the working folder).

## 1. Automated tests — 38 checks (engine)

Command (from a clean copy): `node run-tests.js`
Same checks also run in the browser: open `tests.html`.

| Area | Checks | Result |
|---|---|---|
| URL scanner (safe, official site, look-alike, typo, IP host, shortener, punycode, http login, @ trick, subdomains, long URL, suspicious TLD, invalid + empty input) | 14 | 14 passed |
| Risk-level boundaries (0, 29, 30, 69, 70, 100) | 6 | 6 passed |
| Message analyzer (Roman Urdu prize+OTP scam, OTP threat, BEC email, safe message, courier scam, job scam, English threat, link extraction, empty input) | 9 | 9 passed |
| File checker (double extension, .apk, .docm, .jpg, .txt, .zip, YARA patterns found, YARA clean, PDF note) | 9 | 9 passed |
| **TOTAL** | **38** | **38 passed, 0 failed** |

Two real bugs were found and fixed during testing (before delivery):
1. Official JazzCash site (`jazzcash.com.pk`) was wrongly flagged as “looks like Jazz” — the brand check matched “jazz” inside “jazzcash”. Fixed: longest brand name wins, and typo-check runs first. Retest: official site is Low risk.
2. OTP + threat message scored 60 (Medium) instead of High — the engine counted the threat rule once. Fixed: a +15 combination bonus when secret information is asked for AND pressure is applied. Retest: the message scores High.
3. A QR decoding bug was found by code review before the browser run: `decodeFromCanvas` returned early when BarcodeDetector existed, so jsQR never ran for uploaded images. Fixed: jsQR runs first. Retest: demo QR images decode in the browser (see screenshots).

## 2. Live browser run (Playwright + Chromium, localhost)

Server: `python3 -m http.server` on the clean copy. Viewport 420×950 (phone size).
10 interaction checks, all passed, zero JavaScript errors on any page:

| # | Check | Result |
|---|---|---|
| 1 | URL suspicious demo → High risk (80/100, JazzCash look-alike) | PASS |
| 2 | URL safe demo → Low risk (google.com) | PASS |
| 3 | QR suspicious demo decodes → High risk | PASS |
| 4 | QR safe demo decodes → Low risk | PASS |
| 5 | Message Roman Urdu scam → High risk, OTP / account-takeover | PASS |
| 6 | Message BEC demo → Business Email Compromise | PASS |
| 7 | File double-extension demo → High risk + SHA-256 shown | PASS |
| 8 | History lists URL, QR, Message and File scans | PASS |
| 9 | `tests.html` in the browser → 38 passed, 0 failed | PASS |
| 10 | Share Target `?url=` opens and auto-scans | PASS |

Screenshots (in `screenshots/`): `01-url.png`, `02-qr.png`, `03-message.png`,
`04-file.png`, `05-history.png`, `06-tests.png`.

Note: one check initially “failed” only because the check script looked for
capital “Prize” while the page shows category “OTP / account-takeover scam”
with “prize” in the indicators — correct behaviour (the message asks for an
OTP, which is the more dangerous category). Re-checked case-insensitively: PASS.

## 3. Launchers

- `run.sh` (Linux/Mac): tested from a clean copy — server starts, all pages
  return HTTP 200, and Ctrl+C (SIGINT) stops the server cleanly (no leftover
  process). Note: sending SIGINT to a *backgrounded* copy is ignored by the
  shell — that is a shell rule, not an app bug; in a real terminal (foreground)
  Ctrl+C works as tested.
- `run.bat` (Windows): could NOT be executed on this Linux machine. Verified
  by reading: commands are standard batch (`where python`, `start`,
  `python -m http.server 8000`, `pause`). The script ends with `pause` so the
  window stays open and errors stay visible. If Python is missing it opens
  `index.html` directly and explains what needs the server. **First Windows run
  by the user is still untested — see README.**

## 4. What was NOT tested (honest)

- **Camera scan on a real phone** — tested only with uploaded/demo QR images in
  the desktop browser. The camera path uses standard `getUserMedia` +
  BarcodeDetector/jsQR, but a real phone test is still needed.
- **run.bat on Windows** — see above.
- **Threat-intelligence lookups** — no API keys exist, so no live lookups ran.
  The app correctly shows “not configured — local analysis only”.
- **PWA install / offline** — service worker is registered on localhost; the
  install prompt was not tested on a real phone.
- **Share Target from WhatsApp** — the `?url=` / `?text=` launch path was
  tested in the browser; a real share from WhatsApp on Android was not.

## 5. Files shipped (in the ZIP)

`index.html`, `styles.css`, `app.js`, `engine.js`, `tests.js`, `tests.html`,
`run-tests.js`, `manifest.json`, `service-worker.js`, `run.bat`, `run.sh`,
`README.md`, `TEST_LOG.md`, `vendor/jsQR.js`, `assets/` (icons + demo QR
images), `screenshots/` (6 screenshots). No `node_modules`, no build step.
