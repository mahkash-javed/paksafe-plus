# PakSafe+ — TEST_LOG.md

How this app was tested, what passed, and what is still honest.
Test date: 2 December 2026. Tested from clean copies of the exact folder
the user receives (copied to /tmp, never the working folder).

## 1. Automated tests — 46 checks (engine)

Command (from a clean copy): `node run-tests.js`
Same checks also run in the browser: open `tests.html`.
`run-tests.js` also runs a wording check that keeps the product language professional.

| Area | Checks | Result |
|---|---|---|
| URL scanner (safe, official site, look-alike, typo, IP host, shortener, punycode, http login, @ trick, subdomains, long URL, suspicious TLD, invalid + empty input) | 14 | 14 passed |
| Risk-level boundaries (0, 29, 30, 69, 70, 100) | 6 | 6 passed |
| Message analyzer (Roman Urdu prize+OTP scam, OTP threat, BEC email, safe message, courier scam, job scam, English threat, link extraction, empty input) | 9 | 9 passed |
| File checker (double extension, .apk, .docm, .jpg, .txt, .zip, YARA patterns found, YARA clean, PDF note) | 9 | 9 passed |
| Google Safe Browsing lookup (mock fetch: flagged match, clean, network failure falls back to local analysis, HTTP 400 bad key) | 4 | 4 passed |
| Share Target launch parsing (`?url=`, `?text=`, `?shared=file`, empty query) | 4 | 4 passed |
| **TOTAL** | **46** | **46 passed, 0 failed** |

Two real bugs were found and fixed during testing (before delivery):
1. Official JazzCash site (`jazzcash.com.pk`) was wrongly flagged as “looks like Jazz” — the brand check matched “jazz” inside “jazzcash”. Fixed: longest brand name wins, and typo-check runs first. Retest: official site is Low risk.
2. OTP + threat message scored 60 (Medium) instead of High — the engine counted the threat rule once. Fixed: a +15 combination bonus when secret information is asked for AND pressure is applied. Retest: the message scores High.
3. A QR decoding bug was found by code review before the browser run: `decodeFromCanvas` returned early when BarcodeDetector existed, so jsQR never ran for uploaded images. Fixed: jsQR runs first. Retest: demo QR images decode in the browser (see screenshots).

## 2. Live browser run (Playwright + Chromium, localhost)

Server: `python3 -m http.server` on the clean copy. Viewport 420×950 (phone size).
16 interaction checks, all passed, zero JavaScript errors on any page:

| # | Check | Result |
|---|---|---|
| 1 | Manifest share_target is POST multipart with a `files` param | PASS |
| 2 | No banned wording on the rendered page | PASS |
| 3 | No VirusTotal key field in Settings (only the Safe Browsing key field) | PASS |
| 4 | Service worker registered | PASS |
| 5 | `tests.html` in the browser → 46 passed, 0 failed | PASS |
| 6 | URL suspicious demo still High 80 with no key | PASS |
| 7 | GSB note says “not configured” (no key) | PASS |
| 8 | Dummy Safe Browsing key → honest “lookup failed” note on the result card | PASS |
| 9 | Dummy key → local score still High 80 (fallback works) | PASS |
| 10 | Dummy key → the page never claims a live lookup ran | PASS |
| 11 | Share Target `?url=` opens and auto-scans | PASS |
| 12 | Service worker saves a POST-shared file into the share cache | PASS |
| 13 | Shared file opens the file check (invoice.pdf.exe, High 80, filename shown) | PASS |
| 14 | QR suspicious demo still High | PASS |
| 15 | Message scam demo still High | PASS |
| 16 | Zero JS errors on any page | PASS |

Earlier browser run (same build, before this update): 10 interaction checks,
all passed — URL safe demo Low, QR suspicious High / safe Low, message Roman
Urdu scam High, message BEC demo, file double-extension High + SHA-256 shown,
History lists URL, QR, Message and File scans, `tests.html` 46/46, Share Target
`?url=` auto-scan.

Screenshots (in `screenshots/`): `01-url.png`, `02-qr.png`, `03-message.png`,
`04-file.png`, `05-history.png`, `06-tests.png`.

Three small things found and fixed during this browser run:
1. The browser asked for `/favicon.ico` and got a 404 (console error). Fixed:
   a real `favicon.ico` (from the app logo) was added at the app root and to
   the service-worker cache. Retest: no 404, zero console errors.
2. The file result card did not show which file was checked — after sharing a
   file the user saw “Malicious file risk 80/100” but not the filename. Fixed:
   the card now shows “Checked file: invoice.pdf.exe”. Retest: filename
   visible on the shared-file result.
3. The Safe Browsing failure note repeated itself (“lookup failed (Lookup
   failed …) — local analysis only”). Fixed: the engine now returns only the
   cause (“Network error (Failed to fetch)”, “Lookup timed out”, HTTP status),
   and the result card adds the “lookup failed … — local analysis only”
   wording once. Retest: the note reads “Google Safe Browsing lookup failed
   (Network error (Failed to fetch)) — local analysis only.”

Note: this test VM routes browser traffic through an egress proxy that
refuses direct tunnels to googleapis.com, so the browser's Safe Browsing
request fails with `ERR_TUNNEL_CONNECTION_FAILED`. That is a limitation of
this test machine, not of the app — `curl` reaches the real Safe Browsing
endpoint fine, and the app's graceful-failure path (honest note + local
analysis) is exactly what was exercised. On a real laptop/phone the browser
reaches Google directly.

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
- `run.bat` (Windows): tested by the user on her own laptop on 2 December
  2026 — Python 3.15.2 installed, `run.bat` started the local server, the
  app opened at http://localhost:8000, and all four scanners worked (18
  screenshots, every score matching the expected values). The script ends
  with `pause` so the window stays open and errors stay visible. If Python
  is missing it opens `index.html` directly and explains what needs the
  server.

## 4. What was NOT tested (honest)

- **Camera scan on a real phone** — tested only with uploaded/demo QR images in
  the desktop browser. The camera path uses standard `getUserMedia` +
  BarcodeDetector/jsQR, but a real phone test is still needed.
- **Google Safe Browsing with a real key** — the lookup code was tested with a
  dummy key and mock fetches (flagged / clean / network failure / HTTP 400 all
  behave correctly: failure shows an honest note and local analysis still
  stands). No real key exists yet, so no real lookup has run.
- **PWA install / offline on a real phone** — service worker is registered on
  localhost; the install prompt was not tested on a real phone.
- **Share Target from WhatsApp on a real phone** — the `?url=` / `?text=` launch
  path and the `?shared=file` launch path were both tested in the browser,
  including the service worker saving a POST-shared file into the share cache
  (see section 2). A real share from WhatsApp on Android — link, text and
  file — was not tested yet. File sharing needs the freshly installed app
  (the manifest change only takes effect after uninstall + reinstall).

## 5. Files shipped (in the ZIP)

`index.html`, `styles.css`, `app.js`, `engine.js`, `tests.js`, `tests.html`,
`run-tests.js`, `manifest.json`, `service-worker.js`, `favicon.ico`, `run.bat`, `run.sh`,
`README.md`, `TEST_LOG.md`, `vendor/jsQR.js`, `assets/` (icons + demo QR
images), `screenshots/` (6 screenshots). No `node_modules`, no build step.
