# PakSafe+ — Multi-Channel Threat Detection & Prevention System

**Tagline:** Smarter Detection. Safer Decisions.
**Course:** Information Security — **Instructor:** Mr. Arsal Jabbar
**Submitted by:** Mahkash Javed (individual project)

PakSafe+ checks a suspicious link, QR code, message, email or file **before** you click, open or pay. It gives a risk score (0–100), a Low / Medium / High level, the reasons in plain language, and what to do next.

---

## How to run it (2 ways)

### Easiest — double-click `index.html`
Open the folder and double-click `index.html`. The app opens in your browser and all four scanners work.

> Note: opening from the file works, but the **camera**, **Share to PakSafe** and **file SHA-256 hashing** need a local server (browsers block them on `file://`). Use the launcher below for the full app.

### Full app — double-click `run.bat` (Windows) or run `./run.sh` (Linux/Mac)
1. Double-click **`run.bat`** (Windows) or run **`./run.sh`** in a terminal (Linux/Mac).
2. It starts a small local server and opens **http://localhost:8000/index.html** in your browser.
3. Keep the black window open while you use the app. Press `Ctrl+C` in it to stop the server when you are done.

**Requirements:** nothing to install. A modern browser (Chrome or Edge is best). Python is needed only for the local server — if Python is missing, `run.bat` opens `index.html` directly instead.

---

## What the app does (all real, all offline)

| Feature | What it really does |
|---|---|
| **URL Scanner** | Checks punycode/homograph tricks, bare IP hosts, look-alike brands (JazzCash, Easypaisa, HBL, UBL, Google, Facebook, PTA, FIA, TCS…), URL shorteners, suspicious TLDs, `@` tricks, `http` login pages, too many subdomains, scam keywords, very long links. |
| **QR Scanner** | Camera scan (BarcodeDetector, with vendored jsQR as fallback) or upload a QR photo. The link inside is checked with the same URL Scanner. |
| **Message & Email Analyzer** | Finds urgency/threats, OTP/password requests, impersonation, fake prizes, jobs, scholarships, courier and shopping scams — in **English and Roman Urdu**. Links inside the message are scored too. Includes BEC (Business Email Compromise) detection. |
| **File Check** | File type checks (double extension, `.exe`/`.apk`/`.scr`, macro documents, archives, PDFs), SHA-256 hash (Web Crypto), and YARA-like pattern scan of small text files. The file is **never executed**. |
| **Risk score** | One shared scoring engine: weighted indicators → 0–100 + Low/Medium/High + confidence + plain-language explanation + recommended action. |
| **Share to PakSafe** | Web Share Target in `manifest.json` — share a link, text **or a file** from WhatsApp/Messenger/Instagram/Chrome to PakSafe+. Needs the installed app (localhost/HTTPS). |
| **History** | Recent scans saved on this device only (localStorage), with a clear-history button. |
| **PWA** | Installable: `manifest.json` + service worker caching the app shell. Works offline after the first visit. |

---

## Scoring weights (so the teacher can see how it works)

**URL Scanner** — starts at 5 (no link is ever “0% risk”):
- Bare IP host +35 · Punycode / non-ASCII +30 · Look-alike brand (substring or ≤2-letter typo) +35
- `@` in URL +25 · URL shortener +15 · Suspicious TLD +15 · `http` + login page +20 (http alone +10)
- 5+ subdomains +10 · 1–2 scam keywords +10, 3+ keywords +20 · Very long URL +10

**Message Analyzer** — starts at 5:
- OTP / password request +25 · Personal/bank details +20 · Urgency +15 · Account-block threat +15
- Police/legal fear +15 · Prize/lottery +20 · Impersonation +15 · Courier +15 · Job offer +20, joining fee +15
- Scholarship +20 · Shopping +10 · Payment/bank-change +20 · BEC (executive + secret payment) +30
- Link inside the message: +30% of the link’s own score
- **Combination bonus +15:** secret information asked AND pressure to act fast

**File Check** — starts at 5:
- Dangerous type (`.exe`, `.apk`, `.scr`, `.bat`, `.js`, `.ps1`…) +40 · Double extension +35
- Macro document (`.docm`, `.xlsm`) +30 · HTML file +20 · Archive +15 · PDF caution +10
- YARA-like pattern found in a small text file +15 each (max +30) · Very large file +5

**Levels:** 0–29 Low (green) · 30–69 Medium (amber) · 70–100 High (red).
**Confidence:** 60% (no signs) · 75% (1 sign) · 85% (2 signs) · 92% (3+ signs).

---

## What is real vs what needs a key

**Real and working now (no key, no internet):** all four scanners, the scoring engine, QR decoding, SHA-256 hashing, history, Share Target (links, text and files), PWA install.

**Live lookup (needs a free key — see below):** Google Safe Browsing. When a key is saved in Settings, every URL scan also checks Google's live database and the result card shows "flagged as …" / "not flagged" / "lookup failed". If the lookup fails for any reason, the card says so honestly and the local analysis still stands. The app never claims a live lookup ran unless Google actually answered.

**VirusTotal:** its API does not accept requests directly from a browser, so there is no VirusTotal key field — file hashes can be checked on the VirusTotal website from the link shown with each file result (no key needed to search a hash).

## Get a free Google Safe Browsing key (about 10 minutes)

The key is free (10,000 lookups per day, no billing needed, non-commercial use).

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and sign in with a Google account.
2. At the top, click the project dropdown → **New Project** → give it a name (e.g. `paksafe-plus`) → **Create**. Wait for it to finish, then make sure it is the selected project.
3. Left menu → **APIs & Services → Library** → search **Safe Browsing API** → open it → **Enable**.
4. Left menu → **APIs & Services → Credentials** → **+ Create Credentials → API key**. Copy the key that appears.
5. (Recommended) On the key, click **Restrict key → API restrictions → Restrict key → Safe Browsing API only → Save**.
6. In PakSafe+, scroll to **Settings → Google Safe Browsing API key** → paste the key → **Save key on this device**.
7. Scan any URL — the result card will now show the Google Safe Browsing outcome under "Threat intelligence". To test the failure path, paste a wrong key: the card must say "lookup failed" while the local score still shows.

## Roadmap — planned next steps

- **Sandbox detonation:** run suspicious files in an isolated sandbox and report what they do (needs a backend server).
- **On-device ML model:** a small text-classification model (DistilBERT / TensorFlow Lite) for message analysis, alongside the explainable rules.
- **BEC header analysis:** SPF / DKIM / DMARC and reply-to checks on full email headers.
- **Visual brand-impersonation check:** compare a page screenshot with the real brand's site.

Automatic monitoring of WhatsApp/Messenger/Instagram is not on the roadmap — those chats are end-to-end encrypted and have no official API for reading personal chats. Share to PakSafe is the way those apps connect to PakSafe+.

---

## Honest limits

- A risk score is an **assessment**, not proof that something is safe or malicious.
- No system detects every phishing attack or malware sample.
- BEC checks are stronger with full email headers — a copied message may not have them.
- Shortened links hide the real destination; the scanner says so instead of guessing.
- Redirect following can be blocked by the browser (CORS) — the app reports that honestly.

---

## 2-minute demo (for the presentation)

1. **URL:** click “⚠️ Suspicious example” → fake JazzCash prize link scores **High** with the reasons listed. Then click “✅ Safe example” → google.com scores **Low**.
2. **QR:** click “⚠️ Suspicious QR” → the QR decodes to the same fake link and scores **High**.
3. **Message:** click “⚠️ Roman Urdu prize + OTP scam” → High risk, category “Prize / lottery scam”. Then “✅ Safe message” → Low.
4. **File:** click “⚠️ Double extension” → `invoice.pdf.exe` scores **High** (double extension + executable).
5. Show **History** — all four scans are listed.

---

## Tests

- **In the browser:** open `tests.html` — 46 checks, pass/fail shown on the page.
- **In Node:** `node run-tests.js` — same 46 checks in the terminal, plus a wording check that keeps the product language professional.
- Results are recorded in `TEST_LOG.md`.

## Update the live site (after changing files)

The live site is GitHub Pages (repo `mahkash-javed/paksafe-plus`, branch `main`).
1. On GitHub, open the repo → **Add file → Upload files** → drag in the changed files (same folder structure as before — `index.html` at the root, `assets/`, `screenshots/`, `vendor/` as folders) → **Commit changes**. (Or re-upload the whole folder the same way.)
2. Wait 1–3 minutes for GitHub Pages to rebuild, then open https://mahkash-javed.github.io/paksafe-plus/ and hard-refresh (Ctrl+Shift+R).
3. **Reinstall the app on your phone and laptop** (uninstall the old installed app first, then install again from the live link) — the Share Target change only takes effect after a fresh install.
4. **Retest:** scan the suspicious URL example (local score must still be High), save a test key and scan again (a wrong key must show "lookup failed", local score unchanged), share a link and a file from WhatsApp to PakSafe+ (both must open the right scanner).

## Files

| File | What it is |
|---|---|
| `index.html` | The app page (all four scanners + history + settings) |
| `styles.css` | All styling (mobile-first) |
| `app.js` | Page logic: tabs, camera, QR, file hashing, history, share target |
| `engine.js` | The analysis engine (URL / message / file scoring) — also runs under Node |
| `tests.js` / `tests.html` / `run-tests.js` | The 46 automated tests (browser + Node) |
| `vendor/jsQR.js` | QR decoder library (vendored locally — no CDN needed) |
| `manifest.json` / `service-worker.js` | PWA: install + offline + Share Target |
| `favicon.ico` | Browser tab icon (same logo as the app icons) |
| `assets/` | App icons + demo QR code images (safe + suspicious) |
| `run.bat` / `run.sh` | Launchers (local server on http://localhost:8000) |
| `screenshots/` | Screenshots from the verified test run |

## Project

- **Proposal:** see `../paksafe-plus-final-proposal/paksafe-plus-final-proposal.pdf`
- **MITRE ATT&CK mapping:** Phishing T1566 · Malicious file T1204.002
- **Report a scam:** PTA 0800-55055 · NCCIA / FIA Cybercrime
