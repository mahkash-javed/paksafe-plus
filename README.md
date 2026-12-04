# PakSafe+ — Multi-Channel Threat Detection & Prevention System

**Smarter Detection. Safer Decisions.**

PakSafe+ checks a suspicious link, QR code, message, email, or file **before** you click, open, or pay. It returns a 0–100 risk score, a Low/Medium/High rating, plain-language reasons, and a recommended action — all offline, with no data sent anywhere unless you enable a live lookup.

**Live demo:** https://mahkash-javed.github.io/paksafe-plus/
**Built by:** Mahkash Javed

![PakSafe+ — URL Scanner](screenshots/01-url.png)

---

## Features

| Feature | What it does |
|---|---|
| **URL Scanner** | Detects punycode/homograph tricks, bare IP hosts, look-alike brands (JazzCash, Easypaisa, HBL, UBL, Google, Facebook, PTA, FIA, TCS, and more), URL shorteners, suspicious TLDs, `@` tricks, `http` login pages, excessive subdomains, scam keywords, and very long links. |
| **QR Scanner** | Camera scan (BarcodeDetector, with vendored jsQR as fallback) or upload a QR image. The embedded link is checked with the same URL Scanner. |
| **Message & Email Analyzer** | Detects urgency/threats, OTP/password requests, impersonation, fake prizes, jobs, scholarships, courier and shopping scams — in **English and Roman Urdu**. Links inside the message are scored too. Includes BEC (Business Email Compromise) detection. |
| **File Check** | File type checks (double extension, `.exe`/`.apk`/`.scr`, macro documents, archives, PDFs), SHA-256 hashing (Web Crypto), and a YARA-like pattern scan of small text files. The file is **never executed**. |
| **Risk score** | One shared scoring engine: weighted indicators → 0–100 + Low/Medium/High + confidence + plain-language explanation + recommended action. |
| **History** | Recent scans saved on this device only (localStorage), with a clear-history option. |
| **PWA** | Installable: `manifest.json` + service worker caching the app shell. Works offline after the first visit. |

---

## Screenshots

| URL Scanner | QR Scanner | Message Analyzer |
|---|---|---|
| ![URL Scanner](screenshots/01-url.png) | ![QR Scanner](screenshots/02-qr.png) | ![Message Analyzer](screenshots/03-message.png) |

| File Check | History | Tests |
|---|---|---|
| ![File Check](screenshots/04-file.png) | ![History](screenshots/05-history.png) | ![Tests](screenshots/06-tests.png) |

---

## How to run it

### Recommended — local server

1. Double-click **`run.bat`** (Windows) or run **`./run.sh`** in a terminal (Linux/macOS).
2. The launcher starts a small local server and opens **http://localhost:8000/index.html** in your browser.
3. Keep the server window open while using the app. Press `Ctrl+C` to stop it.

**Requirements:** a modern browser (Chrome or Edge recommended). Python is needed only for the local server.

### Minimal — open `index.html` directly

Double-clicking `index.html` opens the app in your browser and all four scanners work. The **camera**, **file SHA-256 hashing**, and **Share Target** require a local server (browsers block these on `file://`), so use the recommended method for the full experience.

---

## Scoring methodology

Every scan starts at a baseline of 5 — no item is ever reported as "0% risk."

### URL Scanner

- Bare IP host +35 · Punycode / non-ASCII +30 · Look-alike brand (substring or ≤2-letter typo) +35
- `@` in URL +25 · URL shortener +15 · Suspicious TLD +15 · `http` + login page +20 (http alone +10)
- 5+ subdomains +10 · 1–2 scam keywords +10, 3+ keywords +20 · Very long URL +10

### Message Analyzer

- OTP / password request +25 · Personal/bank details +20 · Urgency +15 · Account-block threat +15
- Police/legal fear +15 · Prize/lottery +20 · Impersonation +15 · Courier +15 · Job offer +20, joining fee +15
- Scholarship +20 · Shopping +10 · Payment/bank-change +20 · BEC (executive + secret payment) +30
- Link inside the message: +30% of the link's own score
- **Combination bonus +15:** secret information requested AND pressure to act fast

### File Check

- Dangerous type (`.exe`, `.apk`, `.scr`, `.bat`, `.js`, `.ps1`…) +40 · Double extension +35
- Macro document (`.docm`, `.xlsm`) +30 · HTML file +20 · Archive +15 · PDF caution +10
- YARA-like pattern found in a small text file +15 each (max +30) · Very large file +5

**Levels:** 0–29 Low · 30–69 Medium · 70–100 High
**Confidence:** 60% (no signs) · 75% (1 sign) · 85% (2 signs) · 92% (3+ signs)

---

## Capabilities & integrations

**Works fully offline, no key, no internet:** all four scanners, the scoring engine, QR decoding, SHA-256 hashing, history, and PWA installation.

**Live lookup (optional, needs a free API key):** Google Safe Browsing. When a key is saved in Settings, every URL scan also checks Google's live database and the result card shows "flagged as …", "not flagged", or "lookup failed". If the lookup fails for any reason, the card says so explicitly and the local analysis still stands. The app never claims a live lookup ran unless Google actually responded.

**VirusTotal:** the VirusTotal API does not accept requests directly from a browser, so there is no VirusTotal key field. File hashes can be checked on the VirusTotal website via the link shown with each file result (no key needed to search a hash).

### Setting up Google Safe Browsing (optional, ~10 minutes)

The key is free (10,000 lookups per day, no billing required, non-commercial use).

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and sign in with a Google account.
2. Click the project dropdown → **New Project** → name it (e.g. `paksafe-plus`) → **Create**. Wait for it to finish, then make sure it is the selected project.
3. **APIs & Services → Library** → search **Safe Browsing API** → open it → **Enable**.
4. **APIs & Services → Credentials** → **+ Create Credentials → API key**. Copy the key.
5. (Recommended) On the key, click **Restrict key → API restrictions → Restrict key → Safe Browsing API only → Save**.
6. In PakSafe+, go to **Settings → Google Safe Browsing API key** → paste the key → **Save key on this device**.
7. Scan any URL — the result card will show the Google Safe Browsing outcome under "Threat intelligence". To verify the failure path, paste a wrong key: the card should say "lookup failed" while the local score still appears.

---

## Roadmap

- **Sandbox detonation:** run suspicious files in an isolated sandbox and report their behavior (requires a backend server).
- **On-device ML model:** a small text-classification model (DistilBERT / TensorFlow Lite) for message analysis, alongside the explainable rules.
- **BEC header analysis:** SPF / DKIM / DMARC and reply-to checks on full email headers.
- **Visual brand-impersonation check:** compare a page screenshot with the real brand's site.
- **Share Target ("Share to PakSafe"):** accept a link, text, or file shared from WhatsApp, Messenger, Instagram, or Chrome via the Web Share Target API. Planned for a future release.

Automatic monitoring of WhatsApp/Messenger/Instagram is not on the roadmap — those chats are end-to-end encrypted and have no official API for reading personal chats.

---

## Limitations & scope

- A risk score is an **assessment**, not proof that something is safe or malicious.
- No system detects every phishing attack or malware sample.
- BEC checks are stronger with full email headers — a copied message may not include them.
- Shortened links hide the real destination; the scanner reports this instead of guessing.
- Redirect following can be blocked by the browser (CORS) — the app reports this explicitly.

---

## Tests

- **In the browser:** open `tests.html` — 46 checks with pass/fail results shown on the page.
- **In Node:** run `node run-tests.js` — the same 46 checks in the terminal.
- Results are recorded in `TEST_LOG.md`.

---

## Project structure

| File | Description |
|---|---|
| `index.html` | The application page (all four scanners + history + settings) |
| `styles.css` | All styling (mobile-first) |
| `app.js` | Page logic: tabs, camera, QR, file hashing, history |
| `engine.js` | Analysis engine (URL / message / file scoring) — also runs under Node |
| `tests.js` / `tests.html` / `run-tests.js` | The 46 automated tests (browser + Node) |
| `vendor/jsQR.js` | QR decoder library (vendored locally — no CDN required) |
| `manifest.json` / `service-worker.js` | PWA: installation + offline support |
| `favicon.ico` | Browser tab icon |
| `assets/` | App icons and demo QR code images (safe + suspicious) |
| `run.bat` / `run.sh` | Launchers (local server on http://localhost:8000) |
| `screenshots/` | Screenshots from the verified test run |

---

## Threat coverage & resources

- **MITRE ATT&CK mapping:** Phishing (T1566) · Malicious File (T1204.002)
- **Report a scam in Pakistan:** PTA 0800-55055 · NCCIA / FIA Cybercrime

---

## License

Released under the MIT License. See [LICENSE](LICENSE) for details.
