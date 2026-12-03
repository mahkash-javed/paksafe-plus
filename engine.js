/* ============================================================================
   PakSafe+ — Analysis Engine (engine.js)
   ----------------------------------------------------------------------------
   This file holds ALL the analysis logic: URL scanner, message analyser and
   file checker. It is pure JavaScript — it does not touch the page, the
   camera or the network. That is why the same file can run:
     - in the browser (index.html / tests.html load it with <script>)
     - in Node.js (run-tests.js loads it with require) for automated tests

   One exception: checkSafeBrowsing() does the live Google Safe Browsing
   lookup, but it never calls fetch itself — the caller passes fetch in,
   so the function stays testable with a mock fetch in Node.

   Scoring idea (simple and explainable):
     - Every suspicious sign adds points to a score from 0 to 100.
     - 0–29  = Low risk (green)    30–69 = Medium risk (amber)
       70–100 = High risk (red)
     - Confidence grows with the number of signs found.
     - A score is an ASSESSMENT, never proof that something is safe or bad.
   ========================================================================== */
(function (root) {
  'use strict';

  /* ------------------------------------------------------------------ */
  /* Helpers                                                             */
  /* ------------------------------------------------------------------ */

  function clampScore(n) {
    if (n < 0) return 0;
    if (n > 100) return 100;
    return Math.round(n);
  }

  function scoreToLevel(score) {
    if (score >= 70) return 'High';
    if (score >= 30) return 'Medium';
    return 'Low';
  }

  // Confidence: the more independent signs we found, the surer we are.
  function computeConfidence(indicatorCount) {
    if (indicatorCount === 0) return 60; // "not enough evidence"
    if (indicatorCount === 1) return 75;
    if (indicatorCount === 2) return 85;
    return 92;
  }

  // Classic edit distance: how many single-letter changes turn a into b?
  // Used to catch typo domains like "jazzcahs" (jazzcash with 2 letters swapped).
  function levenshtein(a, b) {
    a = String(a).toLowerCase();
    b = String(b).toLowerCase();
    var m = a.length, n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    var prev = [], cur = [], i, j;
    for (j = 0; j <= n; j++) prev[j] = j;
    for (i = 1; i <= m; i++) {
      cur[0] = i;
      for (j = 1; j <= n; j++) {
        var cost = (a[i - 1] === b[j - 1]) ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      }
      var tmp = prev; prev = cur; cur = tmp;
    }
    return prev[n];
  }

  // Recommendation text for each risk level (plain language).
  function recommendationFor(level, category) {
    if (level === 'High') {
      return 'Do NOT click, open or pay. Delete the message. If you already clicked, ' +
        'change your password from the OFFICIAL app or website, turn on 2FA, and ' +
        'report it to PTA (0800-55055) or NCCIA (FIA Cybercrime).';
    }
    if (level === 'Medium') {
      return 'Be careful. Do not share your OTP or password. Verify through the ' +
        'official app or helpline before you act' +
        (category ? ' — especially for ' + category + '.' : '.');
    }
    return 'Looks OK on these checks, but stay careful. Check the sender and the ' +
      'official website before paying or sharing personal information.';
  }

  /* ------------------------------------------------------------------ */
  /* Brand list — official domains we compare look-alike domains against */
  /* ------------------------------------------------------------------ */

  var BRANDS = [
    { name: 'JazzCash',  official: 'jazzcash.com.pk' },
    { name: 'Easypaisa', official: 'easypaisa.com.pk' },
    { name: 'HBL',       official: 'hbl.com' },
    { name: 'UBL',       official: 'ubldigital.com' },
    { name: 'Meezan Bank', official: 'meezanbank.com' },
    { name: 'Bank Alfalah', official: 'bankalfalah.com' },
    { name: 'Jazz',      official: 'jazz.com.pk' },
    { name: 'Telenor',   official: 'telenor.com.pk' },
    { name: 'Zong',      official: 'zong.com.pk' },
    { name: 'Ufone',     official: 'ufone.com' },
    { name: 'Google',    official: 'google.com' },
    { name: 'Facebook',  official: 'facebook.com' },
    { name: 'WhatsApp',  official: 'whatsapp.com' },
    { name: 'TCS',       official: 'tcs.com.pk' },
    { name: 'Leopards Courier', official: 'leopardscourier.com' },
    { name: 'PTA',       official: 'pta.gov.pk' },
    { name: 'FIA',       official: 'fia.gov.pk' },
    { name: 'NADRA',     official: 'nadra.gov.pk' }
  ];

  var SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'shorte.st', 'adf.ly'
  ];

  // Top-level domains often abused in scams. (A .xyz site is not proof of
  // a scam — it only adds a few points.)
  var SUSPICIOUS_TLDS = [
    'xyz', 'top', 'click', 'buzz', 'info', 'online', 'site', 'live',
    'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'cam', 'rest', 'quest'
  ];

  // Words that scammers put in fake links.
  var URL_KEYWORDS = [
    'verify', 'urgent', 'suspend', 'prize', 'wallet', 'login', 'secure',
    'account', 'update', 'confirm', 'free', 'winner', 'reward', 'unlock',
    'blocked', 'security', 'bank', 'payment', 'refund', 'claim', 'bonus',
    'suspended', 'locked'
  ];

  /* ------------------------------------------------------------------ */
  /* URL Scanner                                                         */
  /* ------------------------------------------------------------------ */

  function parseUrlSafe(input) {
    var raw = String(input || '').trim();
    if (!raw) return { ok: false, error: 'Please paste a URL first.' };
    var withScheme = raw;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(withScheme)) {
      withScheme = 'https://' + withScheme; // user typed "google.com"
    }
    try {
      var u = new URL(withScheme);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        return { ok: false, error: 'Only http:// and https:// links can be checked.' };
      }
      return { ok: true, url: u, raw: raw };
    } catch (e) {
      return { ok: false, error: 'That does not look like a valid URL.' };
    }
  }

  function analyzeUrl(input) {
    var parsed = parseUrlSafe(input);
    if (!parsed.ok) {
      return { ok: false, error: parsed.error, input: String(input || '') };
    }
    var u = parsed.url;
    var host = u.hostname.toLowerCase();
    var full = (u.hostname + u.pathname + u.search).toLowerCase();
    var indicators = [];
    var score = 5; // small base score: no link is ever "0% risk"

    function add(points, text) {
      score += points;
      indicators.push({ points: points, text: text });
    }

    // 1. Host is a bare IP address, not a domain name. (+35)
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[[0-9a-fA-F:]+\]$/.test(host)) {
      add(35, 'The link goes to a bare IP address (' + host + ') instead of a real domain name. Real companies use domain names.');
    }

    // 2. Punycode / non-ASCII (homograph) — Cyrillic letters that look Latin. (+30)
    if (host.indexOf('xn--') !== -1 || /[^\x00-\x7F]/.test(parsed.raw)) {
      add(30, 'The domain uses punycode / non-English letters (homograph trick). A letter may only LOOK like a real brand letter.');
    }

    // 3. Look-alike brand — checked in two ways (only the first hit counts):
    //    (a) TYPO check: the main label is 1-2 letters away from a brand
    //        (e.g. "jazzcahs" vs "jazzcash"). (b) TOKEN check: a brand name
    //        appears inside a different domain (e.g. "jazzcash" inside
    //        "jazzcash-prize-verify.example"). When two brands match, the
    //        LONGEST name wins — so "jazzcash.com.pk" is JazzCash, not "Jazz".
    var labels = host.split('.');
    var mainLabel = labels.length > 1 ? labels[labels.length - 2] : labels[0];
    var brandFlagged = false;
    for (var i = 0; i < BRANDS.length && !brandFlagged; i++) {
      var brand = BRANDS[i];
      var key = brand.name.toLowerCase().replace(/[^a-z]/g, '');
      var isOfficial = (host === brand.official) || host.endsWith('.' + brand.official);
      if (isOfficial || key.length < 4) continue;
      var dist = levenshtein(mainLabel, key);
      if (dist > 0 && dist <= 2) {
        add(35, 'The domain "' + mainLabel + '" is only ' + dist +
          ' letter(s) away from "' + brand.name + '" — a typo-squatting trick. The real site is ' + brand.official + '.');
        brandFlagged = true;
      }
    }
    if (!brandFlagged) {
      var matched = [];
      for (var j = 0; j < BRANDS.length; j++) {
        var b2 = BRANDS[j];
        var k2 = b2.name.toLowerCase().replace(/[^a-z]/g, '');
        if (k2.length >= 3 && host.indexOf(k2) !== -1) matched.push({ brand: b2, key: k2 });
      }
      matched.sort(function (a, b) { return b.key.length - a.key.length; });
      if (matched.length > 0) {
        var best = matched[0];
        var bestOfficial = (host === best.brand.official) || host.endsWith('.' + best.brand.official);
        if (!bestOfficial) {
          add(35, 'This looks like "' + best.brand.name + '" but it is NOT the official site (' + best.brand.official + '). The brand name is used inside a different domain.');
        }
      }
    }

    // 4. '@' in the URL — everything before @ is ignored by browsers. (+25)
    if (parsed.raw.indexOf('@') !== -1) {
      add(25, 'The link contains "@". Browsers ignore everything before "@", so the real destination is hidden.');
    }

    // 5. Known URL shortener — the real destination is hidden. (+15)
    if (SHORTENERS.indexOf(host) !== -1 || SHORTENERS.some(function (s) { return host.endsWith('.' + s); })) {
      add(15, 'This is a shortened link. Short links hide the real destination — expand it before trusting it.');
    }

    // 6. Suspicious top-level domain. (+15)
    var tld = labels[labels.length - 1];
    if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
      add(15, 'The ending ".' + tld + '" is often abused for scam sites. It is not proof, but it is a warning sign.');
    }

    // 7. http (not https) together with a login/password page. (+20) / http alone (+10)
    var pathHasLogin = /login|password|signin|sign-in|verify|account/.test(full);
    if (u.protocol === 'http:') {
      if (pathHasLogin) add(20, 'The page is NOT secure (http, not https) and asks you to log in — your password could be read on the way.');
      else add(10, 'The page is NOT secure (http, not https).');
    }

    // 8. Too many subdomains — e.g. jazzcash.login.verify.evil.com (+10)
    if (labels.length >= 5) {
      add(10, 'The link has many subdomains (' + labels.length + ' parts). Scammers stack words to look official.');
    }

    // 9. Scam keywords in the link. 1–2 keywords +10, 3 or more +20.
    var foundKeywords = URL_KEYWORDS.filter(function (k) { return full.indexOf(k) !== -1; });
    if (foundKeywords.length >= 3) {
      add(20, 'Scam words in the link: ' + foundKeywords.slice(0, 5).join(', ') + '.');
    } else if (foundKeywords.length > 0) {
      add(10, 'Suspicious word(s) in the link: ' + foundKeywords.join(', ') + '.');
    }

    // 10. Very long URL — often hides the real domain. (+10)
    if (parsed.raw.length > 100) {
      add(10, 'The link is very long (' + parsed.raw.length + ' characters). Long links are often used to hide the real destination.');
    }

    score = clampScore(score);
    var level = scoreToLevel(score);
    var category = level === 'High' ? 'Phishing / malicious link'
      : level === 'Medium' ? 'Suspicious link' : 'Low risk link';
    var mitre = level === 'Low' ? '—' : 'T1566 Phishing';

    return {
      ok: true,
      type: 'url',
      input: parsed.raw,
      hostname: host,
      protocol: u.protocol,
      score: score,
      level: level,
      confidence: computeConfidence(indicators.length),
      indicators: indicators,
      category: category,
      mitre: mitre,
      threatIntel: 'not configured',
      recommendation: recommendationFor(level, category)
    };
  }

  /* ------------------------------------------------------------------ */
  /* Message & Email Analyser (English + Roman Urdu)                     */
  /* ------------------------------------------------------------------ */

  // Each rule: words to look for, points, the plain-language explanation,
  // and a category hint used for the final label.
  var MESSAGE_RULES = [
    // --- credential / OTP requests (most dangerous) ---
    { keys: ['otp', 'one time password', 'one-time password'], points: 25, kind: 'credential',
      text: 'It asks for your OTP (one-time password). No bank, JazzCash or Easypaisa ever asks for your OTP.',
      cat: 'OTP / account-takeover' },
    { keys: ['password', 'pin code', 'pin number'], points: 25, kind: 'credential',
      text: 'It asks for your password or PIN. A real company never asks for these in a message.',
      cat: 'OTP / account-takeover' },
    { keys: ['cnic', 'account number', 'bank details', 'card number', 'cvv'], points: 20, kind: 'credential',
      text: 'It asks for personal / bank details (CNIC, account or card number).',
      cat: 'Banking / wallet' },

    // --- urgency / threats ---
    { keys: ['urgent', 'immediately', 'foran', 'abhi', 'turant', 'aaj hi', 'last chance', 'aakhri mauqa', '24 hours', '24 ghante'], points: 15, kind: 'pressure',
      text: 'It creates urgency ("right now", "foran", "last chance") so you act without thinking.',
      cat: 'Phishing' },
    { keys: ['account band', 'account blocked', 'account suspend', 'account will be blocked', 'account will be suspended', 'block ho jayega', 'band ho jayega'], points: 15, kind: 'pressure',
      text: 'It threatens that your account will be blocked/suspended.',
      cat: 'Phishing' },
    { keys: ['legal action', 'police', 'arrest', 'fine', 'court', 'fia', 'nccia'], points: 15, kind: 'pressure',
      text: 'It uses fear of police / legal action — a classic pressure trick.',
      cat: 'Impersonation' },

    // --- prizes / fake offers ---
    { keys: ['prize', 'jeeto', 'jeet gaye', 'inaam', 'winner', 'congratulations', 'mubarak', 'lottery', 'cash prize', 'lucky draw'], points: 20,
      text: 'It promises a prize / lottery win. You did not enter a competition — this is bait.',
      cat: 'Prize / lottery scam' },
    { keys: ['free', 'muft', '100% free'], points: 10,
      text: 'It offers something "free" to pull you in.',
      cat: 'Prize / lottery scam' },

    // --- impersonation ---
    { keys: ['jazzcash', 'easypaisa', 'hbl', 'ubl', 'meezan', 'bank alfalah', 'pta', 'nadra'], points: 15,
      text: 'It claims to be from a bank, wallet or government body (JazzCash, Easypaisa, HBL, PTA, NADRA…). Check the real sender, not just the name.',
      cat: 'Impersonation' },
    { keys: ['courier', 'parcel', 'tcs', 'leopards', 'delivery', 'customs'], points: 15,
      text: 'It pretends to be a courier / parcel service asking you to click or pay a fee.',
      cat: 'Courier / parcel scam' },

    // --- jobs / scholarships ---
    { keys: ['job', 'naukri', 'work from home', 'salary', 'interview'], points: 20,
      text: 'It offers a job. Check the company on its official website before applying.',
      cat: 'Job scam' },
    { keys: ['registration fee', 'joining fee', 'processing fee', 'fee jama'], points: 15,
      text: 'It asks for a fee before the job starts. Real employers never charge a joining fee.',
      cat: 'Job scam' },
    { keys: ['scholarship', 'wazifa', 'study abroad', 'hec'], points: 20,
      text: 'It offers a scholarship and asks for a fee or personal documents.',
      cat: 'Scholarship scam' },

    // --- shopping ---
    { keys: ['order', 'discount', 'sale', 'daraz', 'cash on delivery', 'confirm your order'], points: 10,
      text: 'It talks about an order / discount you may not have placed.',
      cat: 'Shopping scam' },

    // --- payment / bank-detail change ---
    { keys: ['bank details change', 'new account number', 'update your bank', 'transfer', 'send money', 'pay now', 'payment'], points: 20,
      text: 'It asks you to send money or change bank details. Always verify through a separate, trusted channel.',
      cat: 'Banking / wallet' }
  ];

  // BEC (Business Email Compromise): an "executive" + a secret payment request.
  var BEC_EXECUTIVE = ['ceo', 'boss', 'managing director', 'director', 'manager', 'chairman', 'sir', 'madam'];
  var BEC_SECRET = ['confidential', 'do not tell', 'kisi ko mat batana', 'secret', 'invoice', 'urgent payment', 'wire transfer', 'new bank', 'vendor payment'];

  function extractUrls(text) {
    var found = String(text || '').match(/https?:\/\/[^\s"'<>]+/gi) || [];
    // also catch bare domains like jazzcash-prize.example/login
    var bare = String(text || '').match(/(?:^|[\s"'(\[])([a-z0-9-]+\.)+(com|pk|com\.pk|net|org|xyz|top|info|online|click|site|live|example)(\/[^\s"'<>]*)?/gi) || [];
    var all = found.concat(bare.map(function (m) { return m.trim(); }));
    // de-duplicate, keep order
    var seen = {}, out = [];
    all.forEach(function (u) { var k = u.toLowerCase(); if (!seen[k]) { seen[k] = true; out.push(u); } });
    return out;
  }

  function analyzeMessage(text) {
    var raw = String(text || '').trim();
    if (!raw) return { ok: false, error: 'Please paste a message or email first.' };
    var low = raw.toLowerCase();
    var indicators = [];
    var score = 5;
    var categories = [];

    function add(points, text, cat) {
      score += points;
      indicators.push({ points: points, text: text });
      if (cat && categories.indexOf(cat) === -1) categories.push(cat);
    }

    var hitCredential = false, hitPressure = false;
    MESSAGE_RULES.forEach(function (rule) {
      var hit = rule.keys.some(function (k) { return low.indexOf(k) !== -1; });
      if (hit) {
        add(rule.points, rule.text, rule.cat);
        if (rule.kind === 'credential') hitCredential = true;
        if (rule.kind === 'pressure') hitPressure = true;
      }
    });

    // Combination bonus: asking for secret information AND pressuring you
    // to act fast is the classic scam pattern. (+15)
    if (hitCredential && hitPressure) {
      add(15, 'It asks for secret information (OTP / password / bank details) AND pressures you to act fast — that combination is the classic scam pattern.',
        'Phishing');
    }

    // BEC check: executive + secret payment request.
    var execHit = BEC_EXECUTIVE.some(function (k) { return low.indexOf(k) !== -1; });
    var secretHit = BEC_SECRET.some(function (k) { return low.indexOf(k) !== -1; });
    var isBec = execHit && secretHit;
    if (isBec) {
      add(30, 'This looks like Business Email Compromise (BEC): a "boss" or executive asks for a secret / urgent payment or bank-detail change.',
        'Business Email Compromise (BEC)');
    }

    // Any links inside the message are scored with the URL scanner.
    var urls = extractUrls(raw);
    var urlResults = [];
    var maxUrlScore = 0;
    urls.forEach(function (u) {
      var r = analyzeUrl(u);
      if (r.ok) {
        urlResults.push(r);
        if (r.score > maxUrlScore) maxUrlScore = r.score;
      }
    });
    if (urlResults.length > 0) {
      var urlPoints = Math.round(maxUrlScore * 0.3);
      add(urlPoints, 'The message contains a link that scored ' + maxUrlScore + '/100 on its own (' +
        (urlResults[0].hostname || 'link') + ').', 'Phishing');
    }

    score = clampScore(score);
    var level = scoreToLevel(score);

    // Pick the most specific category.
    var category = 'Low risk';
    if (isBec) category = 'Business Email Compromise (BEC)';
    else if (categories.indexOf('OTP / account-takeover') !== -1) category = 'OTP / account-takeover scam';
    else if (categories.indexOf('Prize / lottery scam') !== -1) category = 'Prize / lottery scam';
    else if (categories.indexOf('Job scam') !== -1) category = 'Job scam';
    else if (categories.indexOf('Scholarship scam') !== -1) category = 'Scholarship scam';
    else if (categories.indexOf('Courier / parcel scam') !== -1) category = 'Courier / parcel scam';
    else if (categories.indexOf('Shopping scam') !== -1) category = 'Shopping scam';
    else if (categories.indexOf('Banking / wallet') !== -1) category = 'Banking / wallet scam';
    else if (categories.indexOf('Impersonation') !== -1) category = 'Impersonation';
    else if (categories.indexOf('Phishing') !== -1) category = 'Phishing';
    else if (level !== 'Low') category = 'Suspicious message';

    var mitre = 'T1566 Phishing';
    if (isBec) mitre = 'T1566 Phishing (BEC)';

    return {
      ok: true,
      type: 'message',
      input: raw.slice(0, 500),
      score: score,
      level: level,
      confidence: computeConfidence(indicators.length),
      indicators: indicators,
      category: category,
      mitre: mitre,
      urls: urlResults,
      recommendation: recommendationFor(level, category)
    };
  }

  /* ------------------------------------------------------------------ */
  /* File Checker (static only — the file is NEVER run or opened)       */
  /* ------------------------------------------------------------------ */

  var DANGEROUS_EXTS = ['exe', 'apk', 'scr', 'bat', 'cmd', 'js', 'vbs', 'ps1', 'msi', 'com', 'pif', 'jar', 'hta', 'wsf'];
  var MACRO_EXTS = ['docm', 'xlsm', 'pptm', 'xltm', 'dotm'];
  var ARCHIVE_EXTS = ['zip', 'rar', '7z', 'tar', 'gz'];
  var SAFE_EXTS = ['txt', 'jpg', 'jpeg', 'png', 'gif', 'mp3', 'mp4', 'wav', 'csv', 'md'];

  // Simple YARA-like rules: suspicious strings inside small text files.
  var TEXT_PATTERNS = [
    { re: /powershell/i, text: 'Contains "PowerShell" — a tool often abused to run hidden commands.' },
    { re: /invoke-expression|iex\s*\(/i, text: 'Contains Invoke-Expression — runs code from text, a common malware trick.' },
    { re: /cmd\.exe/i, text: 'Contains "cmd.exe" — tries to open the Windows command prompt.' },
    { re: /wscript\.shell|createobject/i, text: 'Contains WScript.Shell / CreateObject — script automation used by malware.' },
    { re: /autoopen|document_open|workbook_open/i, text: 'Contains an auto-run macro trigger (AutoOpen / Document_Open) — runs when the file opens.' },
    { re: /base64/i, text: 'Contains Base64-encoded data — often used to hide malicious code.' },
    { re: /eval\s*\(/i, text: 'Contains eval() — runs code from a string.' },
    { re: /http:\/\//i, text: 'Contains a plain http:// link inside the file.' }
  ];

  function getExtension(filename) {
    var parts = String(filename || '').split('.');
    if (parts.length < 2) return '';
    return parts[parts.length - 1].toLowerCase();
  }

  function analyzeFileMeta(name, sizeBytes) {
    var filename = String(name || 'unknown file');
    var indicators = [];
    var score = 5;
    var ext = getExtension(filename);
    var parts = filename.split('.');

    function add(points, text) {
      score += points;
      indicators.push({ points: points, text: text });
    }

    // 1. Double extension: invoice.pdf.exe (Windows hides the last one). (+35)
    if (parts.length >= 3) {
      var secondLast = parts[parts.length - 2].toLowerCase();
      if (DANGEROUS_EXTS.indexOf(ext) !== -1 &&
          ['pdf', 'doc', 'docx', 'jpg', 'png', 'xls', 'xlsx'].indexOf(secondLast) !== -1) {
        add(35, 'Double extension "' + secondLast + '.' + ext + '" — it pretends to be a ' +
          secondLast.toUpperCase() + ' file but it is really a .' + ext + ' program.');
      }
    }

    // 2. Dangerous executable type. (+40)
    if (DANGEROUS_EXTS.indexOf(ext) !== -1) {
      add(40, 'File type .' + ext + ' can RUN code on your device. Never open it unless you fully trust the sender.');
    } else if (MACRO_EXTS.indexOf(ext) !== -1) {
      add(30, 'File type .' + ext + ' can contain macros — small programs that run when the document opens. Disable macros.');
    } else if (ARCHIVE_EXTS.indexOf(ext) !== -1) {
      add(15, 'Archive file (.' + ext + ') — it can hide other files inside. Scan the files after extracting.');
    } else if (ext === 'pdf') {
      add(10, 'PDF files can contain JavaScript and embedded files. This check does not open the PDF — open it only in a viewer with JavaScript off.');
    } else if (ext === 'html' || ext === 'htm') {
      add(20, 'HTML file — opening it in a browser can run scripts and redirect you.');
    } else if (ext === '') {
      add(10, 'The file has no extension, so its type is unclear.');
    } else if (SAFE_EXTS.indexOf(ext) !== -1) {
      add(0, 'File type .' + ext + ' is normally safe (it does not run code by itself).');
      indicators.pop(); // safe type is not a warning — do not list it
    } else {
      add(10, 'Uncommon file type .' + ext + ' — be careful.');
    }

    // 3. Very large file. (+5)
    if (sizeBytes && sizeBytes > 25 * 1024 * 1024) {
      add(5, 'Very large file (' + (sizeBytes / (1024 * 1024)).toFixed(1) + ' MB). Large files are sometimes used to hide payloads.');
    }

    score = clampScore(score);
    var level = scoreToLevel(score);
    var category = level === 'High' ? 'Malicious file risk'
      : level === 'Medium' ? 'Suspicious file' : 'Low risk file';

    return {
      ok: true,
      type: 'file',
      input: filename,
      extension: ext,
      sizeBytes: sizeBytes || 0,
      score: score,
      level: level,
      confidence: computeConfidence(indicators.length),
      indicators: indicators,
      category: category,
      mitre: level === 'Low' ? '—' : 'T1204.002 Malicious File',
      recommendation: recommendationFor(level, category) +
        ' A file scan is a risk assessment, not a guarantee that the file is safe.'
    };
  }

  // YARA-like scan of small text-readable files (max 2 MB).
  function scanTextContent(content) {
    var hits = [];
    var text = String(content || '');
    TEXT_PATTERNS.forEach(function (p) {
      if (p.re.test(text)) hits.push(p.text);
    });
    return hits;
  }

  /* ------------------------------------------------------------------ */
  /* Google Safe Browsing live lookup (needs an API key)                 */
  /* ------------------------------------------------------------------ */

  // Checks one URL against Google's Safe Browsing database.
  // fetchFn is passed in by the caller (the real fetch in the browser, a
  // mock in tests) — this function never invents a result: it only reports
  // what the API actually returned, and on ANY failure it says so and
  // lets the caller fall back to local analysis.
  // Always resolves (never rejects) with one of:
  //   { ran: true,  state: 'flagged', flagged: true,  threatTypes: [...], detail: '...' }
  //   { ran: true,  state: 'clean',   flagged: false, threatTypes: [],    detail: 'not flagged' }
  //   { ran: false, state: 'failed',  error: '...' }
  function checkSafeBrowsing(url, apiKey, fetchFn) {
    var key = String(apiKey || '').trim();
    var target = String(url || '').trim();
    if (!key) return Promise.resolve({ ran: false, state: 'failed', error: 'No Google Safe Browsing key saved.' });
    if (!target) return Promise.resolve({ ran: false, state: 'failed', error: 'No URL to check.' });
    if (typeof fetchFn !== 'function') {
      return Promise.resolve({ ran: false, state: 'failed', error: 'Lookup is not available here.' });
    }
    // The Lookup API method is threatMatches:find (the plain /threatMatches
    // path does not exist — it answers 404). Verified live: a dummy key
    // gets HTTP 400 "API key not valid", proving the endpoint is real.
    var endpoint = 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(key);
    var body = {
      client: { clientId: 'paksafe-plus', clientVersion: '1.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: target }]
      }
    };
    // The real fetch can hang on a bad network — give up after 10 seconds.
    var fetchPromise = Promise.resolve().then(function () {
      return fetchFn(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
    });
    var timeoutPromise = new Promise(function (resolve) {
      setTimeout(function () { resolve({ __timeout: true }); }, 10000);
    });
    return Promise.race([fetchPromise, timeoutPromise]).then(function (res) {
      if (res && res.__timeout) {
        return { ran: false, state: 'failed', error: 'Lookup timed out' };
      }
      if (!res || typeof res.json !== 'function') {
        return { ran: false, state: 'failed', error: 'Unexpected lookup response.' };
      }
      if (!res.ok) {
        return { ran: false, state: 'failed', error: 'Google Safe Browsing returned HTTP ' + res.status + ' — check the key.' };
      }
      return res.json().then(function (data) {
        var matches = (data && data.matches) || [];
        if (matches.length) {
          var types = matches.map(function (m) { return m.threatType; }).filter(function (t) { return !!t; });
          return { ran: true, state: 'flagged', flagged: true, threatTypes: types, detail: types.join(', ') };
        }
        return { ran: true, state: 'clean', flagged: false, threatTypes: [], detail: 'not flagged' };
      }).catch(function () {
        return { ran: false, state: 'failed', error: 'Could not read the lookup response.' };
      });
    }).catch(function (err) {
      return { ran: false, state: 'failed', error: 'Network error (' + (err && err.message ? err.message : 'no connection') + ')' };
    });
  }

  /* ------------------------------------------------------------------ */
  /* Share Target: read what was shared to the app on launch             */
  /* ------------------------------------------------------------------ */

  // Parses the address-bar query after a share (or a plain link) opens
  // the app. Returns what to do, or null when nothing was shared:
  //   { kind: 'url',  url }            — a link was shared
  //   { kind: 'text', text, title }    — text was shared
  //   { kind: 'file' }                 — a file was shared (the service
  //                                       worker saved it in a cache;
  //                                       the app reads it from there)
  function parseShareTarget(search) {
    var s = String(search || '');
    if (!s) return null;
    var params;
    try { params = new URLSearchParams(s); } catch (e) { return null; }
    if (params.get('shared') === 'file') return { kind: 'file' };
    var url = params.get('url');
    if (url) return { kind: 'url', url: url };
    var text = params.get('text');
    if (text) return { kind: 'text', text: text, title: params.get('title') || '' };
    return null;
  }

  /* ------------------------------------------------------------------ */
  /* Public API                                                          */
  /* ------------------------------------------------------------------ */

  var PakSafe = {
    analyzeUrl: analyzeUrl,
    analyzeMessage: analyzeMessage,
    analyzeFileMeta: analyzeFileMeta,
    scanTextContent: scanTextContent,
    extractUrls: extractUrls,
    scoreToLevel: scoreToLevel,
    levenshtein: levenshtein,
    clampScore: clampScore,
    checkSafeBrowsing: checkSafeBrowsing,
    parseShareTarget: parseShareTarget,
    BRANDS: BRANDS,
    VERSION: '1.0.0'
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = PakSafe;
  }
  root.PakSafe = PakSafe;
})(typeof window !== 'undefined' ? window : globalThis);
