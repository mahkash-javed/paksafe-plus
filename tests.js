/* ============================================================================
   PakSafe+ — Test cases (tests.js)
   Shared by run-tests.js (Node) and tests.html (browser).
   Each test: { name, run(PakSafe) -> true/false, expect }
   ========================================================================== */
(function (root) {
  'use strict';

  var TESTS = [
    // ---- URL scanner ----
    { name: 'URL: safe Google link is Low risk', run: function (P) {
        var r = P.analyzeUrl('https://www.google.com');
        return r.ok && r.level === 'Low' && r.score <= 15; } },
    { name: 'URL: official JazzCash site is Low risk', run: function (P) {
        var r = P.analyzeUrl('https://www.jazzcash.com.pk');
        return r.ok && r.level === 'Low' && r.score <= 15; } },
    { name: 'URL: look-alike brand domain is High risk', run: function (P) {
        var r = P.analyzeUrl('http://jazzcash-prize-verify.example/login?account=suspend');
        return r.ok && r.level === 'High' && r.score >= 70; } },
    { name: 'URL: typo domain (jazzcahs) is flagged', run: function (P) {
        var r = P.analyzeUrl('http://jazzcahs.com/login');
        return r.ok && r.score >= 60 && r.indicators.some(function (i) { return /typo|looks like/i.test(i.text); }); } },
    { name: 'URL: bare IP host is flagged', run: function (P) {
        var r = P.analyzeUrl('http://192.168.1.10/login');
        return r.ok && r.score >= 60 && r.indicators.some(function (i) { return /IP address/i.test(i.text); }); } },
    { name: 'URL: shortener is flagged as hiding destination', run: function (P) {
        var r = P.analyzeUrl('https://bit.ly/3xYz123');
        return r.ok && r.score >= 15 && r.indicators.some(function (i) { return /shortened/i.test(i.text); }); } },
    { name: 'URL: punycode / homograph is High risk', run: function (P) {
        var r = P.analyzeUrl('https://xn--jazzcsh-3ya.example/login');
        return r.ok && r.level === 'High' && r.indicators.some(function (i) { return /punycode/i.test(i.text); }); } },
    { name: 'URL: http login page is Medium or higher', run: function (P) {
        var r = P.analyzeUrl('http://example-bank-login.example/login');
        return r.ok && r.level !== 'Low' && r.indicators.some(function (i) { return /NOT secure/i.test(i.text); }); } },
    { name: 'URL: @ in URL is flagged', run: function (P) {
        var r = P.analyzeUrl('https://www.google.com@evil.example/');
        return r.ok && r.indicators.some(function (i) { return /"@"/.test(i.text); }); } },
    { name: 'URL: many subdomains are flagged', run: function (P) {
        var r = P.analyzeUrl('https://a.b.c.d.example.com/');
        return r.ok && r.indicators.some(function (i) { return /subdomains/i.test(i.text); }); } },
    { name: 'URL: very long URL is flagged', run: function (P) {
        var r = P.analyzeUrl('https://example.com/' + 'a'.repeat(120));
        return r.ok && r.indicators.some(function (i) { return /very long/i.test(i.text); }); } },
    { name: 'URL: suspicious TLD + prize keywords is Medium+', run: function (P) {
        var r = P.analyzeUrl('https://free-prize-winner.xyz/claim');
        return r.ok && r.level !== 'Low' && r.score >= 35; } },
    { name: 'URL: invalid input returns an error, no crash', run: function (P) {
        var r = P.analyzeUrl('not a url at all :::');
        return r.ok === false && typeof r.error === 'string'; } },
    { name: 'URL: empty input returns an error', run: function (P) {
        var r = P.analyzeUrl('   ');
        return r.ok === false; } },

    // ---- score boundaries ----
    { name: 'Levels: 0 is Low', run: function (P) { return P.scoreToLevel(0) === 'Low'; } },
    { name: 'Levels: 29 is Low', run: function (P) { return P.scoreToLevel(29) === 'Low'; } },
    { name: 'Levels: 30 is Medium', run: function (P) { return P.scoreToLevel(30) === 'Medium'; } },
    { name: 'Levels: 69 is Medium', run: function (P) { return P.scoreToLevel(69) === 'Medium'; } },
    { name: 'Levels: 70 is High', run: function (P) { return P.scoreToLevel(70) === 'High'; } },
    { name: 'Levels: 100 is High', run: function (P) { return P.scoreToLevel(100) === 'High'; } },

    // ---- message analyser ----
    { name: 'Message: Roman Urdu prize + OTP scam is High risk', run: function (P) {
        var r = P.analyzeMessage('Mubarak ho! Ap ne JazzCash prize jeeta hai. Foran is link par click karen aur apna OTP bataen: https://jazzcash-prize-verify.example/login');
        return r.ok && r.level === 'High' && /Prize|OTP/.test(r.category); } },
    { name: 'Message: OTP / account-block threat is High risk', run: function (P) {
        var r = P.analyzeMessage('Apka account band ho jayega, foran apna OTP share karen warna account block ho jayega.');
        return r.ok && r.level === 'High' && /OTP/.test(r.category); } },
    { name: 'Message: BEC email (boss + secret payment) is BEC', run: function (P) {
        var r = P.analyzeMessage('Dear Sir, I am the CEO. This is confidential, do not tell anyone. Please make an urgent payment to our new bank account today and send the invoice.');
        return r.ok && r.level === 'High' && /Business Email Compromise/.test(r.category); } },
    { name: 'Message: normal meeting message is Low risk', run: function (P) {
        var r = P.analyzeMessage('Hi, kal meeting 10 baje hai, file bhej do.');
        return r.ok && r.level === 'Low'; } },
    { name: 'Message: courier / parcel fee scam is Courier scam', run: function (P) {
        var r = P.analyzeMessage('Apka parcel ruka hua hai, delivery ke liye is link par click karen aur fee pay karen: https://tcs-delivery-fee.example/pay');
        return r.ok && /Courier/.test(r.category) && r.level !== 'Low'; } },
    { name: 'Message: job scam with joining fee is Job scam', run: function (P) {
        var r = P.analyzeMessage('Work from home job, salary 80,000. Pehle registration fee jama karen phir joining hogi.');
        return r.ok && /Job/.test(r.category) && r.level !== 'Low'; } },
    { name: 'Message: English suspension threat is flagged', run: function (P) {
        var r = P.analyzeMessage('Your account will be suspended in 24 hours. Verify now or lose access.');
        return r.ok && r.level !== 'Low' && r.indicators.length >= 1; } },
    { name: 'Message: link inside text is extracted and scored', run: function (P) {
        var r = P.analyzeMessage('Check this link: https://jazzcash-prize-verify.example/login');
        return r.ok && r.urls.length >= 1 && r.urls[0].score >= 60; } },
    { name: 'Message: empty input returns an error', run: function (P) {
        var r = P.analyzeMessage('   ');
        return r.ok === false; } },

    // ---- file checker ----
    { name: 'File: double extension invoice.pdf.exe is High risk', run: function (P) {
        var r = P.analyzeFileMeta('invoice.pdf.exe', 12345);
        return r.ok && r.level === 'High' && r.indicators.some(function (i) { return /Double extension/i.test(i.text); }); } },
    { name: 'File: .apk is flagged', run: function (P) {
        var r = P.analyzeFileMeta('parcel-app.apk', 5000000);
        return r.ok && r.score >= 40 && r.indicators.some(function (i) { return /\.apk/.test(i.text); }); } },
    { name: 'File: .docm macro file is flagged', run: function (P) {
        var r = P.analyzeFileMeta('report.docm', 80000);
        return r.ok && r.score >= 30 && r.indicators.some(function (i) { return /macro/i.test(i.text); }); } },
    { name: 'File: photo.jpg is Low risk', run: function (P) {
        var r = P.analyzeFileMeta('photo.jpg', 200000);
        return r.ok && r.level === 'Low'; } },
    { name: 'File: notes.txt is Low risk', run: function (P) {
        var r = P.analyzeFileMeta('notes.txt', 1000);
        return r.ok && r.level === 'Low'; } },
    { name: 'File: archive.zip is flagged as hiding files', run: function (P) {
        var r = P.analyzeFileMeta('archive.zip', 3000000);
        return r.ok && r.indicators.some(function (i) { return /Archive/i.test(i.text); }); } },
    { name: 'File: YARA-like scan finds PowerShell trick', run: function (P) {
        var hits = P.scanTextContent('powershell -enc aGVsbG8= and cmd.exe /c whoami');
        return hits.length >= 2; } },
    { name: 'File: YARA-like scan finds nothing in clean text', run: function (P) {
        var hits = P.scanTextContent('Hello, this is a normal shopping list: milk, bread, eggs.');
        return hits.length === 0; } },
    { name: 'File: PDF gets a caution note', run: function (P) {
        var r = P.analyzeFileMeta('document.pdf', 500000);
        return r.ok && r.indicators.some(function (i) { return /PDF/i.test(i.text); }); } },

    // ---- Google Safe Browsing live lookup (mock fetch — no real key) ----
    { name: 'Safe Browsing: flagged URL is reported when the API returns a match', run: function (P) {
        var seen = {};
        function mockFetch(url, opts) {
          seen.url = url; seen.body = JSON.parse(opts.body);
          return Promise.resolve({
            ok: true, status: 200,
            json: function () { return Promise.resolve({ matches: [{ threatType: 'SOCIAL_ENGINEERING' }] }); }
          });
        }
        return P.checkSafeBrowsing('http://jazzcash-prize-verify.example/login', 'DUMMY-KEY', mockFetch)
          .then(function (res) {
            return res.ran === true && res.state === 'flagged' && res.flagged === true &&
              res.threatTypes.indexOf('SOCIAL_ENGINEERING') !== -1 &&
              seen.url.indexOf('safebrowsing.googleapis.com/v4/threatMatches:find') !== -1 &&
              seen.url.indexOf('DUMMY-KEY') !== -1 &&
              seen.body.threatInfo.threatEntries[0].url === 'http://jazzcash-prize-verify.example/login';
          }); } },
    { name: 'Safe Browsing: clean URL is reported as not flagged', run: function (P) {
        function mockFetch() {
          return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve({}); } });
        }
        return P.checkSafeBrowsing('https://www.google.com', 'DUMMY-KEY', mockFetch)
          .then(function (res) { return res.ran === true && res.state === 'clean' && res.flagged === false; }); } },
    { name: 'Safe Browsing: failed lookup falls back — local analysis still works', run: function (P) {
        function mockFetch() { return Promise.reject(new Error('network down')); }
        return P.checkSafeBrowsing('http://jazzcash-prize-verify.example/login', 'DUMMY-KEY', mockFetch)
          .then(function (res) {
            var local = P.analyzeUrl('http://jazzcash-prize-verify.example/login');
            return res.ran === false && res.state === 'failed' && typeof res.error === 'string' &&
              local.ok === true && local.level === 'High';
          }); } },
    { name: 'Safe Browsing: bad key (HTTP 400) is reported as failed, not as clean', run: function (P) {
        function mockFetch() {
          return Promise.resolve({ ok: false, status: 400, json: function () { return Promise.resolve({ error: { message: 'API key not valid' } }); } });
        }
        return P.checkSafeBrowsing('https://www.google.com', 'BAD-KEY', mockFetch)
          .then(function (res) { return res.ran === false && res.state === 'failed' && /400/.test(res.error); }); } },

    // ---- Share Target launch parsing ----
    { name: 'Share Target: ?url= is parsed as a link share', run: function (P) {
        var s = P.parseShareTarget('?url=https%3A%2F%2Fexample.com%2Flogin');
        return !!s && s.kind === 'url' && s.url === 'https://example.com/login'; } },
    { name: 'Share Target: ?text= is parsed as a message share', run: function (P) {
        var s = P.parseShareTarget('?text=hello+there&title=Note');
        return !!s && s.kind === 'text' && s.text === 'hello there' && s.title === 'Note'; } },
    { name: 'Share Target: ?shared=file is parsed as a file share', run: function (P) {
        var s = P.parseShareTarget('?shared=file');
        return !!s && s.kind === 'file'; } },
    { name: 'Share Target: empty query returns null', run: function (P) {
        return P.parseShareTarget('') === null && P.parseShareTarget('?foo=bar') === null; } }
  ];

  // Runs every test, waiting for async ones (tests that return a Promise).
  // Returns a Promise that resolves to the summary — both run-tests.js
  // (Node) and tests.html (browser) wait for it before showing results.
  function runAll(PakSafe) {
    var checks = TESTS.map(function (t, idx) {
      var result;
      try { result = t.run(PakSafe); }
      catch (e) {
        return Promise.resolve({ n: idx + 1, name: t.name, pass: false,
          error: e && e.message ? e.message : String(e) });
      }
      return Promise.resolve(result).then(function (ok) {
        return { n: idx + 1, name: t.name, pass: !!ok, error: '' };
      }).catch(function (e) {
        return { n: idx + 1, name: t.name, pass: false,
          error: e && e.message ? e.message : String(e) };
      });
    });
    return Promise.all(checks).then(function (results) {
      var passed = results.filter(function (r) { return r.pass; }).length;
      return {
        total: results.length, passed: passed, failed: results.length - passed,
        results: results,
        failedNames: results.filter(function (r) { return !r.pass; })
          .map(function (r) { return r.name + (r.error ? ' [' + r.error + ']' : ''); })
      };
    });
  }

  var api = { TESTS: TESTS, runAll: runAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.PakSafeTests = api;
})(typeof window !== 'undefined' ? window : globalThis);
