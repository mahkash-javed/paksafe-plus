/* ============================================================================
   PakSafe+ — app.js (user interface)
   Wires the page to the analysis engine (engine.js).
   - Tabs, demo examples, result cards, history (localStorage)
   - QR camera (BarcodeDetector, jsQR fallback) + QR image upload
   - File SHA-256 (Web Crypto) + static file checks
   - Share Target: ?text= / ?url= / ?title= in the address bar, and shared
     files saved by the service worker (see loadSharedFile)
   - Google Safe Browsing live lookup for URL scans (only when a key is
     saved in Settings) — any failure falls back to local analysis
   - Optional redirect check (fetch) — honestly reports when the browser
     blocks it (CORS) instead of faking a result.
   ========================================================================== */
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /* ------------------------------------------------------------------ */
  /* Tabs                                                                */
  /* ------------------------------------------------------------------ */
  var tabs = document.querySelectorAll('.tabs button');
  tabs.forEach(function (btn) {
    btn.addEventListener('click', function () { showTab(btn.getAttribute('data-tab')); });
  });
  function showTab(name) {
    tabs.forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-tab') === name); });
    ['url', 'qr', 'msg', 'file', 'history'].forEach(function (t) {
      $('tab-' + t).hidden = (t !== name);
    });
    if (name === 'history') renderHistory();
    if (name !== 'qr') stopCamera();
  }

  /* ------------------------------------------------------------------ */
  /* Result card (shared by all four scanners)                           */
  /* ------------------------------------------------------------------ */
  function levelClass(level) { return level === 'High' ? 'high' : level === 'Medium' ? 'medium' : 'low'; }

  // Threat-intelligence line shown at the bottom of every result card.
  // For URL results it reports the Google Safe Browsing outcome; for
  // message/file results it simply says local analysis only.
  function gsbNoteHtml(r) {
    if (r.type === 'url') {
      var g = r.gsb || { state: 'not-configured' };
      if (g.state === 'pending') return 'Google Safe Browsing: checking…';
      if (g.state === 'flagged') {
        return 'Google Safe Browsing: <b>flagged as ' + escapeHtml(g.detail || 'a known threat') + '</b>. ' +
          'Treat this link as high risk even if the local score is low.';
      }
      if (g.state === 'clean') return 'Google Safe Browsing: not flagged in Google’s database.';
      if (g.state === 'failed') return 'Google Safe Browsing lookup failed (' + escapeHtml(g.error || 'unknown error') + ') — local analysis only.';
      return 'Google Safe Browsing: not configured — local analysis only. Add a key in Settings to enable live lookups.';
    }
    if (r.type === 'file') return 'Local analysis only. File hashes can be checked on the VirusTotal website (link above).';
    return 'Local analysis only.';
  }

  function renderResult(el, r) {
    if (!r.ok) {
      el.className = 'result show';
      el.innerHTML = '<p><b>Could not check:</b> ' + escapeHtml(r.error || 'Unknown error.') + '</p>';
      return;
    }
    var lc = levelClass(r.level);
    var items = r.indicators.map(function (i) {
      return '<li><b>+' + i.points + '</b> — ' + escapeHtml(i.text) + '</li>';
    }).join('');
    if (!items) items = '<li>No suspicious signs found in these checks.</li>';
    var extra = '';
    if (r.type === 'file' && r.input) extra += '<p class="meta">Checked file: <b>' + escapeHtml(r.input) + '</b></p>';
    if (r.hostname) extra += '<p class="meta">Checked: <b>' + escapeHtml(r.hostname) + '</b> (' + escapeHtml(r.protocol || '') + ')</p>';
    if (r.urls && r.urls.length) {
      extra += '<p class="meta">Links found in the message:</p><ul>' + r.urls.map(function (u) {
        return '<li>' + escapeHtml(u.hostname || u.input) + ' — <b>' + u.score + '/100 (' + u.level + ')</b></li>';
      }).join('') + '</ul>';
    }
    if (r.hash) {
      extra += '<p class="meta">SHA-256: <code style="word-break:break-all">' + escapeHtml(r.hash) + '</code></p>';
      extra += '<p class="meta"><a href="https://www.virustotal.com/gui/search/' + escapeHtml(r.hash) +
        '" target="_blank" rel="noopener">Look this hash up on VirusTotal ↗</a> (opens in a new tab — no key needed to search a hash)</p>';
    }
    el.className = 'result show';
    el.innerHTML =
      '<div class="score-row">' +
        '<div class="score-circle score-' + lc + '"><span class="num">' + r.score + '</span><span class="of">/ 100</span></div>' +
        '<div><h3>' + escapeHtml(r.category || 'Result') + '</h3>' +
        '<span class="level-badge badge-' + lc + '">' + r.level + ' risk</span>' +
        '<p class="meta">Confidence: ' + r.confidence + '% &nbsp;•&nbsp; MITRE ATT&amp;CK: ' + escapeHtml(r.mitre || '—') + '</p></div>' +
      '</div>' +
      extra +
      '<ul>' + items + '</ul>' +
      '<div class="rec"><b>What to do:</b> ' + escapeHtml(r.recommendation) + '</div>' +
      '<div class="note gsb-note"><b>Threat intelligence:</b> ' + gsbNoteHtml(r) +
        '<br><b>Remember:</b> this is an assessment, not proof that something is safe or malicious.</div>' +
      '<p class="report-row">Think it is a scam? Report it: <a href="https://www.pta.gov.pk/" target="_blank" rel="noopener">PTA (0800-55055)</a> • ' +
      '<a href="https://www.fia.gov.pk/" target="_blank" rel="noopener">NCCIA / FIA Cybercrime</a></p>';
  }

  /* ------------------------------------------------------------------ */
  /* History (localStorage — this device only)                           */
  /* ------------------------------------------------------------------ */
  var HISTORY_KEY = 'paksafe_history';
  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]'); } catch (e) { return []; }
  }
  function saveHistory(item) {
    var h = loadHistory();
    h.unshift(item);
    if (h.length > 20) h = h.slice(0, 20);
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(h)); } catch (e) { /* storage full/blocked — ignore */ }
  }
  function renderHistory() {
    var h = loadHistory();
    var box = $('history-list');
    if (!h.length) { box.innerHTML = '<p class="empty">No scans yet. Run a scan and it will appear here.</p>'; return; }
    box.innerHTML = h.map(function (item, i) {
      var lc = levelClass(item.level);
      return '<div class="history-item" data-i="' + i + '">' +
        '<div class="h-top"><b>' + escapeHtml(item.typeLabel) + ' — ' + escapeHtml(item.category) + '</b>' +
        '<span class="level-badge badge-' + lc + '">' + item.score + ' • ' + item.level + '</span></div>' +
        '<div class="h-input">' + escapeHtml(item.input) + '</div>' +
        '<div class="h-time">' + escapeHtml(item.time) + '</div></div>';
    }).join('');
    box.querySelectorAll('.history-item').forEach(function (el) {
      el.addEventListener('click', function () {
        var item = loadHistory()[parseInt(el.getAttribute('data-i'), 10)];
        if (!item) return;
        if (item.type === 'url') { showTab('url'); $('url-input').value = item.input; scanUrl(); }
        else if (item.type === 'message') { showTab('msg'); $('msg-input').value = item.input; scanMessage(); }
        else if (item.type === 'file') { showTab('file'); }
      });
    });
  }
  $('history-clear').addEventListener('click', function () {
    try { localStorage.removeItem(HISTORY_KEY); } catch (e) {}
    renderHistory();
  });
  function recordHistory(type, typeLabel, input, r) {
    if (!r.ok) return;
    saveHistory({
      type: type, typeLabel: typeLabel,
      input: String(input).slice(0, 120),
      score: r.score, level: r.level, category: r.category,
      time: new Date().toLocaleString()
    });
  }

  /* ------------------------------------------------------------------ */
  /* Google Safe Browsing live lookup (URL scans only)                   */
  /* ------------------------------------------------------------------ */
  function getGsbKey() {
    try { return (localStorage.getItem('paksafe_key_gsb') || '').trim(); } catch (e) { return ''; }
  }

  // Runs the live lookup for a URL result and updates only the
  // threat-intelligence line of that result card. The local score is
  // never changed by this — the lookup outcome is shown next to it.
  function runGsbCheck(r, resultEl) {
    if (!r.ok || r.type !== 'url') return;
    var key = getGsbKey();
    if (!key) return; // no key: the card already says "not configured"
    if (typeof fetch !== 'function') {
      r.gsb = { state: 'failed', error: 'Lookup is not available in this browser.' };
      updateGsbNote(resultEl, r);
      return;
    }
    PakSafe.checkSafeBrowsing(r.input, key, fetch).then(function (gsb) {
      r.gsb = gsb;
      updateGsbNote(resultEl, r);
    });
  }
  function updateGsbNote(resultEl, r) {
    var note = resultEl.querySelector('.gsb-note');
    if (note) {
      note.innerHTML = '<b>Threat intelligence:</b> ' + gsbNoteHtml(r) +
        '<br><b>Remember:</b> this is an assessment, not proof that something is safe or malicious.';
    }
  }

  /* ------------------------------------------------------------------ */
  /* URL Scanner                                                         */
  /* ------------------------------------------------------------------ */
  function scanUrl() {
    var input = $('url-input').value;
    var r = PakSafe.analyzeUrl(input);
    // Show the live-lookup state in the card right away; the real outcome
    // replaces it when Google answers (or fails — see runGsbCheck).
    if (r.ok) r.gsb = getGsbKey() ? { state: 'pending' } : { state: 'not-configured' };
    renderResult($('url-result'), r);
    recordHistory('url', 'URL', input, r);
    if (r.ok) runGsbCheck(r, $('url-result'));
    if (r.ok && $('url-redirect-check').checked) checkRedirects(r.input, $('url-result'));
    return r;
  }
  $('url-scan-btn').addEventListener('click', scanUrl);
  $('url-input').addEventListener('keydown', function (e) { if (e.key === 'Enter') scanUrl(); });

  // Best-effort redirect check. Most sites block cross-origin fetches (CORS),
  // so this usually fails — we say so honestly instead of faking a result.
  function checkRedirects(rawUrl, resultEl) {
    var note = document.createElement('p');
    note.className = 'note';
    note.textContent = 'Checking redirects…';
    resultEl.appendChild(note);
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 5000);
    fetch(rawUrl, { method: 'HEAD', redirect: 'follow', signal: controller.signal })
      .then(function (resp) {
        clearTimeout(timer);
        note.innerHTML = '<b>Redirect check:</b> final destination is <b>' +
          escapeHtml(resp.url) + '</b>' +
          (resp.url !== rawUrl ? ' — the link REDIRECTS somewhere else. ' : ' — no redirect. ') +
          'Status: ' + resp.status + '.';
      })
      .catch(function (err) {
        clearTimeout(timer);
        note.innerHTML = '<b>Redirect check:</b> could not follow this link — the browser blocked the request ' +
          '(CORS / no network access). This is normal for cross-site checks; the local checks above still apply.';
      });
  }

  document.querySelectorAll('[data-demo-url]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var kind = btn.getAttribute('data-demo-url');
      $('url-input').value = kind === 'safe'
        ? 'https://www.google.com'
        : 'http://jazzcash-prize-verify.example/login?account=suspend';
      scanUrl();
    });
  });

  /* ------------------------------------------------------------------ */
  /* QR Scanner                                                          */
  /* ------------------------------------------------------------------ */
  var qrStream = null, qrRaf = null, qrScanning = false;

  function stopCamera() {
    qrScanning = false;
    if (qrRaf) cancelAnimationFrame(qrRaf);
    qrRaf = null;
    if (qrStream) { qrStream.getTracks().forEach(function (t) { t.stop(); }); qrStream = null; }
    var v = $('qr-video');
    v.classList.remove('on');
    $('qr-camera-stop').hidden = true;
    $('qr-camera-status').textContent = '';
  }

  $('qr-camera-btn').addEventListener('click', function () {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      $('qr-camera-status').textContent = 'Camera is not available here (needs localhost or HTTPS). Upload a QR image instead.';
      return;
    }
    $('qr-camera-status').textContent = 'Starting camera… (allow the permission when asked)';
    navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } })
      .then(function (stream) {
        qrStream = stream;
        var v = $('qr-video');
        v.srcObject = stream;
        v.classList.add('on');
        $('qr-camera-stop').hidden = false;
        $('qr-camera-status').textContent = 'Point the camera at a QR code…';
        v.play();
        qrScanning = true;
        scanCameraFrame();
      })
      .catch(function (err) {
        $('qr-camera-status').textContent = 'Camera could not start (' + err.name + '). Upload a QR image instead.';
      });
  });
  $('qr-camera-stop').addEventListener('click', stopCamera);

  // jsQR (vendored locally) is the synchronous decoder — try it first.
  // BarcodeDetector is only used as an extra async attempt on camera frames.
  function decodeFromCanvas(canvas) {
    var ctx = canvas.getContext('2d');
    var data = ctx.getImageData(0, 0, canvas.width, canvas.height);
    if (typeof jsQR !== 'undefined') {
      var code = jsQR(data.data, data.width, data.height);
      return code ? code.data : null;
    }
    return null;
  }

  function scanCameraFrame() {
    if (!qrScanning) return;
    var v = $('qr-video');
    if (v.readyState === v.HAVE_ENOUGH_DATA) {
      var canvas = document.createElement('canvas');
      canvas.width = v.videoWidth; canvas.height = v.videoHeight;
      canvas.getContext('2d').drawImage(v, 0, 0);
      var text = decodeFromCanvas(canvas);
      if (text) { stopCamera(); handleQrText(text); return; }
      // BarcodeDetector is async — try it on the same frame.
      if (typeof BarcodeDetector !== 'undefined') {
        new BarcodeDetector({ formats: ['qr_code'] }).detect(canvas)
          .then(function (codes) {
            if (codes && codes.length && qrScanning) { stopCamera(); handleQrText(codes[0].rawValue); }
          })
          .catch(function () { /* ignore, jsQR already tried */ });
      }
    }
    qrRaf = requestAnimationFrame(scanCameraFrame);
  }

  $('qr-file').addEventListener('change', function () {
    var file = this.files && this.files[0];
    if (!file) return;
    var img = new Image();
    img.onload = function () {
      var preview = $('qr-preview');
      preview.src = img.src; preview.hidden = false;
      var canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
      canvas.getContext('2d').drawImage(img, 0, 0);
      var text = decodeFromCanvas(canvas);
      if (text) handleQrText(text);
      else $('qr-result').className = 'result show',
           $('qr-result').innerHTML = '<p><b>No QR code found</b> in this image. Try a clearer photo, closer up.</p>';
      URL.revokeObjectURL(img.src);
    };
    img.onerror = function () {
      $('qr-result').className = 'result show';
      $('qr-result').innerHTML = '<p>That file could not be opened as an image.</p>';
    };
    img.src = URL.createObjectURL(file);
  });

  function handleQrText(text) {
    $('qr-result').className = 'result show';
    $('qr-result').innerHTML = '<p><b>QR code says:</b> <code style="word-break:break-all">' + escapeHtml(text) + '</code></p><p class="hint">Checking the link inside…</p>';
    var r;
    if (/^https?:\/\//i.test(text.trim())) {
      r = PakSafe.analyzeUrl(text.trim());
      if (r.ok) r.gsb = getGsbKey() ? { state: 'pending' } : { state: 'not-configured' };
    } else {
      // QR content is not a link (e.g. plain text) — treat it as a message.
      r = PakSafe.analyzeMessage(text);
      r.type = 'qr-text';
    }
    renderResult($('qr-result'), r);
    recordHistory('url', 'QR code', text, r);
    if (r.ok && r.type === 'url') runGsbCheck(r, $('qr-result'));
  }

  document.querySelectorAll('[data-demo-qr]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var kind = btn.getAttribute('data-demo-qr');
      var src = kind === 'safe' ? 'assets/demo-qr-safe.png' : 'assets/demo-qr-suspicious.png';
      var img = new Image();
      img.onload = function () {
        var preview = $('qr-preview');
        preview.src = src; preview.hidden = false;
        var canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
        canvas.getContext('2d').drawImage(img, 0, 0);
        var text = decodeFromCanvas(canvas);
        if (text) handleQrText(text);
        else {
          $('qr-result').className = 'result show';
          $('qr-result').innerHTML = '<p>Demo QR could not be read in this browser. (jsQR is vendored locally — check that vendor/jsQR.js loaded.)</p>';
        }
      };
      img.src = src;
    });
  });

  /* ------------------------------------------------------------------ */
  /* Message & Email Analyzer                                            */
  /* ------------------------------------------------------------------ */
  function scanMessage() {
    var input = $('msg-input').value;
    var r = PakSafe.analyzeMessage(input);
    renderResult($('msg-result'), r);
    recordHistory('message', 'Message', input, r);
    return r;
  }
  $('msg-scan-btn').addEventListener('click', scanMessage);

  var MSG_DEMOS = {
    scam: 'Mubarak ho! Ap ne JazzCash prize jeeta hai. Foran is link par click karen aur apna OTP bataen: https://jazzcash-prize-verify.example/login',
    bec: 'Dear Sir, I am the CEO. This is confidential, do not tell anyone. Please make an urgent payment to our new bank account today and send the invoice.',
    safe: 'Hi, kal meeting 10 baje hai, file bhej do.'
  };
  document.querySelectorAll('[data-demo-msg]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      $('msg-input').value = MSG_DEMOS[btn.getAttribute('data-demo-msg')] || '';
      scanMessage();
    });
  });

  /* ------------------------------------------------------------------ */
  /* File Check                                                          */
  /* ------------------------------------------------------------------ */
  function bytesToHex(buffer) {
    var bytes = new Uint8Array(buffer), out = [];
    for (var i = 0; i < bytes.length; i++) out.push(('0' + bytes[i].toString(16)).slice(-2));
    return out.join('');
  }

  function scanFile(file) {
    if (!file) {
      $('file-result').className = 'result show';
      $('file-result').innerHTML = '<p>Please choose a file first.</p>';
      return;
    }
    var r = PakSafe.analyzeFileMeta(file.name, file.size);
    var done = function () {
      renderResult($('file-result'), r);
      recordHistory('file', 'File', file.name, r);
    };
    // SHA-256 hash (needs localhost/HTTPS — Web Crypto is blocked on file://).
    if (window.crypto && crypto.subtle && crypto.subtle.digest) {
      file.arrayBuffer().then(function (buf) {
        return crypto.subtle.digest('SHA-256', buf);
      }).then(function (hashBuf) {
        r.hash = bytesToHex(hashBuf);
        // YARA-like scan of small text-readable files (max 2 MB).
        if (file.size > 0 && file.size <= 2 * 1024 * 1024) {
          return file.text().then(function (text) {
            var hits = PakSafe.scanTextContent(text);
            if (hits.length) {
              var extra = Math.min(30, hits.length * 15);
              r.score = Math.min(100, r.score + extra);
              r.level = PakSafe.scoreToLevel(r.score);
              hits.forEach(function (h) { r.indicators.push({ points: 15, text: h }); });
              r.recommendation = r.recommendation.replace(' A file scan is a risk assessment, not a guarantee that the file is safe.', '') +
                ' Suspicious patterns were found inside the file. A file scan is a risk assessment, not a guarantee that the file is safe.';
            }
            done();
          }).catch(done);
        }
        done();
      }).catch(function () {
        r.hash = null;
        done();
      });
    } else {
      r.hashNote = true;
      var el = $('file-result');
      renderResult(el, r);
      var note = document.createElement('p');
      note.className = 'note';
      note.textContent = 'SHA-256 could not be computed here (Web Crypto needs localhost or HTTPS). Open the app with run.bat / run.sh to enable hashing.';
      el.appendChild(note);
      recordHistory('file', 'File', file.name, r);
    }
  }

  $('file-scan-btn').addEventListener('click', function () { scanFile($('file-input').files[0]); });

  document.querySelectorAll('[data-demo-file]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var kind = btn.getAttribute('data-demo-file');
      var name = kind === 'double' ? 'invoice.pdf.exe' : kind === 'apk' ? 'parcel-app.apk' : 'photo.jpg';
      var demoFile = new File(['demo'], name, { type: 'application/octet-stream' });
      scanFile(demoFile);
    });
  });

  /* ------------------------------------------------------------------ */
  /* Settings: Google Safe Browsing key (stored on this device only)    */
  /* ------------------------------------------------------------------ */
  function loadKeys() {
    try {
      $('key-gsb').value = localStorage.getItem('paksafe_key_gsb') || '';
    } catch (e) {}
  }
  $('keys-save').addEventListener('click', function () {
    try {
      localStorage.setItem('paksafe_key_gsb', $('key-gsb').value.trim());
      $('keys-status').textContent = 'Saved on this device.';
    } catch (e) { $('keys-status').textContent = 'Could not save (storage blocked).'; }
  });
  loadKeys();

  /* ------------------------------------------------------------------ */
  /* Share Target: links, text and files shared to the app on launch     */
  /* ------------------------------------------------------------------ */
  function handleShareTarget() {
    var share = PakSafe.parseShareTarget(window.location.search);
    if (!share) return;
    if (share.kind === 'url') {
      showTab('url');
      $('url-input').value = share.url;
      scanUrl();
    } else if (share.kind === 'text') {
      showTab('msg');
      $('msg-input').value = (share.title ? share.title + '\n' : '') + share.text;
      scanMessage();
    } else if (share.kind === 'file') {
      loadSharedFile();
    }
  }

  // A shared file is saved by the service worker in a small cache
  // ('paksafe-share-v1') when the share arrives. Read it back here and
  // run the normal file check on it. Needs the installed app (the service
  // worker only runs on localhost / HTTPS, not on file://).
  function loadSharedFile() {
    showTab('file');
    var el = $('file-result');
    el.className = 'result show';
    el.innerHTML = '<p>Reading the shared file…</p>';
    if (!('caches' in window)) {
      el.innerHTML = '<p>Shared files need the installed app (localhost or HTTPS). Open PakSafe+ from the live link or run.bat and share the file again.</p>';
      return;
    }
    caches.open('paksafe-share-v1').then(function (cache) {
      return cache.match('shared-file');
    }).then(function (resp) {
      if (!resp) {
        el.innerHTML = '<p>No shared file was found. Share a file to PakSafe+ again.</p>';
        return null;
      }
      var name = 'shared-file';
      try { name = decodeURIComponent(resp.headers.get('X-File-Name') || 'shared-file'); } catch (e) {}
      return resp.blob().then(function (blob) { return { name: name, blob: blob }; });
    }).then(function (found) {
      if (!found) return;
      var file = new File([found.blob], found.name, { type: found.blob.type || 'application/octet-stream' });
      // Delete the saved copy so it is not scanned again on the next launch.
      caches.open('paksafe-share-v1').then(function (cache) { cache.delete('shared-file'); }).catch(function () {});
      scanFile(file);
    }).catch(function () {
      el.innerHTML = '<p>Could not read the shared file. Try sharing it again.</p>';
    });
  }

  /* ------------------------------------------------------------------ */
  /* Service worker (PWA) — only on http(s), not on file://             */
  /* ------------------------------------------------------------------ */
  if ('serviceWorker' in navigator && (location.protocol === 'http:' || location.protocol === 'https:')) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('service-worker.js').catch(function () {
        /* offline support is optional — the app still works without it */
      });
    });
  }

  handleShareTarget();
})();
