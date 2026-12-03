/* PakSafe+ — service worker.
   Caches the app shell so the app opens offline after the first visit.
   Only runs on http:// or https:// (run.bat / run.sh), not on file://

   It also handles Share Target POSTs: when a link, text or file is shared
   to PakSafe+ from another app, the share arrives here as a multipart
   POST. Files are saved in a small cache ('paksafe-share-v1') and the
   app is opened — the app reads the file from that cache and runs the
   file check. Links and text are passed on as query parameters.
*/
var CACHE_NAME = 'paksafe-plus-v2';
var SHARE_CACHE = 'paksafe-share-v1';
var FILES_TO_CACHE = [
  './',
  'index.html',
  'styles.css',
  'app.js',
  'engine.js',
  'tests.html',
  'tests.js',
  'vendor/jsQR.js',
  'manifest.json',
  'favicon.ico',
  'assets/icon-192.png',
  'assets/icon-512.png',
  'assets/demo-qr-safe.png',
  'assets/demo-qr-suspicious.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      return cache.addAll(FILES_TO_CACHE);
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (k) { return k !== CACHE_NAME && k !== SHARE_CACHE; })
        .map(function (k) { return caches.delete(k); }));
    })
  );
});

self.addEventListener('fetch', function (event) {
  var url = new URL(event.request.url);

  // Share Target POST: a link, text or file shared to the app.
  if (event.request.method === 'POST' && url.pathname.endsWith('index.html')) {
    event.respondWith(
      event.request.formData().then(function (form) {
        var params = new URLSearchParams();
        var files = form.getAll('shared_files') || [];
        var file = files.length ? files[0] : null;
        var save = Promise.resolve();
        if (file && file.size > 0) {
          // Save the file so the app can read it after the redirect.
          save = caches.open(SHARE_CACHE).then(function (cache) {
            var headers = new Headers();
            headers.set('X-File-Name', encodeURIComponent(file.name));
            return cache.put('shared-file', new Response(file, { headers: headers }));
          });
          params.set('shared', 'file');
        }
        var urlVal = form.get('url');
        var textVal = form.get('text');
        var titleVal = form.get('title');
        if (urlVal) params.set('url', urlVal);
        if (textVal) params.set('text', textVal);
        if (titleVal) params.set('title', titleVal);
        return save.then(function () {
          var target = new URL('index.html', event.request.url);
          target.search = params.toString();
          return Response.redirect(target.toString(), 303);
        });
      }).catch(function () {
        return Response.redirect(new URL('index.html', event.request.url).toString(), 303);
      })
    );
    return;
  }

  // Only handle GET requests for our own files.
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then(function (cached) {
      return cached || fetch(event.request);
    })
  );
});
