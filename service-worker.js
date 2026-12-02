/* PakSafe+ — service worker.
   Caches the app shell so the app opens offline after the first visit.
   Only runs on http:// or https:// (run.bat / run.sh), not on file://
*/
var CACHE_NAME = 'paksafe-plus-v1';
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
      return Promise.all(keys.filter(function (k) { return k !== CACHE_NAME; })
        .map(function (k) { return caches.delete(k); }));
    })
  );
});

self.addEventListener('fetch', function (event) {
  // Only handle GET requests for our own files.
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then(function (cached) {
      return cached || fetch(event.request);
    })
  );
});
