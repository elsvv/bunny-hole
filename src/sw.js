// Offline-first PWA Service Worker — instant 0-byte load offline/jammed
const C = 'bh-__VER__';
const CORE = ['./', './index.html', './main.js', './manifest.webmanifest', './icon.svg'];
const ALL = __ALL_FILES__;

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(C).then((c) => c.addAll(CORE)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== C).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
      .then(() => {
        // Warm remaining chunks silently in background so every tab works 100% offline
        caches.open(C).then((c) => c.addAll(ALL)).catch(() => {});
      }),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  e.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      if (res.ok) {
        const clone = res.clone();
        caches.open(C).then((c) => c.put(req, clone));
      }
      return res;
    })),
  );
});
