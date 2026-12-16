// ZF Collection Templates — Service Worker v2.0.0
// Ringan untuk perangkat low-end, update-friendly, offline fallback aman.

const CACHE_VERSION = 'zf-collection-v2.3.0';
const RUNTIME_CACHE = 'zf-runtime-v2.3.0';

const APP_SHELL = [
  './',
  './index.html',
  './styles.css',
  './app.js',
  './manifest.json',
  './offline.html',
  './icon-192.png',
  './icon-512.png'
];

const BYPASS_HOSTS = [
  'firestore.googleapis.com',
  'firebase.googleapis.com',
  'identitytoolkit.googleapis.com',
  'securetoken.googleapis.com',
  'api.cloudinary.com',
  'api.imgbb.com'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      .then((cache) => cache.addAll(APP_SHELL))
      .catch((err) => console.warn('[SW] Precache error:', err))
  );
});

self.addEventListener('activate', (event) => {
  const validCaches = new Set([CACHE_VERSION, RUNTIME_CACHE]);
  event.waitUntil(
    caches.keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => !validCaches.has(key))
            .map((key) => caches.delete(key))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);

  // Jangan cache request Firestore / API upload / non-http
  if (!url.protocol.startsWith('http')) return;
  if (url.pathname.startsWith('/.netlify/functions/')) return;
  if (BYPASS_HOSTS.some((host) => url.hostname.includes(host))) return;

  // 1. Navigasi halaman: Network-first, fallback ke index.html lalu offline.html
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const clone = res.clone();
            caches.open(CACHE_VERSION).then((c) => c.put('./index.html', clone)).catch(() => {});
          }
          return res;
        })
        .catch(async () => {
          const cachedIndex = await caches.match('./index.html');
          if (cachedIndex) return cachedIndex;
          return caches.match('./offline.html');
        })
    );
    return;
  }

  // 2. Same-origin app shell: Network-first agar selalu dapat versi terbaru saat online
  if (url.origin === self.location.origin) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const clone = res.clone();
            caches.open(CACHE_VERSION).then((c) => c.put(req, clone)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match(req))
    );
    return;
  }

  // 3. External CDN scripts (React / Firebase) & gambar thumbnail: Stale-while-revalidate
  event.respondWith(
    caches.open(RUNTIME_CACHE).then(async (cache) => {
      const cached = await cache.match(req);
      const networkPromise = fetch(req)
        .then((res) => {
          if (res && (res.ok || res.type === 'opaque')) {
            cache.put(req, res.clone()).catch(() => {});
          }
          return res;
        })
        .catch(() => null);

      return cached || networkPromise;
    })
  );
});
