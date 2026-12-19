const CACHE = 'peiban-v31';
const ASSETS = ['./', './index.html', './stages.js', './manifest.json', './favicon.svg', './icon-180.png', './icon-192.png', './icon-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Network-first for static assets; never cache /api/ or ?join= invite URLs; fallback cleanly on 5xx/offline
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;
  if (url.searchParams.has('_netcheck')) return; // 真实网络探测直接绕过缓存，绝不返回缓存假 200
  const hasInviteQuery = url.searchParams.has('join') || url.searchParams.has('code');

  e.respondWith(
    fetch(e.request)
      .then(res => {
        if (res && res.status === 200 && !hasInviteQuery) {
          const copy = res.clone();
          caches.open(CACHE).then(c => c.put(e.request, copy));
        }
        if (res && res.status >= 500) {
          return caches.match(e.request).then(cached => cached || (e.request.mode === 'navigate' ? caches.match('./index.html') : res));
        }
        return res;
      })
      .catch(() => caches.match(e.request).then(r => r || (e.request.mode === 'navigate' ? caches.match('./index.html') : new Response('', { status: 503 }))))
  );
});
