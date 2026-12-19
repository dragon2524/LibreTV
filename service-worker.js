// LibreTV Service Worker
// 策略：
//  1. 页面（导航请求）走 network-first，保证升级后立即拿到新 HTML，离线时回退缓存；
//  2. 静态资源（css/js/图片/字体）走 stale-while-revalidate，二次访问秒开且后台自动更新；
//  3. /proxy/、/api/ 等动态接口不缓存，避免污染播放与搜索数据。

const CACHE_PREFIX = 'libretv-static-';
const STATIC_DESTINATIONS = ['style', 'script', 'image', 'font'];
const STATIC_EXTENSIONS = /\.(?:css|js|mjs|png|jpg|jpeg|webp|svg|ico|woff2?|ttf|json)$/i;

let cacheName = CACHE_PREFIX + 'v1';

// 用 VERSION.txt 作为缓存版本号，版本更新后自动换新缓存
async function resolveCacheName() {
  try {
    const response = await fetch('/VERSION.txt', { cache: 'no-store' });
    if (response.ok) {
      const version = (await response.text()).trim();
      if (version) {
        cacheName = CACHE_PREFIX + version;
      }
    }
  } catch (e) {
    // 离线或读取失败时沿用默认缓存名
  }
  return cacheName;
}

self.addEventListener('install', event => {
  self.skipWaiting();
  event.waitUntil(resolveCacheName());
});

self.addEventListener('activate', event => {
  event.waitUntil(
    (async () => {
      await resolveCacheName();
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter(key => key.startsWith(CACHE_PREFIX) && key !== cacheName)
          .map(key => caches.delete(key))
      );
      await self.clients.claim();
    })()
  );
});

function isCacheable(url, request) {
  if (request.method !== 'GET') return false;
  if (url.origin !== self.location.origin) return false;
  if (url.pathname.startsWith('/proxy/') || url.pathname.startsWith('/api/')) {
    return false;
  }
  return STATIC_DESTINATIONS.includes(request.destination) ||
    STATIC_EXTENSIONS.test(url.pathname);
}

// stale-while-revalidate
async function staleWhileRevalidate(request) {
  const cache = await caches.open(cacheName);
  const cached = await cache.match(request);
  const network = fetch(request)
    .then(response => {
      if (response && response.ok) {
        cache.put(request, response.clone());
      }
      return response;
    })
    .catch(() => null);
  if (cached) {
    network.catch(() => {});
    return cached;
  }
  const response = await network;
  return response || Response.error();
}

// network-first（页面导航）
async function networkFirst(request) {
  const cache = await caches.open(cacheName);
  try {
    const response = await fetch(request);
    if (response && response.ok) {
      if (request.mode === 'navigate') {
        cache.put(request, response.clone());
      }
    }
    return response;
  } catch (e) {
    const cached = (await cache.match(request)) ||
      (await cache.match('/index.html')) ||
      (await cache.match('/'));
    if (cached) return cached;
    return new Response(
      '<!doctype html><meta charset="utf-8"><title>离线</title><body style="background:#0f1622;color:#fff;font-family:sans-serif;text-align:center;padding-top:20vh">当前处于离线状态，请恢复网络后重试</body>',
      { headers: { 'Content-Type': 'text/html; charset=utf-8' }, status: 200 }
    );
  }
}

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (request.mode === 'navigate') {
    event.respondWith(networkFirst(request));
    return;
  }

  if (isCacheable(url, request)) {
    event.respondWith(staleWhileRevalidate(request));
  }
});
