/* Casco do app em cache (abre rápido/offline). Arquivos de dados (d/*.enc) sempre da rede primeiro. */
var VERSAO = 'fte-v6';
var CASCO = ['./', 'index.html', 'style.css', 'app.js', 'manifest.webmanifest', 'icon-192-v2.png', 'icon-512-v2.png', 'icon-maskable-512-v2.png', 'apple-touch-icon-v2.png', 'apple-touch-icon.png'];
self.addEventListener('install', function (e) { e.waitUntil(caches.open(VERSAO).then(function (c) { return c.addAll(CASCO); }).then(function () { return self.skipWaiting(); })); });
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (ks) { return Promise.all(ks.filter(function (k) { return k !== VERSAO; }).map(function (k) { return caches.delete(k); })); }).then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (e) {
  var req = e.request; if (req.method !== 'GET') return;
  var url = new URL(req.url); if (url.origin !== location.origin) return;
  if (url.pathname.indexOf('/d/') !== -1) {
    e.respondWith(fetch(req).then(function (r) { var cp = r.clone(); caches.open(VERSAO).then(function (c) { c.put(url.pathname, cp); }); return r; })
      .catch(function () { return caches.match(url.pathname); }));
    return;
  }
  if (req.mode === 'navigate' || /\/(index\.html)?$/.test(url.pathname) || /\.(js|css|webmanifest)$/.test(url.pathname)) {
    e.respondWith(fetch(req).then(function (n) { var cp = n.clone(); caches.open(VERSAO).then(function (c) { c.put(req, cp); }); return n; })
      .catch(function () { return caches.match(req, { ignoreSearch: true }); }));
    return;
  }
  e.respondWith(caches.match(req, { ignoreSearch: true }).then(function (r) {
    var rede = fetch(req).then(function (n) { caches.open(VERSAO).then(function (c) { c.put(req, n.clone()); }); return n; }).catch(function () { return r; });
    return r || rede;
  }));
});
