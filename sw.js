/* Cap-Cer Net : démarrage sans réseau.
   - Page de l'appli : le réseau d'abord (donc les mises à jour arrivent comme avant) ;
     si le réseau manque ou met plus de 3,5 s, on ouvre la dernière copie gardée.
   - Tout le reste (base équipe, polices, carte, photos) est laissé au navigateur. */
'use strict';
const CACHE = 'ccn-shell-1', WAIT = 3500;
const ROOT = new URL('./', self.location).href, ROOT_PATH = new URL(ROOT).pathname, INDEX_PATH = new URL('index.html', ROOT).pathname;

const isShell = req => {
  if (req.method !== 'GET') return false;
  const u = new URL(req.url);
  if (u.origin !== self.location.origin) return false;
  return req.mode === 'navigate' ? u.pathname.startsWith(ROOT_PATH) : (u.pathname === ROOT_PATH || u.pathname === INDEX_PATH);
};

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then(c => c.add(new Request(ROOT, { cache: 'reload' }))).catch(() => {}));
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', e => { if (isShell(e.request)) e.respondWith(shell(e)); });

async function shell(e) {
  let bad = null;
  const net = fetch(e.request).then(async r => {
    if (r.ok && r.type === 'basic' && !r.redirected) { const c = await caches.open(CACHE); await c.put(ROOT, r.clone()); return r; }
    if (r.status === 404 || r.status >= 500) bad = r; // page absente ou serveur en panne : on préfère la copie gardée
    return r;
  });
  e.waitUntil(net.catch(() => {}));
  let r = null;
  try { r = await Promise.race([net, new Promise((_, no) => setTimeout(() => no(new Error('lent')), WAIT))]); } catch (_) { r = null; }
  if (r && r !== bad) return r;
  const hit = await (await caches.open(CACHE)).match(ROOT, { ignoreVary: true });
  return hit || bad || r || net; // sans copie : réponse du réseau, ou erreur réseau normale
}
