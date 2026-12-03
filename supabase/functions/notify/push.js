/* Web Push sans dépendance, avec WebCrypto seulement (Deno, Node 20+, navigateurs).
   - chiffrement du message : RFC 8291 (aes128gcm, RFC 8188)
   - identification du serveur : VAPID, RFC 8292 (JWT ES256)
   - envoi : RFC 8030 (POST sur l'adresse d'abonnement) */

const te = new TextEncoder();
const Z = String.fromCharCode(0);

export function b64u(buf) {
  const a = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).replace(/[+]/g, '-').replace(/[/]/g, '_').replace(/=+$/, '');
}

export function unb64u(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}

function cat(...xs) {
  const o = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let p = 0;
  for (const x of xs) { o.set(x, p); p += x.length; }
  return o;
}

async function hkdf(salt, ikm, info, bits) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
}

/* Chiffre `plaintext` pour l'abonnement `sub` ({endpoint, keys:{p256dh, auth}}).
   opt.asKeys et opt.salt servent uniquement aux tests (vecteur de la RFC). */
export async function encryptPayload(sub, plaintext, opt = {}) {
  const uaPub = unb64u(sub.keys.p256dh);
  const auth = unb64u(sub.keys.auth);
  if (uaPub.length !== 65 || uaPub[0] !== 4 || auth.length < 16) throw new Error('abonnement invalide');
  const as = opt.asKeys || await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const salt = opt.salt || crypto.getRandomValues(new Uint8Array(16));
  const ikm = await hkdf(auth, ecdh, cat(te.encode('WebPush: info' + Z), uaPub, asPub), 256);
  const cek = await hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm' + Z), 128);
  const nonce = await hkdf(salt, ikm, te.encode('Content-Encoding: nonce' + Z), 96);
  const data = cat(typeof plaintext === 'string' ? te.encode(plaintext) : plaintext, new Uint8Array([2]));
  if (data.length > 4096 - 17) throw new Error('message trop long');
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, data));
  return cat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
}

/* Génère une paire de clés VAPID : { pub: clé publique base64url (65 octets), jwk: clé privée } */
export async function newVapid() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const pub = b64u(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)));
  return { pub, jwk };
}

/* En-tête Authorization de VAPID pour un service de push donné */
export async function vapidHeader(endpoint, vapid, now = Date.now()) {
  const head = b64u(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(te.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: vapid.sub })));
  const key = await crypto.subtle.importKey('jwk', vapid.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(head + '.' + body)));
  return 'vapid t=' + head + '.' + body + '.' + b64u(sig) + ', k=' + vapid.pub;
}

/* On n'envoie qu'aux vrais services de push des navigateurs (jamais à une adresse quelconque) */
const HOSTS = [/(^|[.])push[.]apple[.]com$/, /^fcm[.]googleapis[.]com$/, /(^|[.])push[.]services[.]mozilla[.]com$/, /(^|[.])notify[.]windows[.]com$/];
export function okEndpoint(e) {
  try {
    const u = new URL(e);
    return u.protocol === 'https:' && !u.username && !u.password && !u.port && HOSTS.some((r) => r.test(u.hostname));
  } catch (_) { return false; }
}

/* Envoie un message. Retourne le code HTTP du service de push (201 = accepté, 404/410 = abonnement mort). */
export async function sendPush(sub, payload, vapid, opt = {}) {
  const body = await encryptPayload(sub, typeof payload === 'string' ? payload : JSON.stringify(payload));
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: {
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      TTL: String(opt.ttl == null ? 86400 : opt.ttl),
      Urgency: opt.urgency || 'normal',
      Authorization: await vapidHeader(sub.endpoint, vapid),
    },
    body,
    signal: AbortSignal.timeout(opt.timeout || 8000),
  });
  try { await r.arrayBuffer(); } catch (_) { /* corps ignoré */ }
  return r.status;
}

/* Vecteur de test de la RFC 8291 (annexe A) : doit redonner exactement le message de la section 5 */
export async function rfcVector() {
  const asPriv = 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw';
  const asPub = unb64u('BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8');
  const asKeys = {
    privateKey: await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: asPriv, x: b64u(asPub.slice(1, 33)), y: b64u(asPub.slice(33, 65)), ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']),
    publicKey: await crypto.subtle.importKey('raw', asPub, { name: 'ECDH', namedCurve: 'P-256' }, true, []),
  };
  const sub = {
    endpoint: 'https://push.example.net/x',
    keys: { p256dh: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4', auth: 'BTBZMqHH6r4Tts7J_aSIgg' },
  };
  const got = b64u(await encryptPayload(sub, 'When I grow up, I want to be a watermelon', { asKeys, salt: unb64u('DGv6ra1nlYgDCS1FRnbzlw') }));
  const want = 'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN';
  return { ok: got === want, got, want };
}
