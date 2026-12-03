/* Fonction « notify » de Cap-Cer Net : enregistre les téléphones et leur envoie des notifications push.
   Accès réservé à l'équipe : l'appli envoie le code d'équipe dans l'en-tête x-ccn-team.
   Les clés d'envoi (VAPID) sont créées au premier appel et gardées dans la table ccn_vapid, fermée au public. */
import { b64u, newVapid, okEndpoint, rfcVector, sendPush, unb64u } from './push.js';

const SUBJECT = 'https://laurentureta.github.io/cap-cer-net/';
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'authorization, x-client-info, apikey, content-type, x-ccn-team',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-max-age': '86400',
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'content-type': 'application/json' } });

const SB = Deno.env.get('SUPABASE_URL');
function key(nouvelles, ancienne) {
  try {
    const o = JSON.parse(Deno.env.get(nouvelles) || '{}');
    const v = o.default || Object.values(o)[0];
    if (v) return v;
  } catch (_) { /* variable absente : on essaie l'ancienne */ }
  return Deno.env.get(ancienne) || '';
}
const ADMIN = () => key('SUPABASE_SECRET_KEYS', 'SUPABASE_SERVICE_ROLE_KEY');
const PUBLIC = () => key('SUPABASE_PUBLISHABLE_KEYS', 'SUPABASE_ANON_KEY');
const rest = (path, init = {}) =>
  fetch(`${SB}/rest/v1/${path}`, { ...init, headers: { apikey: ADMIN(), 'content-type': 'application/json', ...(init.headers || {}) } });

/* Le code d'équipe est vérifié par la base elle-même : la table ccn_gate n'est lisible qu'avec le bon code. */
async function teamOk(code) {
  if (!code || code.length > 200) return false;
  const r = await fetch(`${SB}/rest/v1/ccn_gate?select=id`, { headers: { apikey: PUBLIC(), 'x-ccn-team': code } });
  if (!r.ok) { await r.arrayBuffer(); return false; }
  const a = await r.json();
  return Array.isArray(a) && a.length > 0;
}

let vcache = null;
async function vapid() {
  if (vcache) return vcache;
  const lire = async () => {
    const r = await rest('ccn_vapid?select=pub,jwk&id=eq.1');
    if (!r.ok) throw new Error('lecture des clés impossible');
    return await r.json();
  };
  let a = await lire();
  if (!a.length) {
    const v = await newVapid();
    const w = await rest('ccn_vapid?on_conflict=id', { method: 'POST', headers: { Prefer: 'resolution=ignore-duplicates,return=minimal' }, body: JSON.stringify({ id: 1, pub: v.pub, jwk: v.jwk }) });
    if (!w.ok) throw new Error('création des clés impossible');
    a = await lire();
  }
  vcache = { pub: a[0].pub, jwk: a[0].jwk, sub: SUBJECT };
  return vcache;
}

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const CATS = ['chat', 'plan', 'req', 'done', 'rep', 'test'];
const dormir = (ms) => new Promise((r) => setTimeout(r, ms));

async function subscribe(b) {
  const s = b.sub || {};
  if (!ID.test(String(b.device)) || !ID.test(String(b.staff))) return J({ error: 'identifiants invalides' }, 400);
  if (!okEndpoint(s.endpoint) || String(s.endpoint).length > 800) return J({ error: 'adresse de push refusée' }, 400);
  try {
    if (unb64u(s.keys.p256dh).length !== 65 || unb64u(s.keys.auth).length < 16) throw 0;
  } catch (_) { return J({ error: 'clés invalides' }, 400); }
  const prefs = {};
  if (b.prefs && typeof b.prefs === 'object') for (const c of CATS) if (b.prefs[c] === false) prefs[c] = false;
  const row = { device: b.device, staff: b.staff, sub: { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } }, prefs, ua: String(b.ua || '').slice(0, 160), updated_at: new Date().toISOString(), fails: 0 };
  const r = await rest('ccn_push?on_conflict=device', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify(row) });
  if (!r.ok) return J({ error: 'enregistrement impossible' }, 500);
  return J({ ok: true });
}

async function unsubscribe(b) {
  if (!ID.test(String(b.device))) return J({ error: 'identifiant invalide' }, 400);
  const r = await rest(`ccn_push?device=eq.${encodeURIComponent(b.device)}`, { method: 'DELETE', headers: { Prefer: 'return=minimal' } });
  return r.ok ? J({ ok: true }) : J({ error: 'suppression impossible' }, 500);
}

async function send(b) {
  const to = Array.isArray(b.to) ? b.to.filter((x) => ID.test(String(x))) : [];
  if (!to.length || to.length > 12) return J({ error: 'destinataires invalides' }, 400);
  const cat = CATS.includes(b.cat) ? b.cat : 'req';
  const title = String(b.title || 'Cap-Cer Net').slice(0, 100);
  const body = String(b.body || '').slice(0, 240);
  const url = typeof b.url === 'string' && /^([.][/]|#)[A-Za-z0-9_./?=&%#:-]{0,120}$/.test(b.url) ? b.url : './';
  const tag = typeof b.tag === 'string' && /^[A-Za-z0-9_:.-]{1,60}$/.test(b.tag) ? b.tag : undefined;
  const payload = { title, body, url, cat, ...(tag ? { tag } : {}) };
  const delay = Math.min(15, Math.max(0, Number(b.delay) || 0));
  const r = await rest(`ccn_push?select=device,staff,sub,prefs&staff=in.(${to.map(encodeURIComponent).join(',')})`);
  if (!r.ok) return J({ error: 'lecture impossible' }, 500);
  const rows = (await r.json()).filter((x) => !(x.prefs && x.prefs[cat] === false) && okEndpoint(x.sub && x.sub.endpoint)).slice(0, 40);
  if (!rows.length) return J({ sent: 0, gone: 0, failed: 0, devices: 0 });
  const v = await vapid();
  if (delay) await dormir(delay * 1000);
  const urgency = cat === 'chat' || cat === 'test' || b.urgent ? 'high' : 'normal';
  const res = await Promise.allSettled(rows.map((x) => sendPush(x.sub, payload, v, { urgency })));
  let sent = 0, failed = 0;
  const gone = [];
  res.forEach((p, i) => {
    const code = p.status === 'fulfilled' ? p.value : 0;
    if (code >= 200 && code < 300) sent++;
    else if (code === 404 || code === 410) gone.push(rows[i].device);
    else failed++;
  });
  if (gone.length) await rest(`ccn_push?device=in.(${gone.map(encodeURIComponent).join(',')})`, { method: 'DELETE', headers: { Prefer: 'return=minimal' } });
  return J({ sent, gone: gone.length, failed, devices: rows.length });
}

/* Vérifie, sur le serveur lui-même, que le chiffrement donne le résultat de la norme. */
async function selftest(b) {
  const v = await rfcVector();
  const out = { rfc: v.ok };
  if (b.apple) {
    // envoi à une adresse Apple inventée : sert à voir si Apple accepte nos en-têtes (réponse « jeton inconnu » plutôt que « JWT invalide »)
    const vp = await vapid();
    const fake = { endpoint: 'https://web.push.apple.com/' + b64u(crypto.getRandomValues(new Uint8Array(80))), keys: { p256dh: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4', auth: 'BTBZMqHH6r4Tts7J_aSIgg' } };
    out.apple_bon_sub = await sendPush(fake, { title: 't', body: 'b' }, vp).catch((e) => String(e));
    out.apple_mauvais_sub = await sendPush(fake, { title: 't', body: 'b' }, { ...vp, sub: 'pas-une-adresse' }).catch((e) => String(e));
  }
  return J(out);
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  try {
    if (req.method === 'GET') return J({ pub: (await vapid()).pub });
    if (req.method !== 'POST') return J({ error: 'méthode refusée' }, 405);
    if (!(await teamOk(req.headers.get('x-ccn-team') || ''))) return J({ error: 'code équipe invalide' }, 401);
    let b;
    try { b = await req.json(); } catch (_) { return J({ error: 'JSON invalide' }, 400); }
    if (!b || typeof b !== 'object') return J({ error: 'JSON invalide' }, 400);
    if (b.action === 'subscribe') return await subscribe(b);
    if (b.action === 'unsubscribe') return await unsubscribe(b);
    if (b.action === 'send') return await send(b);
    if (b.action === 'selftest') return await selftest(b);
    return J({ error: 'action inconnue' }, 400);
  } catch (e) {
    return J({ error: String((e && e.message) || e) }, 500);
  }
});
