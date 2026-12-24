// واجهة خادم منصة عروض الورش. كل البيانات في ملف واحد خاص (Vercel Blob) يُكتب بشرط عدم تغيّره.
import { randomBytes, scryptSync, timingSafeEqual, createHmac } from 'node:crypto';
const FILE = process.env.STATE_FILE || 'state.json', KINDS = [4, 3, 5, 3, 4, 3, 3, 3, 3];
const empty = () => ({ v: 1, seq: 1000, secret: randomBytes(32).toString('hex'), users: {}, orders: {}, offers: {} });
class Bad extends Error { constructor(m, code = 400) { super(m); this.code = code; } }

// الردود المضغوطة ترجع رقم نسخة ضعيف W/".." ولا يقبله شرط الكتابة
const strong = t => t?.replace(/^W\//, '');
let blob, mem = null, cache = null, cacheAt = 0;
async function load(fresh) {
  if (process.env.LOCAL_TEST) return mem ? { s: structuredClone(mem), etag: 'x' } : { s: empty(), etag: null };
  if (!fresh && cache && Date.now() - cacheAt < 5000) return { s: structuredClone(cache.s), etag: cache.etag };
  blob ??= await import('@vercel/blob');
  const r = await blob.get(FILE, { access: 'private', useCache: false });
  if (!r) return { s: empty(), etag: null };
  cache = { s: JSON.parse(await new Response(r.stream).text()), etag: strong(r.blob.etag) }; cacheAt = Date.now();
  return { s: structuredClone(cache.s), etag: cache.etag };
}
async function save(s, etag) {
  if (process.env.LOCAL_TEST) { mem = structuredClone(s); return; }
  cache = null;
  await blob.put(FILE, JSON.stringify(s), { access: 'private', contentType: 'application/json', addRandomSuffix: false, ...(etag ? { allowOverwrite: true, ifMatch: etag } : {}) });
}
async function change(fn) {
  for (let i = 0; ; i++) {
    const { s, etag } = await load(true), out = fn(s);
    try { await save(s, etag); return { s, out }; }
    catch (e) {
      const clash = e?.name === 'BlobPreconditionFailedError' || e instanceof blob.BlobPreconditionFailedError || (!etag && /exist/i.test(e?.message));
      console.log('write retry', i, etag);
      if (!clash || i > 5) throw e;
      await new Promise(r => setTimeout(r, 60 + Math.random() * 200 * (i + 1)));
    }
  }
}

const ar = t => String(t ?? '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
const text = (t, n) => String(t ?? '').replace(/[\u0000-\u001f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
const noPhone = t => t.replace(/[\d٠-٩][\d٠-٩\s+()-]{6,}/g, '[رقم محذوف]');
const phoneOf = t => { const p = ar(t).replace(/\D/g, '').replace(/^(00)?966/, '').replace(/^0/, ''); if (!/^5\d{8}$/.test(p)) throw new Bad('اكتب رقم جوال سعودي يبدأ بـ05'); return '0' + p; };
const number = (v, lo, hi, m) => { const n = typeof v === 'number' ? v : parseFloat(ar(v).replace(/[,،٬]/g, '').replace('٫', '.')); if (!Number.isFinite(n) || n < lo || n > hi) throw new Bad(m); return Math.round(n * 100) / 100; };
const passOk = p => { if (typeof p !== 'string' || p.length < 8 || p.length > 100) throw new Bad('كلمة المرور 8 خانات أو أكثر'); return p; };
const hash = (p, salt) => scryptSync(p, salt, 32).toString('hex');
const setPass = (u, p) => { u.salt = randomBytes(16).toString('hex'); u.hash = hash(p, u.salt); };
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const sign = (s, u, exp) => createHmac('sha256', s.secret).update(`${u.id}.${exp}.${u.hash}`).digest('hex');
const DAY = 864e5;
const cookie = (s, u) => { const exp = Date.now() + 60 * DAY; return `s=${u.id}.${exp}.${sign(s, u, exp)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${60 * 86400}`; };
function who(s, req) {
  const m = /(?:^|;\s*)s=([a-z0-9]+)\.(\d+)\.([0-9a-f]{64})/.exec(req.headers.cookie || ''), u = m && Object.hasOwn(s.users, m[1]) ? s.users[m[1]] : null;
  return u && +m[2] > Date.now() && u.status !== 'blocked' && same(sign(s, u, m[2]), m[3]) ? u : null;
}
const isAdmin = u => !!u && !!process.env.ADMIN_USER && u.id === process.env.ADMIN_USER;
const need = (s, req, role) => { const u = who(s, req); if (!u) throw new Bad('سجّل دخولك أول', 401); if (role === 'a' ? !isAdmin(u) : role && u.role !== role) throw new Bad('ما عندك صلاحية', 403); return u; };
const get = (o, id, m) => { if (typeof id !== 'string' || !Object.hasOwn(o, id)) throw new Bad(m, 404); return o[id]; };

const hits = new Map();
function limit(req, k, max, mins) {
  const key = k + ':' + (req.headers['x-real-ip'] || 'local'), now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < mins * 6e4);
  if (a.length >= max) throw new Bad('محاولات كثيرة. انتظر شوي وجرب.', 429);
  a.push(now); hits.set(key, a); if (hits.size > 5000) hits.clear();
}

function view(s, u) {
  if (!u) return { user: null };
  const O = Object.values(s.orders).sort((a, b) => b.at - a.at), F = Object.values(s.offers), admin = isAdmin(u);
  const base = o => ({ id: o.id, items: o.items, hood: o.hood, when: o.when, note: o.note, at: o.at, status: o.status });
  const off = f => ({ id: f.id, price: f.price, inc: f.inc, days: f.days, warr: f.warr, note: f.note, at: f.at });
  const r = { user: { id: u.id, name: u.name, role: u.role, status: u.status, admin } };
  if (u.role === 'c') r.orders = O.filter(o => o.u === u.id).map(o => ({ ...base(o), offers: F.filter(f => f.o === o.id && s.users[f.w]?.status === 'ok').sort((a, b) => a.price - b.price).map(f => ({ ...off(f), shop: s.users[f.w].name, win: o.win === f.id, ...(o.win === f.id ? { phone: s.users[f.w].phone } : {}) })) }));
  if (u.role === 'w') r.orders = u.status !== 'ok' ? [] : O.map(o => ({ o, f: F.find(f => f.o === o.id && f.w === u.id) })).filter(({ o, f }) => o.status === 'open' || f).slice(0, 100).map(({ o, f }) => {
    const won = !!f && o.win === f.id, c = s.users[o.u];
    return { ...base(o), note: noPhone(o.note), hood: noPhone(o.hood), mine: f ? off(f) : null, won, ...(won && c ? { client: c.name, phone: c.phone } : {}) };
  });
  if (admin) r.admin = {
    shops: Object.values(s.users).filter(x => x.role === 'w').sort((a, b) => b.at - a.at).map(x => ({ id: x.id, name: x.name, phone: x.phone, spec: x.spec, status: x.status, offers: F.filter(f => f.w === x.id).length })),
    clients: Object.values(s.users).filter(x => x.role === 'c' && x.id !== u.id).map(x => ({ id: x.id, name: x.name, phone: x.phone, status: x.status })),
    orders: O.map(o => ({ ...base(o), client: s.users[o.u]?.name, offers: F.filter(f => f.o === o.id).length })) };
  return r;
}

const ops = {
  async me(b, req) { const { s } = await load(); return { s, u: who(s, req) }; },
  async signup(b, req) {
    limit(req, 'signup', 6, 60);
    const phone = phoneOf(b.phone), pass = passOk(b.pass), role = b.role === 'w' ? 'w' : 'c', name = text(b.name, 60), spec = text(b.spec, 120);
    if (name.length < 2) throw new Bad(role === 'w' ? 'اكتب اسم الورشة' : 'اكتب اسمك');
    const u = { id: randomBytes(8).toString('hex'), role, phone, name, spec, status: role === 'w' ? 'pending' : 'ok', at: Date.now() }; setPass(u, pass);
    const { s } = await change(s => { if (Object.values(s.users).some(x => x.phone === phone)) throw new Bad('الرقم مسجل من قبل. سجّل دخولك.', 409); if (Object.keys(s.users).length >= 2000) throw new Bad('التسجيل متوقف مؤقتًا'); s.users[u.id] = u; });
    return { s, u, cookie: cookie(s, u) };
  },
  async login(b, req) {
    limit(req, 'login', 10, 10);
    const phone = phoneOf(b.phone), { s } = await load(true), u = Object.values(s.users).find(x => x.phone === phone), h = hash(String(b.pass ?? '').slice(0, 100), u?.salt || 'none');
    if (!u || !same(h, u.hash) || u.status === 'blocked') throw new Bad('الرقم أو كلمة المرور غلط', 401);
    return { s, u, cookie: cookie(s, u) };
  },
  async logout() { return { s: empty(), u: null, cookie: 's=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' }; },
  async order(b, req) {
    limit(req, 'order', 10, 60);
    if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) throw new Bad('أضف منتج واحد على الأقل');
    const items = b.items.map(a => { if (!Array.isArray(a)) throw new Bad('الطلب ناقص'); const [k, j, w, h, n] = a; if (!Number.isInteger(k) || !(k in KINDS) || !Number.isInteger(j) || j < 0 || j >= KINDS[k]) throw new Bad('المنتج غير معروف'); const no = !w && !h; return [k, j, no ? 0 : number(w, 20, 5000, 'المقاس غير صحيح'), no ? 0 : number(h, 20, 5000, 'المقاس غير صحيح'), Math.floor(number(n, 1, 500, 'العدد غير صحيح'))]; });
    const when = [0, 1, 2].includes(b.when) ? b.when : 0;
    let id; const { s } = await change(s => { const u = need(s, req, 'c'); if (Object.values(s.orders).filter(o => o.u === u.id && o.status === 'open').length >= 5) throw new Bad('عندك 5 طلبات مفتوحة. سكّر واحد أول.'); id = 'o' + ++s.seq; s.orders[id] = { id, u: u.id, items, hood: text(b.hood, 60), when, note: text(b.note, 300), at: Date.now(), status: 'open', win: null }; });
    return { s, u: who(s, req) };
  },
  async close(b, req) { const { s } = await change(s => { const u = need(s, req), o = get(s.orders, b.id, 'الطلب غير موجود'); if (o.u !== u.id && !isAdmin(u)) throw new Bad('ما عندك صلاحية', 403); if (o.status === 'open') o.status = 'closed'; }); return { s, u: who(s, req) }; },
  async offer(b, req) {
    limit(req, 'offer', 40, 60);
    const f = { price: number(b.price, 1, 5e6, 'اكتب السعر'), inc: [0, 1, 2].includes(b.inc) ? b.inc : 0, days: Math.ceil(number(b.days, 1, 365, 'اكتب المدة بالأيام')), warr: noPhone(text(b.warr, 60)), note: noPhone(text(b.note, 300)), at: Date.now() };
    const { s } = await change(s => { const u = need(s, req, 'w'); if (u.status !== 'ok') throw new Bad('حسابك ينتظر الموافقة', 403); const o = get(s.orders, b.id, 'الطلب غير موجود'); if (o.status !== 'open') throw new Bad('الطلب تسكّر'); const id = `${o.id}-${u.id}`; s.offers[id] = { id, o: o.id, w: u.id, ...f }; });
    return { s, u: who(s, req) };
  },
  // يرسل العميل السعر الذي رآه، فلا يقبل عرضًا تغيّر بعد فتح الصفحة
  async accept(b, req) { const { s } = await change(s => { const u = need(s, req, 'c'), f = get(s.offers, b.id, 'العرض غير موجود'), o = s.orders[f.o]; if (o?.u !== u.id) throw new Bad('ما عندك صلاحية', 403); if (o.status !== 'open') throw new Bad('الطلب تسكّر'); if (s.users[f.w]?.status !== 'ok') throw new Bad('الورشة غير متاحة'); if (f.at !== b.at) throw new Bad('الورشة عدّلت عرضها. حدّث الصفحة وشف العرض الجديد.', 409); o.status = 'done'; o.win = f.id; }); return { s, u: who(s, req) }; },
  async status(b, req) { const { s } = await change(s => { const a = need(s, req, 'a'), u = get(s.users, b.id, 'الحساب غير موجود'); if (u.id === a.id || !['ok', 'blocked'].includes(b.to)) throw new Bad('ما ينفع'); u.status = b.to; }); return { s, u: who(s, req) }; },
  async reset(b, req) { const p = String(randomBytes(6).readUIntBE(0, 6) % 1e10).padStart(10, '0'), { s } = await change(s => { const a = need(s, req, 'a'), u = get(s.users, b.id, 'الحساب غير موجود'); if (u.id === a.id) throw new Bad('ما ينفع'); setPass(u, p); }); return { s, u: who(s, req), extra: { temp: p } }; },
  async pass(b, req) { limit(req, 'login', 10, 10); const p = passOk(b.pass); let me; const { s } = await change(s => { me = need(s, req); if (!same(hash(String(b.old ?? '').slice(0, 100), me.salt), me.hash)) throw new Bad('كلمة المرور الحالية غلط'); setPass(me, p); }); return { s, u: me, cookie: cookie(s, me) }; },
  async remove(b, req) { limit(req, 'login', 10, 10); const { s } = await change(s => { const u = need(s, req); if (!same(hash(String(b.old ?? '').slice(0, 100), u.salt), u.hash)) throw new Bad('كلمة المرور غلط');
    for (const o of Object.values(s.orders)) if (o.u === u.id) { for (const f of Object.values(s.offers)) if (f.o === o.id) delete s.offers[f.id]; delete s.orders[o.id]; }
    for (const f of Object.values(s.offers)) if (f.w === u.id) { const o = s.orders[f.o]; if (o?.win === f.id) { o.win = null; o.status = 'closed'; } delete s.offers[f.id]; }
    delete s.users[u.id]; }); return { s, u: null, cookie: 's=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' }; },
};

export default async function handler(req, res) {
  const send = (c, o, ck) => { res.statusCode = c; res.setHeader('content-type', 'application/json; charset=utf-8'); res.setHeader('cache-control', 'no-store'); if (ck) res.setHeader('set-cookie', ck); res.end(JSON.stringify(o)); };
  try {
    const host = req.headers.host, org = req.headers.origin;
    if (req.method !== 'POST' || !/^application\/json/.test(req.headers['content-type'] || '')) throw new Bad('طلب غير صحيح', 405);
    if (!org || new URL(org).host !== host) throw new Bad('طلب غير صحيح', 403);
    let raw = ''; for await (const c of req) { raw += c; if (raw.length > 20000) throw new Bad('الطلب كبير', 413); }
    let b; try { b = JSON.parse(raw); } catch { throw new Bad('طلب غير صحيح'); }
    if (!b || typeof b.op !== 'string' || !Object.hasOwn(ops, b.op)) throw new Bad('طلب غير صحيح');
    const r = await ops[b.op](b, req);
    send(200, { ...view(r.s, r.u), ...r.extra }, r.cookie);
  } catch (e) {
    if (e instanceof Bad) return send(e.code, { error: e.message });
    console.error(e?.name, e?.message); send(500, { error: 'صار خلل عندنا. جرب بعد شوي.' });
  }
}
