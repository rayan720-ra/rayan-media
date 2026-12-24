// فحص دورة كاملة على التخزين الحقيقي بملف مؤقت يُحذف بعد الفحص. بيانات وهمية فقط.
import http from 'node:http'; import { randomBytes } from 'node:crypto'; import assert from 'node:assert';
process.env.STATE_FILE = `selftest-${randomBytes(6).toString('hex')}.json`;
const { default: h } = await import(process.argv[2]);
const srv = http.createServer(h); await new Promise(r => srv.listen(0, r)); const base = `http://localhost:${srv.address().port}`, pass = randomBytes(9).toString('hex');
const call = async (ck, o) => { const r = await fetch(base + '/api', { method: 'POST', headers: { 'content-type': 'application/json', origin: base, cookie: ck.v || '' }, body: JSON.stringify(o) }); const c = r.headers.get('set-cookie'); if (c) ck.v = c.split(';')[0]; return { st: r.status, ...(await r.json()) }; };
const c = {}, w = {}, a = {};
try {
  assert.equal((await call(c, { op: 'signup', role: 'c', name: 'عميل فحص', phone: '0500000001', pass })).st, 200);
  // تسجيلان في نفس اللحظة: لا يضيع أي منهما
  const two = await Promise.all([call(w, { op: 'signup', role: 'w', name: 'ورشة فحص', phone: '0500000002', pass }), call(a, { op: 'signup', role: 'c', name: 'مدير فحص', phone: '0500000003', pass })]);
  assert.deepEqual(two.map(x => x.st), [200, 200]);
  process.env.ADMIN_USER = a.v.slice(2).split('.')[0];
  assert.equal((await call({}, { op: 'login', phone: '0500000001', pass: 'wrong-pass' })).st, 401);
  assert.equal((await call(c, { op: 'order', items: [[0, 0, 110, 220, 1]], hood: 'فحص', when: 0, note: '' })).orders.length, 1);
  const shop = (await call(a, { op: 'me' })).admin.shops[0]; assert.equal(shop.status, 'pending');
  assert.equal((await call(a, { op: 'status', id: shop.id, to: 'ok' })).st, 200);
  await new Promise(r => setTimeout(r, 5200));
  const o = (await call(w, { op: 'me' })).orders[0]; assert.ok(o && !o.phone && !o.client);
  assert.equal((await call(w, { op: 'offer', id: o.id, price: 1800, inc: 0, days: 7, warr: '', note: '' })).st, 200);
  await new Promise(r => setTimeout(r, 5200));
  const f = (await call(c, { op: 'me' })).orders[0].offers[0]; assert.equal(f.price, 1800); assert.ok(!f.phone);
  assert.equal((await call(c, { op: 'accept', id: f.id, at: f.at })).orders[0].offers[0].phone, '0500000002');
  console.log('SELFTEST OK');
} finally { const { del } = await import(new URL('./node_modules/@vercel/blob/dist/index.js', 'file://' + process.argv[2]).href); await del(process.env.STATE_FILE).catch(e => console.log('cleanup:', e.message)); srv.close(); }
process.exit(0);
