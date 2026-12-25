// Starts the Worker locally with a stand-in for Cloudflare Access and checks who can do what.
import http from 'node:http';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
const { subtle } = crypto, enc = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
const gen = () => subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const good = await gen(), bad = await gen(), ISS = 'http://127.0.0.1:9911', B = 'http://127.0.0.1:8799';
const jwk = { ...(await subtle.exportKey('jwk', good.publicKey)), kid: 'k1' };
const certs = http.createServer((q, r) => r.end(JSON.stringify({ keys: [jwk] }))).listen(9911);
const token = async (over = {}, k = good, alg = 'RS256') => {
  const m = enc({ alg, kid: 'k1' }) + '.' + enc({ iss: ISS, aud: ['aud1'], exp: Date.now() / 1000 + 600, ...over });
  return m + '.' + Buffer.from(await subtle.sign('RSASSA-PKCS1-v1_5', k.privateKey, Buffer.from(m))).toString('base64url');
};
const w = spawn('npx', ['wrangler', 'dev', '--port', '8799', '--ip', '127.0.0.1', '--persist-to', '.wrangler/test-' + Date.now(), '--var', 'ACCESS_ISSUER:' + ISS, '--var', 'ACCESS_AUD:aud1'], { detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; w.stdout.on('data', (d) => (log += d)); w.stderr.on('data', (d) => (log += d));
try {
  for (let i = 0; ; i++) { try { if ((await fetch(B + '/api/data')).ok) break; } catch {} if (i > 60) throw new Error('no start\n' + log); await new Promise((r) => setTimeout(r, 500)); }
  const t = await token(), go = (m, p, body, h = {}) => fetch(B + p, { method: m, body, headers: { origin: B, 'cf-access-jwt-assertion': t, ...h } });
  assert.equal((await fetch(B + '/')).status, 200);
  assert.equal((await fetch(B + '/admin')).status, 403);
  for (const [n, x] of Object.entries({ none: '', junk: 'a.b.c', forged: await token({}, bad), expired: await token({ exp: 1 }), otherApp: await token({ aud: ['x'] }), otherTeam: await token({ iss: 'http://x' }), algNone: await token({}, good, 'none') }))
    assert.equal((await go('PUT', '/admin?api=posts/p1', '{}', { 'cf-access-jwt-assertion': x })).status, 401, n);
  assert.equal((await go('PUT', '/admin?api=posts/p1', '{}', { origin: 'https://evil.example' })).status, 403);
  assert.equal((await go('PUT', '/admin?api=users/p1', '{}')).status, 400);
  assert.equal((await go('GET', '/admin')).status, 200);
  assert.equal((await go('POST', '/admin?api=photos', '<svg onload=x>')).status, 415);
  const jpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2]);
  const { id } = await (await go('POST', '/admin?api=photos', jpg)).json();
  assert.equal((await fetch(B + '/photo/' + id)).headers.get('content-type'), 'image/jpeg');
  assert.equal((await go('PUT', '/admin?api=adventures/a1', JSON.stringify({ title: 'T', created: 1 }))).status, 200);
  assert.equal((await go('PUT', '/admin?api=posts/p1', JSON.stringify({ adv: 'a1', title: 'One', date: '2026-12-25', photos: [{ id, w: 3, h: 2 }, { id: '../x' }], evil: 1 }))).status, 200);
  const d = await (await fetch(B + '/api/data')).json();
  assert.equal(d.posts[0].photos.length, 1); assert.equal(d.posts[0].evil, undefined);
  await go('DELETE', '/admin?api=posts/p1'); await go('DELETE', '/admin?api=photos/' + id);
  assert.equal((await (await fetch(B + '/api/data')).json()).posts.length, 0);
  assert.equal((await fetch(B + '/photo/' + id)).status, 404);
  console.log('All checks passed');
  if (process.env.HOLD) { console.log('TOKEN ' + t); await new Promise((r) => setTimeout(r, +process.env.HOLD)); }
} finally { try { process.kill(-w.pid); } catch {} certs.close(); }
process.exit(0);
