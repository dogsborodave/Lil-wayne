// Adventures of Little Wayne. Public pages read; everything under /admin writes.
// Cloudflare Access guards /admin, and this Worker checks Access's signed token itself.

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const fail = (code, status) => json({ code }, status);
const MAX_PHOTO = 8 * 1024 * 1024;
const ID = /^[a-z0-9]{2,40}$/;
const PHOTO = /^[0-9a-f-]{36}$/;

let ready;
const schema = (env) =>
  (ready ??= env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS docs (kind TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id))'
  ).run().catch((e) => { ready = undefined; throw e; }));

async function load(env, kind) {
  const { results } = await env.DB.prepare('SELECT id, body FROM docs WHERE kind = ?').bind(kind).all();
  return results.map((r) => ({ ...JSON.parse(r.body), id: r.id }));
}

const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const part = (s) => JSON.parse(new TextDecoder().decode(b64(s)));
let keys = { at: 0, list: [] };

async function allowed(request, env) {
  // Nobody may post until both settings are filled in.
  if (!env.ACCESS_ISSUER || !env.ACCESS_AUD) return false;
  try {
    const [h, p, s] = (request.headers.get('cf-access-jwt-assertion') || '').split('.');
    if (!s) return false;
    const head = part(h), claims = part(p), now = Date.now() / 1000;
    if (head.alg !== 'RS256') return false;
    let jwk = keys.list.find((k) => k.kid === head.kid);
    if (!jwk || Date.now() - keys.at > 3600e3) {
      const r = await fetch(env.ACCESS_ISSUER + '/cdn-cgi/access/certs');
      if (!r.ok) return false;
      keys = { at: Date.now(), list: (await r.json()).keys };
      jwk = keys.list.find((k) => k.kid === head.kid);
    }
    if (!jwk) return false;
    const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64(s), new TextEncoder().encode(h + '.' + p));
    return ok && claims.iss === env.ACCESS_ISSUER && [].concat(claims.aud).includes(env.ACCESS_AUD) && claims.exp > now && !(claims.nbf > now + 60);
  } catch {
    return false;
  }
}

const text = (v, n) => String(v ?? '').slice(0, n);
const num = (v) => (Number.isFinite(v) && v > 0 ? Math.round(v) : 0);
const clean = {
  adventures: (d) => ({ title: text(d.title, 60), blurb: text(d.blurb, 200), created: num(d.created) }),
  posts: (d) => ({
    adv: text(d.adv, 40), title: text(d.title, 100), story: text(d.story, 8000), created: num(d.created),
    date: /^\d{4}-\d\d-\d\d$/.test(d.date) ? d.date : '',
    photos: (Array.isArray(d.photos) ? d.photos : []).filter((x) => PHOTO.test(x?.id)).slice(0, 60).map((x) => ({ id: x.id, w: num(x.w), h: num(x.h) })),
  }),
};

async function admin(request, env, url) {
  if (request.headers.get('origin') !== url.origin) return fail('forbidden', 403);
  const [kind, id] = url.searchParams.get('api').split('/');
  if (kind === 'photos') {
    if (request.method === 'POST') {
      if (Number(request.headers.get('content-length')) > MAX_PHOTO) return fail('too_large', 413);
      const buf = await request.arrayBuffer();
      if (buf.byteLength > MAX_PHOTO) return fail('too_large', 413);
      const b = new Uint8Array(buf);
      if (!(b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff)) return fail('unsupported_type', 415);
      const name = crypto.randomUUID();
      await env.PHOTOS.put(name, buf, { httpMetadata: { contentType: 'image/jpeg' } });
      return json({ id: name });
    }
    if (request.method === 'DELETE' && PHOTO.test(id || '')) {
      await env.PHOTOS.delete(id);
      return json({});
    }
    return fail('invalid', 400);
  }
  if (!Object.hasOwn(clean, kind || '') || !ID.test(id || '')) return fail('invalid', 400);
  await schema(env);
  if (request.method === 'PUT') {
    let d;
    try { d = await request.json(); } catch { return fail('invalid', 400); }
    if (!d || typeof d !== 'object') return fail('invalid', 400);
    await env.DB.prepare('INSERT INTO docs (kind, id, body) VALUES (?1, ?2, ?3) ON CONFLICT (kind, id) DO UPDATE SET body = ?3')
      .bind(kind, id, JSON.stringify(clean[kind](d))).run();
    return json({});
  }
  if (request.method === 'DELETE') {
    await env.DB.prepare('DELETE FROM docs WHERE kind = ? AND id = ?').bind(kind, id).run();
    return json({});
  }
  return fail('invalid', 405);
}

async function photo(request, env, id) {
  const o = await env.PHOTOS.get(id);
  if (!o) return new Response('Not found', { status: 404 });
  return new Response(o.body, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'public, max-age=86400', etag: o.httpEtag, 'x-content-type-options': 'nosniff' } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url), path = url.pathname;
    if (url.hostname.startsWith('www.')) {
      url.hostname = url.hostname.slice(4);
      return Response.redirect(url.href, 301);
    }
    try {
      // Writes go to /admin?api=<kind>/<id>, the same path as the page, so one Access login covers both.
      if (path === '/admin' || path.startsWith('/admin/')) {
        const api = path === '/admin' && url.searchParams.has('api');
        if (!(await allowed(request, env))) return api ? fail('signin', 401) : new Response('Posting is locked. Sign-in is not set up for this address yet.', { status: 403 });
        if (api) return await admin(request, env, url);
        const page = await env.ASSETS.fetch(new Request(url.origin + '/'));
        return new Response(page.body, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY', 'x-robots-tag': 'noindex' } });
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') return fail('invalid', 405);
      if (path === '/api/data') {
        await schema(env);
        const [adventures, posts] = await Promise.all([load(env, 'adventures'), load(env, 'posts')]);
        return json({ adventures, posts });
      }
      if (path.startsWith('/photo/')) {
        const id = path.slice(7);
        return PHOTO.test(id) ? await photo(request, env, id) : new Response('Not found', { status: 404 });
      }
      return env.ASSETS.fetch(request);
    } catch (e) {
      console.error(e);
      return fail('unavailable', 500);
    }
  },
};
