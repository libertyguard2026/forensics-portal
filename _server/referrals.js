'use strict';
// Nonprofit referral codes (LG-NP-001 …): one permanent QR code and link per nonprofit, used on all its flyers.
// The website reports visits (QR scan vs link) and taps to get the app. Only totals are kept, never personal details.
module.exports = function makeReferrals({ E, putJSON, getJSON, store, BUCKET, sha, clean, send, readBody, clientIp, limited, qrSvg }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const ORIGINS = [SITE, SITE.replace('://', '://www.')];
  const ID_RE = /^LG-NP-\d{3,5}$/;
  const key = (id) => `referrals/${id}.json`;
  const today = () => new Date().toISOString().slice(0, 10);
  const links = (id) => ({ linkUrl: `${SITE}/?ref=${id}`, qrUrl: `${SITE}/?ref=${id}&via=qr` });
  async function body(req) { try { return JSON.parse((await readBody(req, 8000)).toString() || '{}'); } catch (e) { return {}; } }

  function pub(r) {
    const c = r.counts || {};
    const days = [];
    for (let i = 29; i >= 0; i--) { const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); const x = (r.days || {})[d] || {}; days.push({ d, qr: x.qr || 0, link: x.link || 0, app: x.app || 0, reg: x.reg || 0 }); }
    return { id: r.id, name: r.name, city: r.city, active: r.active, createdAt: r.createdAt, qr: c.qr || 0, link: c.link || 0, app: c.app || 0, reg: c.reg || 0, unique: (r.uniq || []).length, days, ...links(r.id) };
  }

  // ---------- public (from libertyguardapp.com) ----------
  async function route(req, res, parts) {
    const o = req.headers.origin;
    if (req.method === 'OPTIONS') {
      if (!ORIGINS.includes(o)) { res.writeHead(403); return res.end(); }
      res.writeHead(204, { 'access-control-allow-origin': o, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600', vary: 'Origin' });
      return res.end();
    }
    const H = ORIGINS.includes(o) ? { 'access-control-allow-origin': o, vary: 'Origin' } : null;
    if (req.method !== 'POST' || !H) return send(res, 403, { error: 'forbidden' });
    if (limited('ref:' + clientIp(req), 60, 900e3)) return send(res, 429, { error: 'slow down' }, H);
    const b = await body(req); const id = String(b.ref || '').toUpperCase();
    const ev = parts[0] === 'app' ? 'app' : (b.via === 'qr' ? 'qr' : 'link');
    if (!ID_RE.test(id) || (parts[0] !== 'hit' && parts[0] !== 'app')) return send(res, 400, { error: 'bad request' }, H);
    const r = await getJSON(key(id));
    if (!r || !r.active) return send(res, 200, { ok: true }, H); // unknown or paused codes are simply not counted
    const vid = /^[0-9a-f]{32}$/.test(String(b.vid || '')) ? b.vid : '';
    r.counts = r.counts || {}; r.days = r.days || {}; r.uniq = r.uniq || []; r.apped = r.apped || [];
    const h = vid ? sha(id + ':' + vid).slice(0, 24) : '';
    if (ev === 'app') { if (h && r.apped.includes(h)) return send(res, 200, { ok: true }, H); if (h) r.apped = r.apped.concat(h).slice(-20000); }
    else if (h && !r.uniq.includes(h)) r.uniq = r.uniq.concat(h).slice(-20000);
    r.counts[ev] = (r.counts[ev] || 0) + 1;
    const d = today(); r.days[d] = r.days[d] || {}; r.days[d][ev] = (r.days[d][ev] || 0) + 1;
    const keep = Object.keys(r.days).sort().slice(-60); const nd = {}; keep.forEach((k) => (nd[k] = r.days[k])); r.days = nd;
    await putJSON(key(id), r);
    return send(res, 200, { ok: true }, H);
  }

  // ---------- admin ----------
  async function all() {
    const keys = (await store.list(BUCKET, 'referrals/')).filter((k) => /LG-NP-\d+\.json$/.test(k));
    const out = []; for (const k of keys) { const r = await getJSON(k); if (r) out.push(pub(r)); }
    return out.sort((a, b) => (a.id < b.id ? -1 : 1));
  }
  async function admin(req, res, parts) {
    if (req.method === 'GET' && parts.length === 0) return send(res, 200, await all());
    if (req.method === 'POST' && parts.length === 0) {
      const b = await body(req); const name = clean(b.name, 120); const city = clean(b.city, 120);
      if (!name) return send(res, 400, { error: "Enter the nonprofit's name." });
      if (!city) return send(res, 400, { error: 'Enter its city and country.' });
      const seq = (await getJSON('referrals/_seq.json')) || { n: 0 };
      seq.n += 1; await putJSON('referrals/_seq.json', seq);
      const id = 'LG-NP-' + String(seq.n).padStart(3, '0');
      const r = { id, name, city, active: true, createdAt: new Date().toISOString(), counts: {}, days: {}, uniq: [], apped: [] };
      await putJSON(key(id), r);
      const p = pub(r); return send(res, 200, { ...p, qr: qrSvg(p.qrUrl) });
    }
    if (parts.length === 1 && ID_RE.test(parts[0]) && req.method === 'GET') {
      const r = await getJSON(key(parts[0])); if (!r) return send(res, 404, { error: 'not found' });
      const p = pub(r); return send(res, 200, { ...p, qr: qrSvg(p.qrUrl) });
    }
    if (parts.length === 2 && ID_RE.test(parts[0]) && parts[1] === 'active' && req.method === 'POST') {
      const r = await getJSON(key(parts[0])); if (!r) return send(res, 404, { error: 'not found' });
      const b = await body(req); r.active = !!b.active; await putJSON(key(r.id), r);
      return send(res, 200, { ok: true, active: r.active });
    }
    return send(res, 404, { error: 'not found' });
  }
  return { route, admin, nextId: async () => 'LG-NP-' + String(((await getJSON('referrals/_seq.json')) || { n: 0 }).n + 1).padStart(3, '0') };
};
