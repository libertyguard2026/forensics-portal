'use strict';
// Private website invitations (attorneys and law firms, nonprofits, data collection agencies).
// The admin creates an invite for one work email; the invitee opens the link or scans its QR code,
// receives a 6-digit code at that email (sent through EmailJS from support@libertyguardapp.com),
// and continues to their own invite page. Invites are single use and expire after 30 days.
const crypto = require('crypto');
const QRCode = require('./vendor/qrcode');
const QRLevel = require('./vendor/qrcode/QRErrorCorrectLevel');

const KINDS = {
  law: { hash: 'invite-law', label: 'Attorney or law firm' },
  nonprofit: { hash: 'invite-nonprofit', label: 'Nonprofit' },
  agency: { hash: 'invite-agency', label: 'Data collection agency' },
  personal: { hash: 'invite-personal', label: 'Personal', open: true },
  family: { hash: 'invite-family', label: 'Family', open: true },
};
const INVITE_DAYS = 30, CODE_MIN = 10, CODE_TRIES = 5, PASS_HOURS = 24;
const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$/;

function qrSvg(text) {
  const q = new QRCode(-1, QRLevel.M); q.addData(text); q.make();
  const n = q.getModuleCount(), m = 4, size = n + m * 2; let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c + m} ${r + m}h1v1h-1z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

// QR code as a PNG image (for emails: Gmail and Outlook don't show SVG images). Built with Node's zlib only.
const zlib = require('zlib');
const CRC = (() => { const t = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = CRC[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function qrPng(text, scale = 8) {
  const q = new QRCode(-1, QRLevel.M); q.addData(text); q.make();
  const n = q.getModuleCount(), m = 4, size = (n + m * 2) * scale;
  const raw = Buffer.alloc((size + 1) * size, 255);
  for (let y = 0; y < size; y++) {
    raw[y * (size + 1)] = 0;
    const r = Math.floor(y / scale) - m;
    for (let x = 0; x < size; x++) { const c = Math.floor(x / scale) - m; if (r >= 0 && c >= 0 && r < n && c < n && q.isDark(r, c)) raw[y * (size + 1) + 1 + x] = 0; }
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 0; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}
const inviteEmail = require('./attorney-invite-email');
const npEmail = require('./nonprofit-invite-email');
// Invitation emails the portal sends (Dec 26-27 2026): attorneys and nonprofits.
const MAILS = { law: inviteEmail, nonprofit: npEmail };

module.exports = function makeInvites({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, readBody, clientIp, limited }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const ORIGINS = [SITE, SITE.replace('://', '://www.')];
  const EJ_URL = E.EMAILJS_API_URL || 'https://api.emailjs.com/api/v1.0/email/send';
  const key = (token) => `invites/${sha(token)}.json`;
  const tokKey = (token) => `invite-tokens/${sha(token)}.json`; // sealed; kept only until the invitation email is sent
  const now = () => Date.now();
  const lower = (s) => clean(s, 200).toLowerCase();

  function cors(req) {
    const o = req.headers.origin;
    return ORIGINS.includes(o) ? { 'access-control-allow-origin': o, vary: 'Origin' } : {};
  }
  function preflight(req, res) {
    const o = req.headers.origin;
    if (!ORIGINS.includes(o)) { res.writeHead(403); return res.end(); }
    res.writeHead(204, { 'access-control-allow-origin': o, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600', vary: 'Origin' });
    res.end();
  }
  async function body(req) { try { return JSON.parse((await readBody(req, 20000)).toString() || '{}'); } catch (e) { return {}; } }
  function state(inv) {
    if (inv.status === 'revoked') return 'revoked';
    if (inv.status === 'registered') return 'used';
    if (Date.parse(inv.expiresAt) < now()) return 'expired';
    return 'ok';
  }
  const STATE_MSG = {
    revoked: 'This invitation is no longer valid.',
    used: 'This invitation has already been used.',
    expired: 'This invitation has expired. Please ask Liberty Guard for a new one.',
    missing: 'This invitation link is not valid. Please open the link from your invitation email or scan its QR code again.',
  };
  async function load(t) {
    if (!/^[0-9a-f]{64}$/.test(String(t || ''))) return null;
    return getJSON(key(t));
  }

  const smtp = require('./smtp')(E);
  const links = require('./links')({ E, putJSON, getJSON, sha, send, readBody, limited, qrSvg });
  const alerts = require('./alerts')({ E, putJSON, getJSON, smtp });
  const regions = require('./regions');
  const emails = require('./emails')({ E, smtp });
  /** Category shown on the admin Registrations page and in alerts. */
  const category = (inv) => inv.kind === 'law' ? (inv.registration && inv.registration.as === 'firm' ? 'Law firm' : inv.registration && inv.registration.as === 'attorney' ? 'Attorney' : 'Attorney or law firm') : KINDS[inv.kind].label;
  const whoOf = (inv) => (inv.registration && inv.registration.organization) || inv.email || 'Someone';
  /** Records an invitation event and sends the matching alert (email and text) without waiting for it. */
  function addEvent(inv, what, at) {
    at = at || new Date().toISOString();
    inv.events = (inv.events || []).concat({ at, what }).slice(-50);
    if (what === 'opened' || what === 'email_confirmed' || what === 'registered') {
      const reg = inv.registration || {};
      alerts.notify({ type: what, who: whoOf(inv), category: category(inv), region: reg.region || '', at }).catch(() => {});
    }
  }
  const emailReady = () => smtp.ready() || !!E.EMAILJS_INVITE_TEMPLATE;
  async function sendCode(inv, code) {
    if (smtp.ready()) {
      const text = `Your Liberty Guard verification code is ${code}. It expires in ${CODE_MIN} minutes. If you didn't ask for this code, you can ignore this email.`;
      const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">Your Liberty Guard verification code is<div style="font-size:30px;letter-spacing:.3em;font-weight:bold;margin:14px 0">${code}</div>It expires in ${CODE_MIN} minutes. If you didn't ask for this code, you can ignore this email.<p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
      try { await smtp.send({ to: inv.email, subject: 'Your Liberty Guard code', text, html }); return { ok: true }; }
      catch (e) { console.error(new Date().toISOString(), 'invite email failed (smtp)', e.message); return { ok: false }; }
    }
    if (!E.EMAILJS_INVITE_TEMPLATE) return { ok: false, off: true };
    const payload = {
      service_id: E.EMAILJS_SERVICE_ID || 'service_19rfz2b',
      template_id: E.EMAILJS_INVITE_TEMPLATE,
      user_id: E.EMAILJS_PUBLIC_KEY || 'yOhoE0_-spxnpeLIA',
      template_params: { to_email: inv.email, code, minutes: String(CODE_MIN), invite_type: KINDS[inv.kind].label },
    };
    if (E.EMAILJS_PRIVATE_KEY) payload.accessToken = E.EMAILJS_PRIVATE_KEY;
    try {
      const r = await fetch(EJ_URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload), signal: AbortSignal.timeout(15000) });
      if (!r.ok) { console.error(new Date().toISOString(), 'invite email failed', r.status, (await r.text()).slice(0, 200)); return { ok: false }; }
      return { ok: true };
    } catch (e) { console.error(new Date().toISOString(), 'invite email failed', e.message); return { ok: false }; }
  }

  // ---------- public routes (called from libertyguardapp.com) ----------
  async function route(req, res, parts) {
    if (req.method === 'OPTIONS') return preflight(req, res);
    // QR code image inside an attorney's invitation email (the token is already in that email's button link).
    if (req.method === 'GET' && parts[0] === 'qr' && /^[0-9a-f]{64}\.png$/.test(parts[1] || '')) {
      if (limited('invite-qr:' + clientIp(req), 600, 900e3)) return send(res, 429, { error: 'Too many requests.' });
      const t = parts[1].slice(0, 64); const inv = await load(t);
      if (!inv || !MAILS[inv.kind]) return send(res, 404, { error: 'not found' });
      const png = qrPng(`${SITE}/?invite=${t}#${KINDS[inv.kind].hash}`);
      res.writeHead(200, { 'content-type': 'image/png', 'content-length': png.length, 'cache-control': 'private, max-age=86400' });
      return res.end(png);
    }
    const H = cors(req);
    if (req.method !== 'POST' || !H['access-control-allow-origin']) return send(res, 403, { error: 'forbidden' });
    const ip = clientIp(req);
    if (limited('invite:' + ip, 120, 900e3)) return send(res, 429, { error: 'Too many requests. Please wait a few minutes and try again.' }, H);
    const b = await body(req); const t = String(b.t || '');
    const inv = await load(t);
    if (!inv) return send(res, 404, { error: STATE_MSG.missing }, H);
    const st = state(inv);
    const action = parts[0];

    if (action === 'check') {
      if (st !== 'ok') return send(res, 410, { error: STATE_MSG[st], kind: inv.kind, page: KINDS[inv.kind].hash }, H);
      // First visit to the invitation page (every kind): recorded for the admin Registrations page and alerted.
      if (!inv.openedAt) { inv.openedAt = new Date().toISOString(); if (KINDS[inv.kind].open && inv.status === 'sent') inv.status = 'opened'; addEvent(inv, 'opened', inv.openedAt); await putJSON(key(t), inv); }
      // Attorneys and law firms (Dec 26 2026): their personal invitation link opens the Attorney Connect page straight away
      // (no email code); the invited email is used for their pre-verification.
      return send(res, 200, { ok: true, kind: inv.kind, page: KINDS[inv.kind].hash, ...(inv.kind === 'law' || inv.kind === 'nonprofit' ? { email: inv.email } : {}) }, H);
    }
    if (st !== 'ok') return send(res, 410, { error: STATE_MSG[st] }, H);
    if (KINDS[inv.kind].open) return send(res, 400, { error: 'This invitation does not need an email code.' }, H);

    if (action === 'send') {
      const email = lower(b.email);
      if (!EMAIL_RE.test(email)) return send(res, 400, { error: 'Please enter your work email.' }, H);
      if (email !== inv.email) return send(res, 403, { error: 'This invitation was sent to a different email address. Please use the work email your invitation was sent to.' }, H);
      if (inv.code && now() - Date.parse(inv.code.sentAt) < 30e3) return send(res, 429, { error: 'A code was just sent. Please wait 30 seconds before asking for another.' }, H);
      if (limited('invsend:' + sha(t), 6, 3600e3)) return send(res, 429, { error: 'Too many codes requested. Please try again in an hour.' }, H);
      const code = String(crypto.randomInt(0, 1e6)).padStart(6, '0');
      const r = await sendCode(inv, code);
      if (!r.ok) return send(res, r.off ? 503 : 502, { error: r.off ? 'Invitation emails are not switched on yet. Please try again later.' : "We couldn't send the email just now. Please try again in a moment." }, H);
      inv.code = { h: sha(t + ':' + code), exp: new Date(now() + CODE_MIN * 60e3).toISOString(), tries: 0, sentAt: new Date().toISOString() };
      inv.events = (inv.events || []).concat({ at: inv.code.sentAt, what: 'code_sent' }).slice(-50);
      await putJSON(key(t), inv);
      return send(res, 200, { ok: true, minutes: CODE_MIN }, H);
    }

    if (action === 'verify') {
      const code = String(b.code || '').replace(/\D/g, '');
      if (!/^\d{6}$/.test(code)) return send(res, 400, { error: 'Enter the 6-digit code from your email.' }, H);
      if (!inv.code) return send(res, 400, { error: 'Please ask for a code first.' }, H);
      if (Date.parse(inv.code.exp) < now()) return send(res, 400, { error: 'This code has expired. Please ask for a new code.' }, H);
      if (inv.code.tries >= CODE_TRIES) return send(res, 400, { error: 'Too many wrong codes. Please ask for a new code.' }, H);
      const ok = crypto.timingSafeEqual(Buffer.from(sha(t + ':' + code)), Buffer.from(inv.code.h));
      if (!ok) {
        inv.code.tries += 1; await putJSON(key(t), inv);
        const left = CODE_TRIES - inv.code.tries;
        return send(res, 400, { error: left > 0 ? `That code isn't right. Please check your email and try again.` : 'Too many wrong codes. Please ask for a new code.' }, H);
      }
      const pass = rid(32);
      inv.code = null; inv.status = 'verified'; inv.verifiedAt = inv.verifiedAt || new Date().toISOString();
      inv.pass = { h: sha(pass), exp: new Date(now() + PASS_HOURS * 3600e3).toISOString() };
      addEvent(inv, 'email_confirmed');
      await putJSON(key(t), inv);
      return send(res, 200, { ok: true, kind: inv.kind, page: KINDS[inv.kind].hash, pass }, H);
    }

    if (action === 'register') {
      if (inv.kind !== 'nonprofit' && inv.kind !== 'agency') return send(res, 404, { error: 'not found' }, H);
      if (!inv.pass || Date.parse(inv.pass.exp) < now() || !/^[0-9a-f]{64}$/.test(String(b.pass || '')) || sha(b.pass) !== inv.pass.h)
        return send(res, 401, { error: 'Please confirm your work email again to register.' }, H);
      const f = b.fields || {};
      const where = regions.normalize(f.country, f.region);
      const reg = { organization: clean(f.organization, 200), type: KINDS[inv.kind].label, country: clean(f.country, 80), region: where ? where.region : '', area: clean(f.area, 200), contact: clean(f.contact, 200), email: inv.email, foundingPrice: true, registeredAt: new Date().toISOString() };
      if (!reg.organization || !reg.country || !reg.area || !reg.contact) return send(res, 400, { error: 'Please fill in every field.' }, H);
      if (!where) return send(res, 400, { error: reg.country === 'United Kingdom' ? 'Please choose your region in England.' : 'Please choose your state.' }, H);
      inv.registration = reg; inv.status = 'registered'; inv.pass = null;
      addEvent(inv, 'registered', reg.registeredAt);
      // One-time app code + QR code for linking this registration in the app.
      // Data collection agencies: access opens 6 months after the app launches, so their code is held until then
      // and sent from the admin portal (approved by David, Dec 23 2026).
      if (inv.kind === 'agency') {
        await putJSON(key(t), inv);
        return send(res, 200, { ok: true, link: null, held: true }, H);
      }
      const link = await links.issue(inv, key(t), inv.kind, { organization: reg.organization, country: where.country, region: where.region, area: reg.area, contact: reg.contact });
      await putJSON(key(t), inv);
      const emailed = await links.email(smtp, inv, link);
      return send(res, 200, { ok: true, link, emailed }, H);
    }

    if (action === 'link') {
      // Attorneys and law firms: after confirming their work email they choose Attorney or Law firm and get their app code.
      // Identity and licence verification are completed in the app's attorney portal.
      if (inv.kind !== 'law') return send(res, 404, { error: 'not found' }, H);
      if (!inv.pass || Date.parse(inv.pass.exp) < now() || !/^[0-9a-f]{64}$/.test(String(b.pass || '')) || sha(b.pass) !== inv.pass.h)
        return send(res, 401, { error: 'Please confirm your work email again to continue.' }, H);
      const as = b.as === 'firm' ? 'firm' : b.as === 'attorney' ? 'attorney' : '';
      const name = clean(b.name, 200);
      if (!as) return send(res, 400, { error: 'Choose Attorney or Law firm.' }, H);
      if (!name) return send(res, 400, { error: as === 'firm' ? "Enter your firm's name." : 'Enter your full name.' }, H);
      const where = regions.normalize(b.country, b.region);
      if (!where) return send(res, 400, { error: String(b.country || '') === 'United Kingdom' ? 'Please choose your region in England.' : 'Please choose where you practise.' }, H);
      const reg = { organization: name, type: as === 'firm' ? 'Law firm' : 'Attorney', as, country: where.country === 'US' ? 'United States' : 'United Kingdom', region: where.region, email: inv.email, registeredAt: new Date().toISOString() };
      inv.registration = reg; inv.status = 'registered'; inv.pass = null;
      addEvent(inv, 'registered', reg.registeredAt);
      const place = { country: where.country, region: where.region };
      const link = await links.issue(inv, key(t), as, as === 'firm' ? { organization: name, firmName: name, ...place } : { fullName: name, ...place });
      await putJSON(key(t), inv);
      const emailed = await links.email(smtp, inv, link);
      return send(res, 200, { ok: true, link, emailed }, H);
    }
    return send(res, 404, { error: 'not found' }, H);
  }

  // ---------- admin routes ----------
  async function list() {
    const keys = (await store.list(BUCKET, 'invites/')).filter((k) => k.endsWith('.json'));
    const out = [];
    for (const k of keys) {
      const i = await getJSON(k); if (!i) continue;
      out.push({ id: i.id, kind: i.kind, type: KINDS[i.kind].label, email: i.email, note: i.note || '', createdAt: i.createdAt, expiresAt: i.expiresAt,
        status: state(i) === 'expired' ? 'expired' : i.status, open: !!KINDS[i.kind].open, openedAt: i.openedAt || null, verifiedAt: i.verifiedAt || null, registration: i.registration || null,
        app: i.link ? { portal: i.link.portal, status: i.link.status, issuedAt: i.link.issuedAt, linkedAt: i.link.linkedAt || null } : null,
        mail: i.mail ? { status: i.mail.status, sentAt: i.mail.sentAt || null } : null });
    }
    return out.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }
  async function admin(req, res, parts) {
    if (req.method === 'GET' && parts.length === 0) return send(res, 200, await list());
    if (req.method === 'POST' && parts.length === 0) {
      const b = await body(req);
      const kind = KINDS[b.kind] ? b.kind : ''; const email = lower(b.email);
      if (!kind) return send(res, 400, { error: 'Choose who the invitation is for.' });
      if (!EMAIL_RE.test(email)) return send(res, 400, { error: KINDS[kind].open ? 'Enter their email.' : 'Enter their work email.' });
      const token = rid(32); const id = sha(token).slice(0, 12);
      const inv = { id, kind, email, note: clean(b.note, 200), createdAt: new Date().toISOString(), expiresAt: new Date(now() + INVITE_DAYS * 864e5).toISOString(), status: 'sent', events: [] };
      // Attorneys: the portal emails them the invitation (approved by David, Dec 26 2026).
      if (MAILS[kind]) inv.mail = { status: 'queued', queuedAt: inv.createdAt, tries: 0 };
      await putJSON(key(token), inv);
      if (MAILS[kind]) await putJSON(tokKey(token), { token });
      const url = `${SITE}/?invite=${token}#${KINDS[kind].hash}`;
      if (MAILS[kind]) mailSoon();
      return send(res, 200, { id, url, qr: qrSvg(url), expiresAt: inv.expiresAt, type: KINDS[kind].label, email, emailReady: emailReady(), mail: inv.mail ? 'queued' : null });
    }
    if (req.method === 'POST' && parts.length === 1 && parts[0] === 'bulk') {
      // Many attorneys at once: one invitation (own tracked link and QR code) and one email each.
      let b = {}; try { b = JSON.parse((await readBody(req, 300000)).toString() || '{}'); } catch (e) { b = {}; }
      const bk = b.kind === 'nonprofit' ? 'nonprofit' : 'law';
      const raw = Array.isArray(b.emails) ? b.emails : String(b.emails || '').split(/[\s,;]+/);
      const seen = new Set(), list = [], skipped = [];
      for (const r of raw) { const e = lower(r).replace(/^<|>$/g, ''); if (!e) continue; if (seen.has(e)) continue; seen.add(e); if (!EMAIL_RE.test(e)) skipped.push({ email: e, reason: 'Not a valid email' }); else list.push(e); }
      if (!list.length) return send(res, 400, { error: skipped.length ? 'None of these are valid email addresses.' : bk === 'nonprofit' ? 'Paste at least one nonprofit email.' : 'Paste at least one attorney email.' });
      if (list.length > 500) return send(res, 400, { error: 'Please paste up to 500 emails at a time.' });
      const active = new Set();
      for (const k of (await store.list(BUCKET, 'invites/')).filter((x) => x.endsWith('.json'))) { const i = await getJSON(k).catch(() => null); if (i && i.kind === bk && state(i) !== 'revoked' && state(i) !== 'expired') active.add(i.email); }
      const created = [];
      for (const email of list) {
        if (active.has(email)) { skipped.push({ email, reason: 'Already invited' }); continue; }
        const token = rid(32); const id = sha(token).slice(0, 12); const at = new Date().toISOString();
        const inv = { id, kind: bk, email, note: clean(b.note, 200), createdAt: at, expiresAt: new Date(now() + INVITE_DAYS * 864e5).toISOString(), status: 'sent', events: [], mail: { status: 'queued', queuedAt: at, tries: 0 } };
        await putJSON(key(token), inv); await putJSON(tokKey(token), { token });
        const url = `${SITE}/?invite=${token}#${KINDS[bk].hash}`;
        created.push({ id, email, url, qr: qrSvg(url), expiresAt: inv.expiresAt });
      }
      if (created.length) mailSoon();
      return send(res, 200, { ok: true, created, skipped, mailReady: smtp.ready() });
    }
    if (req.method === 'GET' && (parts.length === 1 || parts.length === 2) && parts[0] === 'preview') {
      const pk = parts[1] === 'nonprofit' ? 'nonprofit' : 'law';
      // The attorney invitation email as attorneys receive it (example link and QR code).
      const url = `${SITE}/?invite=${'0'.repeat(64)}#${KINDS[pk].hash}`;
      const m = MAILS[pk].build({ url, qrUrl: 'data:image/png;base64,' + qrPng(url, 6).toString('base64') });
      // The admin page only shows its own images, so the preview carries the logo inside it (real emails load it from libertyguardapp.com).
      let logo = ''; try { logo = 'data:image/png;base64,' + require('fs').readFileSync(require('path').join(__dirname, 'email-cube-lavender.png')).toString('base64'); } catch (e) {}
      return send(res, 200, { subject: m.subject, html: logo ? m.html.split('https://libertyguardapp.com/email/cube-lavender.png').join(logo) : m.html });
    }
    if (req.method === 'POST' && parts.length === 2 && parts[1] === 'revoke' && /^[0-9a-f]{12}$/.test(parts[0])) {
      const keys = (await store.list(BUCKET, 'invites/')).filter((k) => k.endsWith('.json'));
      for (const k of keys) { const i = await getJSON(k); if (i && i.id === parts[0]) { i.status = 'revoked'; i.code = null; i.pass = null; await putJSON(k, i); return send(res, 200, { ok: true }); } }
      return send(res, 404, { error: 'not found' });
    }
    if (req.method === 'POST' && parts.length === 2 && parts[1] === 'app-code' && /^[0-9a-f]{12}$/.test(parts[0])) {
      // A new app code for a registered organisation or attorney who lost theirs (the old code stops working).
      const keys = (await store.list(BUCKET, 'invites/')).filter((k) => k.endsWith('.json'));
      for (const k of keys) {
        const i = await getJSON(k); if (!i || i.id !== parts[0]) continue;
        if (i.status !== 'registered' || !i.registration) return send(res, 400, { error: 'This invitation has not been registered yet.' });
        if (i.link && i.link.status === 'linked') return send(res, 400, { error: 'This registration is already linked to an app account.' });
        const portal = i.kind === 'law' ? (i.registration.as === 'firm' ? 'firm' : 'attorney') : i.kind;
        const prev = i.link && i.link.key ? await getJSON(i.link.key) : null;
        const r = i.registration;
        const place = regions.normalize(r.country, r.region);
        const link = await links.issue(i, k, portal, (prev && prev.details) || { organization: r.organization, country: place ? place.country : r.country, region: r.region || '', area: r.area, contact: r.contact });
        await putJSON(k, i);
        const emailed = await links.email(smtp, i, link);
        return send(res, 200, { ok: true, link, email: i.email, emailed });
      }
      return send(res, 404, { error: 'not found' });
    }
    return send(res, 404, { error: 'not found' });
  }
  // ---------- attorney invitation emails: sent one at a time so Zoho's hourly limit is never reached ----------
  // Zoho allows 50-500 outside emails an hour depending on reputation, so one email every 90 seconds (40 an hour).
  const MAIL_GAP = Math.max(20, +(E.INVITE_MAIL_SECONDS || 90)) * 1000;
  const PUBLIC = (E.PUBLIC_URL || 'https://api.libertyguardapp.com').replace(/\/$/, '');
  let mailBusy = false, mailTimer = null, lastSent = 0;
  async function mailNext() {
    if (mailBusy || now() - lastSent < MAIL_GAP - 1000) return; mailBusy = true;
    try {
      if (!smtp.ready()) return;
      let next = null;
      for (const k of (await store.list(BUCKET, 'invites/')).filter((x) => x.endsWith('.json'))) {
        const i = await getJSON(k).catch(() => null);
        if (!i || !i.mail || i.mail.status !== 'queued') continue;
        if (state(i) !== 'ok') { i.mail.status = 'cancelled'; await putJSON(k, i); await forget(k); continue; }
        if (i.mail.retryAt && Date.parse(i.mail.retryAt) > now()) continue;
        if (!next || i.mail.queuedAt < next.i.mail.queuedAt) next = { k, i };
      }
      if (!next) return;
      const token = await tokenFor(next.k); if (!token) { next.i.mail.status = 'failed'; await putJSON(next.k, next.i); return; }
      const url = `${SITE}/?invite=${token}#${KINDS[next.i.kind].hash}`;
      const m = (MAILS[next.i.kind] || inviteEmail).build({ url, qrUrl: `${PUBLIC}/api/invite/qr/${token}.png` });
      lastSent = now();
      try {
        await smtp.send({ to: next.i.email, subject: m.subject, text: m.text, html: m.html, fromName: 'Liberty Guard' });
        next.i.mail = { ...next.i.mail, status: 'sent', sentAt: new Date().toISOString() };
        next.i.events = (next.i.events || []).concat({ at: next.i.mail.sentAt, what: 'email_sent' }).slice(-50);
      } catch (e) {
        console.error(new Date().toISOString(), 'attorney invite email failed', e.message);
        const tries = (next.i.mail.tries || 0) + 1;
        next.i.mail = { ...next.i.mail, tries, error: String(e.message || '').slice(0, 160), ...(tries >= 3 ? { status: 'failed' } : { retryAt: new Date(now() + 15 * 60e3).toISOString() }) };
      }
      await putJSON(next.k, next.i);
      if (next.i.mail.status !== 'queued') await forget(next.k);
    } catch (e) { console.error(new Date().toISOString(), 'attorney invite queue', e.message); }
    finally { mailBusy = false; }
  }
  // The token is not stored in the invite (only its hash is the file name), so it is kept sealed beside the queue entry.
  async function tokenFor(k) { const t = await getJSON(k.replace(/^invites\//, 'invite-tokens/')).catch(() => null); return t && t.token; }
  async function forget(k) { await putJSON(k.replace(/^invites\//, 'invite-tokens/'), { token: null }).catch(() => {}); }
  function mailSoon() { const wait = Math.max(0, lastSent + MAIL_GAP - now()); setTimeout(() => mailNext(), Math.min(wait, MAIL_GAP) + 500); }
  if (!E.NO_MAIL_TIMER) { mailTimer = setInterval(() => mailNext(), MAIL_GAP); if (mailTimer.unref) mailTimer.unref(); }

  // ---------- same-server feed for the Liberty Guard admin portal (Admin → Registrations) ----------
  async function internal(req, res, parts) {
    if (!links.trusted(req)) return send(res, 403, { error: 'forbidden' });
    let b = {};
    if (req.method === 'POST') { try { b = JSON.parse((await readBody(req, parts[0] === 'mail' ? 20e6 : 20000)).toString() || '{}'); } catch (e) { b = {}; } }
    if (parts[0] === 'registrations') {
      const keys = (await store.list(BUCKET, 'invites/')).filter((k) => k.endsWith('.json'));
      const out = [];
      for (const k of keys) {
        const i = await getJSON(k); if (!i || !i.id) continue;
        const r = i.registration || null;
        const lk = i.link && i.link.key ? await getJSON(i.link.key).catch(() => null) : null;
        out.push({ id: i.id, kind: i.kind, category: category(i), email: i.email, status: state(i) === 'expired' ? 'expired' : i.status,
          createdAt: i.createdAt, openedAt: i.openedAt || null, verifiedAt: i.verifiedAt || null,
          registration: r ? { organization: r.organization || '', as: r.as || '', country: r.country || '', region: r.region || '', registeredAt: r.registeredAt || null } : null,
          app: lk ? { status: lk.status, linkedAt: lk.linkedAt || null } : null,
          events: (i.events || []).filter((e) => e.what !== 'code_sent').slice(-20) });
      }
      const wl = await waitlist.feed(store, BUCKET).catch(() => []);
      // Attorney pre-verification steps (ID check, approval) for the app's Recent activity.
      const at = (await attorneys.list().catch(() => [])).map((r) => ({ as: r.as, name: r.name, email: r.email, country: r.country, region: r.region,
        events: (r.events || []).filter((e) => ['id_verified', 'id_failed', 'approved', 'declined'].includes(e.what)) }));
      const nps = (await nonprofits.list().catch(() => [])).map((r) => ({ as: 'nonprofit', name: r.org, email: r.email, country: r.country, region: r.region,
        events: (r.events || []).filter((e) => ['kyb_verified', 'id_verified', 'approved', 'declined', 'kyb_failed', 'id_failed'].includes(e.what)) }));
      return send(res, 200, { ok: true, invites: out, waitlist: wl, attorneys: at, nonprofits: nps });
    }
    if (parts[0] === 'alerts' && parts[1] === 'settings') {
      const s = b && b.settings ? await alerts.save(b.settings) : await alerts.settings();
      return send(res, 200, { ok: true, settings: s, channels: alerts.channels() });
    }
    if (parts[0] === 'alerts' && parts[1] === 'test') {
      const r = await alerts.notify({ type: 'registered', who: 'Test alert', category: 'Liberty Guard admin portal', at: new Date().toISOString() }, true);
      return send(res, 200, { ok: true, sent: r, channels: alerts.channels() });
    }
    if (parts[0] === 'mail') {
      // Member emails for the app (unlock code, launch email). Same-server only, with the private key.
      const r = await emails.handle(b);
      return send(res, r.status, r.body);
    }
    if (parts[0] === 'alerts' && parts[1] === 'send') {
      // Events that happen in the app (ID verified / failed) are alerted through here.
      const type = b.type === 'id_failed' ? 'id_failed' : b.type === 'id_verified' ? 'id_verified' : '';
      if (!type) return send(res, 400, { error: 'bad type' });
      const r = await alerts.notify({ type, who: clean(b.who, 120), category: clean(b.category, 60), region: clean(b.region, 60), at: new Date().toISOString() });
      return send(res, 200, { ok: true, sent: r });
    }
    return send(res, 404, { error: 'not found' });
  }

  const waitlist = require('./waitlist')({ E, putJSON, getJSON, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp });
  const attorneys = require('./attorneys')({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp, loadInvite: load, inviteKey: key, links });
  const nonprofits = require('./nonprofits')({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp, loadInvite: load, inviteKey: key, QRCode, QRLevel, qrPng });
  return { route, admin, qrSvg, emailReady, links, internal, alerts, waitlist, attorneys, nonprofits };
};
