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

module.exports = function makeInvites({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, readBody, clientIp, limited }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const ORIGINS = [SITE, SITE.replace('://', '://www.')];
  const EJ_URL = E.EMAILJS_API_URL || 'https://api.emailjs.com/api/v1.0/email/send';
  const key = (token) => `invites/${sha(token)}.json`;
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
      return send(res, 200, { ok: true, kind: inv.kind, page: KINDS[inv.kind].hash, ...(inv.kind === 'law' ? { email: inv.email } : {}) }, H);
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
        app: i.link ? { portal: i.link.portal, status: i.link.status, issuedAt: i.link.issuedAt, linkedAt: i.link.linkedAt || null } : null });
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
      await putJSON(key(token), inv);
      const url = `${SITE}/?invite=${token}#${KINDS[kind].hash}`;
      return send(res, 200, { id, url, qr: qrSvg(url), expiresAt: inv.expiresAt, type: KINDS[kind].label, email, emailReady: emailReady() });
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
      return send(res, 200, { ok: true, invites: out, waitlist: wl, attorneys: at });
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
  return { route, admin, qrSvg, emailReady, links, internal, alerts, waitlist, attorneys };
};
