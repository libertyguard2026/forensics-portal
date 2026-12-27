'use strict';
// Personal and Family waiting list (approved by David, Dec 23 2026).
// On the website (Personal / Family pages): details → 6-digit email code → Didit ID check (through the Liberty Guard
// app server on this same server, so the verified ID belongs to the member's future app account).
// Records: waitlist/<sha(email)>.json. Alerts: email confirmed, registered (ID results come from the app).
const crypto = require('crypto');
const CODE_MIN = 10, CODE_TRIES = 5, PASS_DAYS = 30;
const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$/;
const LABEL = { personal: 'Individual', family: 'Family' };

module.exports = function makeWaitlist({ E, putJSON, getJSON, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp }) {
  const BRIDGE = (E.APP_BRIDGE_URL || 'http://127.0.0.1:3000/internal/dfip').replace(/\/$/, '');
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const key = (email) => `waitlist/${sha('wl:' + email)}.json`;
  const now = () => Date.now();

  async function app(pathPart, payload) {
    const k = E.DFIP_BRIDGE_KEY || '';
    if (k.length < 32) return { status: 503, body: { error: 'off' } };
    try {
      const r = await fetch(`${BRIDGE}/waitlist/${pathPart}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-dfip-bridge-key': k }, body: JSON.stringify(payload || {}), signal: AbortSignal.timeout(20000) });
      return { status: r.status, body: await r.json().catch(() => ({})) };
    } catch (e) { return { status: 503, body: { error: 'unreachable' } }; }
  }

  async function mail(to, subject, lines, linkUrl, linkText) {
    const text = lines.join('\n\n') + (linkUrl ? `\n\n${linkText}: ${linkUrl}` : '') + '\n\nLiberty Guard Support';
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">${lines.map((l) => `<p>${l}</p>`).join('')}${linkUrl ? `<p><a href="${esc(linkUrl)}" style="color:#5b3fd6">${esc(linkText)}</a></p>` : ''}<p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
    await smtp.send({ to, subject, text, html });
  }

  async function route(req, res, parts) {
    if (req.method === 'OPTIONS') return preflight(req, res);
    const H = cors(req);
    if (req.method !== 'POST' || !H['access-control-allow-origin']) return send(res, 403, { error: 'forbidden' });
    const ip = clientIp(req);
    if (limited('wl:' + ip, 60, 900e3)) return send(res, 429, { error: 'Too many requests. Please wait a few minutes and try again.' }, H);
    const b = await body(req);
    const action = parts[0];
    const email = clean(b.email, 200).toLowerCase();
    if (!EMAIL_RE.test(email)) return send(res, 400, { error: 'Please enter a valid email address.' }, H);
    const k = key(email);
    let rec = await getJSON(k).catch(() => null);

    if (action === 'start') {
      const kind = b.kind === 'family' ? 'family' : b.kind === 'personal' ? 'personal' : '';
      const first = clean(b.firstName, 80), last = clean(b.lastName, 80);
      const where = regions.normalize(b.country, b.region);
      const members = kind === 'family' ? Math.round(Number(b.members)) : 0;
      if (!kind) return send(res, 400, { error: 'Please choose Personal or Family Care.' }, H);
      if (!first || !last) return send(res, 400, { error: 'Please enter your first and last name.' }, H);
      if (!where) return send(res, 400, { error: String(b.country || '') === 'United Kingdom' ? 'Please choose your region in England.' : 'Please choose your state.' }, H);
      if (kind === 'family' && (!Number.isFinite(members) || members < 2 || members > 20)) return send(res, 400, { error: 'Please enter how many family members (2 to 20).' }, H);
      if (!smtp.ready()) return send(res, 503, { error: 'Sign-up emails are not switched on yet. Please try again later.' }, H);
      if (rec && rec.code && now() - Date.parse(rec.code.sentAt) < 30e3) return send(res, 429, { error: 'A code was just sent. Please wait 30 seconds before asking for another.' }, H);
      if (limited('wlsend:' + sha(email), 6, 3600e3)) return send(res, 429, { error: 'Too many codes requested. Please try again in an hour.' }, H);
      const code = String(crypto.randomInt(0, 1e6)).padStart(6, '0');
      try {
        await smtp.send({ to: email, subject: 'Your Liberty Guard code',
          text: `Your Liberty Guard verification code is ${code}. It expires in ${CODE_MIN} minutes. If you didn't ask for this code, you can ignore this email.`,
          html: `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">Your Liberty Guard verification code is<div style="font-size:30px;letter-spacing:.3em;font-weight:bold;margin:14px 0">${code}</div>It expires in ${CODE_MIN} minutes. If you didn't ask for this code, you can ignore this email.<p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>` });
      } catch (e) { console.error(new Date().toISOString(), 'waitlist code email failed', e.message); return send(res, 502, { error: "We couldn't send the email just now. Please try again in a moment." }, H); }
      const at = new Date().toISOString();
      rec = Object.assign(rec || { id: rid(8), email, createdAt: at, events: [] }, {
        kind, firstName: first, lastName: last, country: where.country, region: where.region, members: members || null,
        // Nonprofit referral (flyer QR code or link, LG-NP-…): kept so the registration is counted for that nonprofit.
        ref: (rec && rec.ref) || (/^LG-NP-\d{3,5}$/.test(String(b.ref || '').toUpperCase()) ? String(b.ref).toUpperCase() : null),
        status: rec && (rec.status === 'registered' || rec.status === 'verified') ? rec.status : 'started',
        code: { h: sha(email + ':' + code), exp: new Date(now() + CODE_MIN * 60e3).toISOString(), tries: 0, sentAt: at }
      });
      await putJSON(k, rec);
      return send(res, 200, { ok: true, minutes: CODE_MIN }, H);
    }

    if (!rec) return send(res, 404, { error: 'Please start again with your details.' }, H);

    if (action === 'verify') {
      const code = String(b.code || '').replace(/\D/g, '');
      if (!/^\d{6}$/.test(code)) return send(res, 400, { error: 'Enter the 6-digit code from your email.' }, H);
      if (!rec.code) return send(res, 400, { error: 'Please ask for a new code.' }, H);
      if (Date.parse(rec.code.exp) < now()) return send(res, 400, { error: 'This code has expired. Please ask for a new code.' }, H);
      if (rec.code.tries >= CODE_TRIES) return send(res, 400, { error: 'Too many wrong codes. Please ask for a new code.' }, H);
      if (!crypto.timingSafeEqual(Buffer.from(sha(email + ':' + code)), Buffer.from(rec.code.h))) {
        rec.code.tries += 1; await putJSON(k, rec);
        return send(res, 400, { error: rec.code.tries < CODE_TRIES ? "That code isn't right. Please check your email and try again." : 'Too many wrong codes. Please ask for a new code.' }, H);
      }
      // The member's app account record (same email) is prepared now so the ID check belongs to it.
      const made = await app('register', { email, firstName: rec.firstName, lastName: rec.lastName, kind: rec.kind, country: rec.country, region: rec.region, members: rec.members });
      if (made.status !== 200) return send(res, 503, { error: 'We could not finish your sign-up just now. Please try again in a few minutes.' }, H);
      const pass = rid(32);
      const at = new Date().toISOString();
      const first = !rec.registeredAt;
      rec.code = null;
      rec.pass = { h: sha(pass), exp: new Date(now() + PASS_DAYS * 86400e3).toISOString() };
      if (first) {
        rec.emailConfirmedAt = at; rec.registeredAt = at; rec.status = 'registered';
        rec.events = (rec.events || []).concat({ at, what: 'email_confirmed' }, { at, what: 'registered' }).slice(-30);
        const ev = { who: `${rec.firstName} ${rec.lastName}`, category: LABEL[rec.kind], region: rec.region === 'District of Columbia' ? 'Washington, D.C.' : rec.region, at };
        alerts.notify({ type: 'email_confirmed', ...ev }).catch(() => {});
        if (rec.ref) { const rk = `referrals/${rec.ref}.json`; const rr = await getJSON(rk).catch(() => null);
          if (rr && rr.active) { rr.counts = rr.counts || {}; rr.counts.reg = (rr.counts.reg || 0) + 1; rr.counts['reg_' + rec.kind] = (rr.counts['reg_' + rec.kind] || 0) + 1; const d = at.slice(0, 10); rr.days = rr.days || {}; rr.days[d] = rr.days[d] || {}; rr.days[d].reg = (rr.days[d].reg || 0) + 1; await putJSON(rk, rr).catch(() => {}); } }
        alerts.notify({ type: 'registered', ...ev }).catch(() => {});
      }
      await putJSON(k, rec);
      if (first) {
        const page = rec.kind === 'family' ? 'invite-family' : 'invite-personal';
        mail(email, "You're on the Liberty Guard waiting list", [`Thank you, ${rec.firstName}. You're on the Liberty Guard waiting list.`, 'If you have not finished your ID check yet, you can do it any time from the link below.'],
          `${SITE}/?wl=${encodeURIComponent(pass)}&e=${encodeURIComponent(email)}#${page}`, 'Finish my ID check').catch(() => {});
      }
      return send(res, 200, { ok: true, pass, idStatus: made.body && made.body.idStatus || 'not_started' }, H);
    }

    // Everything below needs the pass from the confirmed email.
    const pass = String(b.pass || '');
    if (!rec.pass || !pass || Date.parse(rec.pass.exp) < now() || !crypto.timingSafeEqual(Buffer.from(sha(pass)), Buffer.from(rec.pass.h))) {
      return send(res, 401, { error: 'This sign-up link has expired. Please start again with your details.' }, H);
    }

    if (action === 'status') {
      const r = await app('status', { email });
      return send(res, 200, { ok: true, firstName: rec.firstName, kind: rec.kind, region: rec.region === 'District of Columbia' ? 'Washington, D.C.' : rec.region, idStatus: (r.body && r.body.idStatus) || 'not_started' }, H);
    }

    if (action === 'identity') {
      if (!b.policyAccepted || !b.faceConsent) return send(res, 400, { error: 'Please accept the policy and agree to the face check first.' }, H);
      if (limited('wlidv:' + sha(email), 8, 3600e3)) return send(res, 429, { error: 'Too many attempts. Please try again in an hour.' }, H);
      const page = rec.kind === 'family' ? 'invite-family' : 'invite-personal';
      const r = await app('identity', { email, documentType: b.documentType === 'passport' ? 'passport' : 'drivers_licence', consentAt: new Date().toISOString(),
        callback: `${SITE}/?wl=${encodeURIComponent(pass)}&e=${encodeURIComponent(email)}&id=returned#${page}` });
      if (r.status !== 200 || !r.body || !r.body.url) return send(res, 503, { error: (r.body && r.body.error) || 'The ID check could not start just now. Please try again.' }, H);
      return send(res, 200, { ok: true, url: r.body.url }, H);
    }
    return send(res, 404, { error: 'not found' }, H);
  }

  /** For the admin Registrations activity list. */
  async function feed(store, BUCKET) {
    const keys = (await store.list(BUCKET, 'waitlist/')).filter((x) => x.endsWith('.json'));
    const out = [];
    for (const x of keys) {
      const r = await getJSON(x).catch(() => null);
      if (!r || !r.email) continue;
      out.push({ kind: r.kind, email: r.email, name: `${r.firstName || ''} ${r.lastName || ''}`.trim(), country: r.country, region: r.region, status: r.status, events: (r.events || []).slice(-10) });
    }
    return out;
  }
  return { route, feed };
};
