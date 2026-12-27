'use strict';
// Nonprofit Community Partnership registration (approved by David, Dec 27 2026).
// On the nonprofit invite page, opened from the nonprofit's own invitation link or QR code:
//   1 Organization details → 2 $10.00 USD fee (Stripe) → 3 Didit verification: the organization (KYB) then the representative's ID (KYC)
//   → 3 Confirmed automatically when both are approved → 4 Invite packet: printable Personal Protection and Family Care
//   flyers carrying the nonprofit's own referral QR code (LG-NP-…), plus its referral links.
// Records: nonprofits/<sha('np:'+email)>.json. Didit is checked by polling (no extra webhooks needed).
const crypto = require('crypto');
const PASS_DAYS = 60;
const FEE_CENTS = 1000; // $10.00 USD organization verification fee, non-refundable (approved by David, Dec 27 2026)
const flyer = require('./flyer');

module.exports = function makeNonprofits({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp, loadInvite, inviteKey, QRCode, QRLevel, qrPng }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const PUBLIC = (E.PUBLIC_URL || 'https://api.libertyguardapp.com').replace(/\/$/, '');
  const DIDIT = (E.DIDIT_BASE || 'https://verification.didit.me').replace(/\/$/, '');
  const STRIPE = (E.STRIPE_API_BASE || 'https://api.stripe.com').replace(/\/$/, '');
  const key = (email) => `nonprofits/${sha('np:' + email)}.json`;
  const now = () => Date.now();
  const iso = () => new Date().toISOString();
  const resumeUrl = (rec, pass, extra) => `${SITE}/?np=${encodeURIComponent(pass)}&e=${encodeURIComponent(rec.email)}${extra || ''}#invite-nonprofit`;
  const ev = (rec, what) => { rec.events = (rec.events || []).concat({ at: iso(), what }).slice(-40); };
  const REF_RE = /^LG-NP-\d{3,5}$/;
  const refLinks = (id) => ({
    personal: `${SITE}/?ref=${id}#invite-personal`, family: `${SITE}/?ref=${id}#invite-family`,
    personalQr: `${SITE}/?ref=${id}&via=qr#invite-personal`, familyQr: `${SITE}/?ref=${id}&via=qr#invite-family`
  });
  // Didit statuses come as "Approved" (KYC) or "APPROVED" (KYB): compared without case.
  const norm = (s) => { const x = String(s || '').toLowerCase().replace(/_/g, ' '); return x === 'approved' ? 'Approved' : x === 'declined' ? 'Declined' : x === 'in review' ? 'In Review' : x ? clean(s, 40) : ''; };

  async function mail(to, subject, lines, linkUrl, linkText) {
    if (!smtp.ready()) return;
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const text = lines.join('\n\n') + (linkUrl ? `\n\n${linkText}: ${linkUrl}` : '') + '\n\nLiberty Guard Support';
    const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">${lines.map((l) => `<p>${esc(l)}</p>`).join('')}${linkUrl ? `<p><a href="${esc(linkUrl)}" style="color:#5b3fd6">${esc(linkText)}</a></p>` : ''}<p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
    try { await smtp.send({ to, subject, text, html }); } catch (e) { console.error(iso(), 'nonprofit email failed', e.message); }
  }

  // ---------- Didit: organization (KYB) and representative ID (KYC) ----------
  // Didit "Company onboarding" KYB workflow published by David on Dec 27 2026 (a workflow ID is not a secret).
  const KYB_WF = E.DIDIT_KYB_WORKFLOW_ID || '1d9b6e8a-bb49-43c5-b91a-d3e216920eff';
  const kybOn = () => !!(E.DIDIT_API_KEY && KYB_WF);
  const kycOn = () => !!(E.DIDIT_API_KEY && (E.DIDIT_NONPROFIT_WORKFLOW_ID || E.DIDIT_WORKFLOW_ID));
  async function diditStart(workflow, vendor, callback) {
    const r = await fetch(`${DIDIT}/v3/session/`, { method: 'POST', headers: { 'x-api-key': E.DIDIT_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ workflow_id: workflow, vendor_data: vendor, callback }), signal: AbortSignal.timeout(20000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.url) throw new Error('Didit session failed ' + r.status);
    return { sessionId: j.session_id, url: j.url };
  }
  async function diditStatus(s) {
    if (!s || !s.sessionId || s.status === 'Approved' || s.status === 'Declined' || !E.DIDIT_API_KEY) return null;
    try {
      const r = await fetch(`${DIDIT}/v3/session/${encodeURIComponent(s.sessionId)}/decision/`, { headers: { 'x-api-key': E.DIDIT_API_KEY }, signal: AbortSignal.timeout(15000) });
      if (!r.ok) return null;
      const j = await r.json().catch(() => ({}));
      const st = norm(j.status);
      return st && st !== s.status ? st : null;
    } catch (e) { return null; }
  }

  // ---------- Stripe ($10.00 USD organization verification fee) ----------
  const stripeOn = () => /^sk_(live|test)_/.test(E.STRIPE_SECRET_KEY || '');
  const form = (o, p = '') => Object.entries(o).flatMap(([k, v]) => { const n = p ? `${p}[${k}]` : k; return v && typeof v === 'object' ? form(v, n) : [`${encodeURIComponent(n)}=${encodeURIComponent(v)}`]; });
  async function stripe(method, path, data) {
    const r = await fetch(`${STRIPE}/v1/${path}`, { method, headers: { authorization: `Bearer ${E.STRIPE_SECRET_KEY}`, 'content-type': 'application/x-www-form-urlencoded' }, body: data ? form(data).join('&') : undefined, signal: AbortSignal.timeout(20000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((j.error && j.error.message) || 'Stripe ' + r.status);
    return j;
  }
  const paid = (rec) => !!(rec.payment && rec.payment.status === 'paid');
  async function payRefresh(rec) {
    if (!rec.payment || !rec.payment.sessionId || paid(rec) || !stripeOn()) return false;
    try {
      const s = await stripe('GET', `checkout/sessions/${encodeURIComponent(rec.payment.sessionId)}`);
      if (s.payment_status === 'paid' && s.amount_total === FEE_CENTS && String(s.currency).toLowerCase() === 'usd' && s.client_reference_id === rec.id) {
        rec.payment.status = 'paid'; rec.payment.paidAt = iso(); rec.payment.intent = clean(s.payment_intent, 80); ev(rec, 'fee_paid'); return true;
      }
    } catch (e) { console.error(iso(), 'nonprofit stripe check failed', e.message); }
    return false;
  }

  // ---------- referral code (same LG-NP-… codes as the admin Referrals tab) ----------
  async function newReferral(rec) {
    const seq = (await getJSON('referrals/_seq.json').catch(() => null)) || { n: 0 };
    seq.n += 1; await putJSON('referrals/_seq.json', seq);
    const id = 'LG-NP-' + String(seq.n).padStart(3, '0');
    const city = [rec.region, rec.country === 'US' ? 'United States' : 'United Kingdom'].filter(Boolean).join(', ');
    await putJSON(`referrals/${id}.json`, { id, name: rec.org, city, active: true, createdAt: iso(), counts: {}, days: {}, uniq: [], apped: [], nonprofit: rec.id });
    return id;
  }

  // Both checks approved → confirmed automatically, referral code made, packet emailed.
  async function settle(rec, pass) {
    if (rec.status === 'confirmed' || rec.status === 'declined') return false;
    if (rec.kyb && rec.kyb.status === 'Declined') { rec.status = 'declined'; ev(rec, 'kyb_failed'); return true; }
    if (rec.kyc && rec.kyc.status === 'Declined') { rec.status = 'declined'; ev(rec, 'id_failed'); return true; }
    if (!(rec.kyb && rec.kyb.status === 'Approved' && rec.kyc && rec.kyc.status === 'Approved')) return false;
    rec.ref = rec.ref || await newReferral(rec);
    rec.status = 'confirmed'; rec.confirmedAt = iso(); ev(rec, 'approved');
    alerts.notify({ type: 'id_verified', who: rec.org, category: 'Nonprofit', region: rec.region, at: iso() }).catch(() => {});
    if (pass) mail(rec.email, 'Your Liberty Guard invite packet is ready', [`Thank you, ${rec.firstName}. ${rec.org} is confirmed and on the Liberty Guard nonprofit prelaunch waiting list.`, 'Your printable Personal Protection and Family Care flyers, with your organization\u2019s own QR codes, are ready. Open the link below to download them at any time.'],
      resumeUrl(rec, pass), 'Open my invite packet').catch(() => {});
    return true;
  }
  async function refresh(rec, pass) {
    let changed = await payRefresh(rec);
    const a = await diditStatus(rec.kyb);
    if (a) { rec.kyb.status = a; rec.kyb.updatedAt = iso(); changed = true; if (a === 'Approved') ev(rec, 'kyb_verified'); }
    const b = await diditStatus(rec.kyc);
    if (b) { rec.kyc.status = b; rec.kyc.updatedAt = iso(); changed = true; if (b === 'Approved') ev(rec, 'id_verified'); }
    if (await settle(rec, pass)) changed = true;
    return changed;
  }

  function view(rec) {
    const k = rec.kyb ? rec.kyb.status : 'Not Started', i = rec.kyc ? rec.kyc.status : 'Not Started';
    const step = rec.status === 'confirmed' ? 4 : paid(rec) || rec.status === 'declined' ? 3 : 2;
    const out = { ok: true, step, status: rec.status || 'started', org: rec.org, firstName: rec.firstName, email: rec.email,
      kyb: k === 'Approved' ? 'verified' : k === 'Declined' ? 'declined' : k === 'In Review' ? 'review' : rec.kyb ? 'started' : 'not_started',
      id: i === 'Approved' ? 'verified' : i === 'Declined' ? 'declined' : i === 'In Review' ? 'review' : rec.kyc ? 'started' : 'not_started',
      paid: paid(rec), fee: FEE_CENTS / 100, payOn: stripeOn(), kybOn: kybOn(), idOn: kycOn() };
    if (rec.status === 'confirmed' && rec.ref) {
      const L = refLinks(rec.ref);
      out.packet = { ref: rec.ref, personal: L.personal, family: L.family,
        flyers: { personal: `${PUBLIC}/api/nonprofit/flyer/${rec.ref}/personal-letter.pdf`, family: `${PUBLIC}/api/nonprofit/flyer/${rec.ref}/family-letter.pdf`,
          personalA4: `${PUBLIC}/api/nonprofit/flyer/${rec.ref}/personal-a4.pdf`, familyA4: `${PUBLIC}/api/nonprofit/flyer/${rec.ref}/family-a4.pdf` },
        qr: { personal: `${PUBLIC}/api/nonprofit/qr/${rec.ref}/personal.png`, family: `${PUBLIC}/api/nonprofit/qr/${rec.ref}/family.png` } };
    }
    return out;
  }

  // ---------- public routes ----------
  async function route(req, res, parts) {
    if (req.method === 'OPTIONS') return preflight(req, res);
    // Flyers and QR codes of a confirmed nonprofit (the LG-NP code is printed on its flyers, so it is not secret).
    if (req.method === 'GET' && (parts[0] === 'flyer' || parts[0] === 'qr') && REF_RE.test(parts[1] || '')) {
      if (limited('npfile:' + clientIp(req), 300, 900e3)) return send(res, 429, { error: 'Too many requests.' });
      const r = await getJSON(`referrals/${parts[1]}.json`).catch(() => null);
      if (!r || !r.nonprofit || !r.active) return send(res, 404, { error: 'not found' });
      const m = parts[0] === 'flyer' ? /^(personal|family)-(letter|a4)\.pdf$/.exec(parts[2] || '') : /^(personal|family)\.png$/.exec(parts[2] || '');
      if (!m) return send(res, 404, { error: 'not found' });
      const url = refLinks(r.id)[m[1] + 'Qr'];
      if (parts[0] === 'qr') { const png = qrPng(url, 10); res.writeHead(200, { 'content-type': 'image/png', 'content-length': png.length, 'cache-control': 'public, max-age=86400', 'content-disposition': `attachment; filename="Liberty-Guard-${m[1] === 'family' ? 'Family-Care' : 'Personal-Protection'}-QR-${r.id}.png"` }); return res.end(png); }
      const q = new QRCode(-1, QRLevel.M); q.addData(url); q.make();
      const pdf = flyer.build(m[1], { n: q.getModuleCount(), dark: (a, b) => q.isDark(a, b) }, m[2]);
      res.writeHead(200, { 'content-type': 'application/pdf', 'content-length': pdf.length, 'cache-control': 'public, max-age=3600',
        'content-disposition': `attachment; filename="Liberty-Guard-${m[1] === 'family' ? 'Family-Care' : 'Personal-Protection'}-Flyer-${m[2] === 'a4' ? 'A4' : 'Letter'}.pdf"` });
      return res.end(pdf);
    }
    const H = cors(req);
    if (req.method !== 'POST' || !H['access-control-allow-origin']) return send(res, 403, { error: 'forbidden' });
    if (limited('np:' + clientIp(req), 90, 900e3)) return send(res, 429, { error: 'Too many requests. Please wait a few minutes and try again.' }, H);
    const b = await body(req);
    const action = parts[0];

    if (action === 'start') {
      const t = String(b.t || '');
      const inv = await loadInvite(t);
      if (!inv || inv.kind !== 'nonprofit') return send(res, 404, { error: 'This invitation link is not valid. Please open the link from your invitation email again.' }, H);
      if (inv.status === 'revoked') return send(res, 410, { error: 'This invitation is no longer valid.' }, H);
      if (inv.status === 'registered') return send(res, 410, { error: 'This invitation has already been used. Check your email for the link to continue.' }, H);
      if (Date.parse(inv.expiresAt) < now()) return send(res, 410, { error: 'This invitation has expired. Please ask Liberty Guard for a new one.' }, H);
      const f = b.fields || {};
      const d = { org: clean(f.org, 160), ein: clean(f.ein, 40), website: clean(f.website, 160), firstName: clean(f.firstName, 80), lastName: clean(f.lastName, 80), role: clean(f.role, 120) };
      const where = regions.normalize(f.country, f.region);
      if (!d.org) return send(res, 400, { error: "Please enter your organization's name." }, H);
      if (!d.ein) return send(res, 400, { error: 'Please enter your EIN or charity number.' }, H);
      if (!where) return send(res, 400, { error: String(f.country || '') === 'United Kingdom' ? 'Please choose your region in England.' : 'Please choose your state.' }, H);
      if (!d.firstName || !d.lastName) return send(res, 400, { error: 'Please enter your first and last name.' }, H);
      if (!d.role) return send(res, 400, { error: 'Please enter your role.' }, H);
      if (!b.declaration) return send(res, 400, { error: 'Please tick the box to continue.' }, H);
      const email = inv.email; const k = key(email);
      let rec = await getJSON(k).catch(() => null);
      if (rec && rec.status === 'confirmed') return send(res, 409, { error: 'Your organization is already confirmed. Check your email for your invite packet.' }, H);
      const at = iso();
      rec = Object.assign(rec || { id: rid(8), email, createdAt: at, events: [] }, d, { country: where.country, region: where.region, declaredAt: at, invite: inviteKey(t), status: 'started', ip: sha(clientIp(req) || '') });
      const pass = rid(32);
      rec.pass = { h: sha(pass), exp: new Date(now() + PASS_DAYS * 864e5).toISOString() };
      ev(rec, 'details_submitted'); await putJSON(k, rec);
      inv.registration = { organization: rec.org, type: 'Nonprofit', country: where.country === 'US' ? 'United States' : 'United Kingdom', region: rec.region, email, registeredAt: at, preVerification: true };
      inv.status = 'registered'; inv.pass = null;
      inv.events = (inv.events || []).concat({ at, what: 'registered' }).slice(-50);
      await putJSON(inviteKey(t), inv);
      alerts.notify({ type: 'registered', who: rec.org, category: 'Nonprofit', region: rec.region, at }).catch(() => {});
      mail(email, 'Your Liberty Guard organizational registration', [`Thank you, ${rec.firstName}. ${rec.org}'s details were received.`, 'You can continue your verification and open your invite packet any time from the link below.'], resumeUrl(rec, pass), 'Continue my registration').catch(() => {});
      return send(res, 200, { ...view(rec), pass }, H);
    }

    const email = clean(b.email, 200).toLowerCase();
    const k = key(email);
    const rec = email ? await getJSON(k).catch(() => null) : null;
    const pass = String(b.pass || '');
    if (!rec || !rec.pass || !/^[0-9a-f]{64}$/.test(pass) || Date.parse(rec.pass.exp) < now() || !crypto.timingSafeEqual(Buffer.from(sha(pass)), Buffer.from(rec.pass.h)))
      return send(res, 401, { error: 'This link has expired. Please open your invitation again to continue.' }, H);

    if (action === 'status') {
      if (await refresh(rec, pass)) await putJSON(k, rec);
      return send(res, 200, view(rec), H);
    }
    if (action === 'pay') {
      if (paid(rec)) return send(res, 409, { error: 'Your verification fee is already paid.' }, H);
      if (!stripeOn()) return send(res, 503, { error: 'Payments are not switched on yet. Please try again later. Your details are saved.' }, H);
      if (limited('nppay:' + rec.id, 10, 3600e3)) return send(res, 429, { error: 'Too many attempts. Please try again in an hour.' }, H);
      try {
        const s = await stripe('POST', 'checkout/sessions', {
          mode: 'payment', client_reference_id: rec.id, customer_email: rec.email,
          success_url: resumeUrl(rec, pass, '&paid=1'), cancel_url: resumeUrl(rec, pass),
          line_items: { 0: { quantity: 1, price_data: { currency: 'usd', unit_amount: FEE_CENTS, product_data: { name: 'Organization Verification Fee', description: 'Liberty Guard APP LLC · Nonprofit Community Partnership. One-time, non-refundable.' } } } },
          metadata: { nonprofit_record: rec.id, purpose: 'nonprofit_verification_fee' },
          payment_intent_data: { description: 'Liberty Guard APP LLC nonprofit verification fee', metadata: { nonprofit_record: rec.id } }
        });
        rec.payment = { sessionId: s.id, status: 'open', createdAt: iso(), amount: FEE_CENTS / 100, currency: 'USD' };
        ev(rec, 'payment_started'); await putJSON(k, rec);
        return send(res, 200, { ok: true, url: s.url }, H);
      } catch (e) { console.error(iso(), 'nonprofit stripe session failed', e.message); return send(res, 503, { error: 'The payment page could not open just now. Please try again.' }, H); }
    }

    if (action === 'verify') {
      if (!paid(rec)) return send(res, 400, { error: 'Please pay the verification fee first.' }, H);
      // One button: the organization (KYB) first, then the representative's ID.
      if (!b.consent) return send(res, 400, { error: 'Please agree to the Didit checks first.' }, H);
      if (rec.status === 'confirmed') return send(res, 409, { error: 'Your organization is already confirmed.' }, H);
      if (limited('npv:' + rec.id, 8, 3600e3)) return send(res, 429, { error: 'Too many attempts. Please try again in an hour.' }, H);
      const kybDone = rec.kyb && (rec.kyb.status === 'Approved' || rec.kyb.status === 'In Review');
      try {
        if (!kybDone) {
          if (!kybOn()) return send(res, 503, { error: 'Organization checks are not switched on yet. Please try again later. Your details are saved.' }, H);
          const s = await diditStart(KYB_WF, 'np-' + rec.id, resumeUrl(rec, pass, '&v=returned'));
          rec.kyb = { sessionId: s.sessionId, status: 'Not Started', consentAt: iso(), updatedAt: iso() }; ev(rec, 'kyb_started'); await putJSON(k, rec);
          return send(res, 200, { ok: true, url: s.url, check: 'organization' }, H);
        }
        if (rec.kyc && rec.kyc.status === 'Approved') return send(res, 409, { error: 'Your ID is already verified.' }, H);
        if (!kycOn()) return send(res, 503, { error: 'ID checks are not switched on yet. Please try again later. Your details are saved.' }, H);
        const s = await diditStart(E.DIDIT_NONPROFIT_WORKFLOW_ID || E.DIDIT_WORKFLOW_ID, 'np-rep-' + rec.id, resumeUrl(rec, pass, '&v=returned'));
        rec.kyc = { sessionId: s.sessionId, status: 'Not Started', consentAt: iso(), updatedAt: iso() }; ev(rec, 'id_started'); await putJSON(k, rec);
        return send(res, 200, { ok: true, url: s.url, check: 'id' }, H);
      } catch (e) { console.error(iso(), e.message); return send(res, 503, { error: 'The verification could not start just now. Please try again.' }, H); }
    }
    return send(res, 404, { error: 'not found' }, H);
  }

  // ---------- admin ----------
  async function list() {
    const keys = (await store.list(BUCKET, 'nonprofits/')).filter((x) => x.endsWith('.json'));
    const out = [];
    for (const x of keys) {
      const r = await getJSON(x).catch(() => null); if (!r || !r.email) continue;
      const ref = r.ref ? await getJSON(`referrals/${r.ref}.json`).catch(() => null) : null;
      const c = (ref && ref.counts) || {};
      out.push({ id: r.id, org: r.org, ein: r.ein, website: r.website, name: `${r.firstName} ${r.lastName}`.trim(), role: r.role, email: r.email,
        country: r.country === 'US' ? 'United States' : 'United Kingdom', region: r.region, createdAt: r.createdAt, status: r.status || 'started',
        kyb: r.kyb ? r.kyb.status : 'Not Started', id_check: r.kyc ? r.kyc.status : 'Not Started', ref: r.ref || null,
        paid: paid(r), visits: (c.qr || 0) + (c.link || 0), registrations: c.reg || 0, events: (r.events || []).slice(-12) });
    }
    return out.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }
  async function admin(req, res, parts) {
    if (req.method === 'GET' && parts.length === 0) return send(res, 200, await list());
    // When Didit sends a check to manual review, the admin can confirm the organization here.
    if (req.method === 'POST' && parts.length === 2 && /^[0-9a-f]{16}$/.test(parts[0]) && (parts[1] === 'confirm' || parts[1] === 'decline')) {
      const keys = (await store.list(BUCKET, 'nonprofits/')).filter((x) => x.endsWith('.json'));
      for (const x of keys) {
        const r = await getJSON(x).catch(() => null); if (!r || r.id !== parts[0]) continue;
        if (parts[1] === 'confirm') {
          if (!r.kyb || !r.kyc) return send(res, 400, { error: 'The organization and ID checks must be started first.' });
          r.kyb.status = 'Approved'; r.kyc.status = 'Approved'; r.status = 'started'; r.confirmedBy = 'admin';
          await settle(r, null); await putJSON(x, r);
          mail(r.email, 'Your Liberty Guard invite packet is ready', [`Thank you, ${r.firstName}. ${r.org} is confirmed and on the Liberty Guard nonprofit prelaunch waiting list.`, 'Open the link in your earlier registration email to download your printable flyers with your organization\u2019s own QR codes.']).catch(() => {});
          return send(res, 200, { ok: true, ref: r.ref });
        }
        r.status = 'declined'; ev(r, 'declined'); await putJSON(x, r);
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'not found' });
    }
    return send(res, 404, { error: 'not found' });
  }
  return { route, admin, list };
};
