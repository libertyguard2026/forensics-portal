'use strict';
// Attorney Connect prelaunch pre-verification (approved by David, Dec 26 2026).
// On the attorney invite page, opened from the attorney's personal invitation link or QR code:
//   1 Details (professional details + declaration) → 2 Didit ID check → 3 $145.99 USD fee (Stripe) → 4 Review → 5 Approved waiting list.
// Licence / standing review (Dec 30 2026): once the ID check and fee are done, the applicant goes to the third-party
// screening provider (3 to 5 business days). The AI verification system (screening.js) then decides automatically under
// David's Zero-Tolerance Attorney Professional Record Screening standard: QUALIFIED / DISQUALIFIED / PENDING VERIFICATION.
// Until the provider's API is connected, the admin enters the provider's results and the same rules decide.
// On qualification the attorney's app code is issued and emailed (to activate the Attorney Portal when the app launches).
// Records: attorneys/<sha(email)>.json. Didit and Stripe are checked by polling (no extra webhooks needed).
const crypto = require('crypto');
const SCR = require('./screening');
const PASS_DAYS = 30;
const FEE_CENTS = 14599;
const YEAR_NOW = () => new Date().getUTCFullYear();

module.exports = function makeAttorneys({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, smtp, alerts, regions, cors, preflight, body, limited, clientIp, loadInvite, inviteKey, links }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const DIDIT = (E.DIDIT_BASE || 'https://verification.didit.me').replace(/\/$/, '');
  const STRIPE = (E.STRIPE_API_BASE || 'https://api.stripe.com').replace(/\/$/, '');
  const key = (email) => `attorneys/${sha('att:' + email)}.json`;
  const now = () => Date.now();
  const iso = () => new Date().toISOString();
  const resumeUrl = (rec, pass, extra) => `${SITE}/?att=${encodeURIComponent(pass)}&e=${encodeURIComponent(rec.email)}${extra || ''}#invite-law`;
  // No verification fee in England (approved by David, Dec 26 2026): UK checks use the free SRA register.
  const feeFree = (r) => r.country === 'United Kingdom';
  const nameOf = (r) => (r.as === 'firm' ? r.firm : `${r.firstName} ${r.lastName}`).trim();
  const ev = (rec, what) => { rec.events = (rec.events || []).concat({ at: iso(), what }).slice(-40); };
  const addMonths = (d, m) => { const x = new Date(d); x.setUTCMonth(x.getUTCMonth() + m); return x.toISOString(); };

  // ---------- third-party screening (provider API connects later: SCREENING_API_URL + SCREENING_API_KEY) ----------
  const providerOn = () => !!(E.SCREENING_API_URL && E.SCREENING_API_KEY);
  function startScreening(rec, kind) {
    kind = kind === 'six_month' ? 'six_month' : 'initial';
    const sc = rec.screening || (rec.screening = { history: [] });
    sc.requestedAt = iso(); sc.requestKind = kind;
    if (kind === 'initial') sc.status = 'waiting'; else sc.recheckWaiting = true;
    ev(rec, kind === 'six_month' ? 'recheck_requested' : 'screening_requested');
    if (providerOn()) {
      // The request format is set once the provider's API documentation arrives; results come back to the admin route below.
      fetch(E.SCREENING_API_URL, { method: 'POST', headers: { authorization: `Bearer ${E.SCREENING_API_KEY}`, 'content-type': 'application/json' },
        body: JSON.stringify({ reference: rec.id, kind, type: rec.as, name: nameOf(rec), licence: rec.bar, regulator: rec.regulator, admitted: rec.year, country: rec.country, region: rec.region }),
        signal: AbortSignal.timeout(20000) }).catch((e) => console.error(iso(), 'screening request failed', e.message));
    }
  }
  const readyForScreening = (r) => (feeFree(r) || (r.payment && r.payment.status === 'paid')) && r.didit && r.didit.status === 'Approved';

  async function mail(to, subject, lines, linkUrl, linkText) {
    if (!smtp.ready()) return;
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const text = lines.join('\n\n') + (linkUrl ? `\n\n${linkText}: ${linkUrl}` : '') + '\n\nLiberty Guard Support';
    const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">${lines.map((l) => `<p>${esc(l)}</p>`).join('')}${linkUrl ? `<p><a href="${esc(linkUrl)}" style="color:#5b3fd6">${esc(linkText)}</a></p>` : ''}<p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
    try { await smtp.send({ to, subject, text, html }); } catch (e) { console.error(iso(), 'attorney email failed', e.message); }
  }

  // ---------- Didit (ID check) ----------
  const diditOn = () => !!(E.DIDIT_API_KEY && (E.DIDIT_ATTORNEY_WORKFLOW_ID || E.DIDIT_WORKFLOW_ID));
  async function diditStart(rec, pass) {
    const r = await fetch(`${DIDIT}/v3/session/`, { method: 'POST', headers: { 'x-api-key': E.DIDIT_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ workflow_id: E.DIDIT_ATTORNEY_WORKFLOW_ID || E.DIDIT_WORKFLOW_ID, vendor_data: 'att-' + rec.id, callback: resumeUrl(rec, pass, '&id=returned') }), signal: AbortSignal.timeout(20000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.url) throw new Error('Didit session failed ' + r.status);
    return { sessionId: j.session_id, url: j.url };
  }
  async function diditRefresh(rec) {
    if (!rec.didit || !rec.didit.sessionId || rec.didit.status === 'Approved' || rec.didit.status === 'Declined' || !E.DIDIT_API_KEY) return false;
    try {
      const r = await fetch(`${DIDIT}/v3/session/${encodeURIComponent(rec.didit.sessionId)}/decision/`, { headers: { 'x-api-key': E.DIDIT_API_KEY }, signal: AbortSignal.timeout(15000) });
      if (!r.ok) return false;
      const j = await r.json().catch(() => ({}));
      const st = clean(j.status, 40);
      if (!st || st === rec.didit.status) return false;
      rec.didit.status = st; rec.didit.updatedAt = iso();
      if (st === 'Approved' && feeFree(rec) && !rec.review) { rec.review = { status: 'pending', since: iso() }; ev(rec, 'fee_not_required'); startScreening(rec); }
      if (st === 'Approved') { ev(rec, 'id_verified'); alerts.notify({ type: 'id_verified', who: nameOf(rec), category: rec.as === 'firm' ? 'Law firm' : 'Attorney', region: rec.region, at: iso() }).catch(() => {}); }
      if (st === 'Declined') { ev(rec, 'id_failed'); alerts.notify({ type: 'id_failed', who: nameOf(rec), category: rec.as === 'firm' ? 'Law firm' : 'Attorney', region: rec.region, at: iso() }).catch(() => {}); }
      return true;
    } catch (e) { return false; }
  }

  // ---------- Stripe ($145.99 USD verification fee) ----------
  const stripeOn = () => /^sk_(live|test)_/.test(E.STRIPE_SECRET_KEY || '');
  const form = (o, p = '') => Object.entries(o).flatMap(([k, v]) => {
    const n = p ? `${p}[${k}]` : k;
    return v && typeof v === 'object' ? form(v, n) : [`${encodeURIComponent(n)}=${encodeURIComponent(v)}`];
  });
  async function stripe(method, path, data) {
    const r = await fetch(`${STRIPE}/v1/${path}`, { method, headers: { authorization: `Bearer ${E.STRIPE_SECRET_KEY}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: data ? form(data).join('&') : undefined, signal: AbortSignal.timeout(20000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((j.error && j.error.message) || 'Stripe ' + r.status);
    return j;
  }
  async function payRefresh(rec) {
    if (!rec.payment || !rec.payment.sessionId || rec.payment.status === 'paid' || !stripeOn()) return false;
    try {
      const s = await stripe('GET', `checkout/sessions/${encodeURIComponent(rec.payment.sessionId)}`);
      if (s.payment_status === 'paid' && s.amount_total === FEE_CENTS && String(s.currency).toLowerCase() === 'usd' && s.client_reference_id === rec.id) {
        rec.payment.status = 'paid'; rec.payment.paidAt = iso(); rec.payment.intent = clean(s.payment_intent, 80);
        if (!rec.review) rec.review = { status: 'pending', since: iso() };
        ev(rec, 'fee_paid');
        if (rec.didit && rec.didit.status === 'Approved' && !rec.screening) startScreening(rec);
        mail(rec.email, 'Liberty Guard: verification in progress', [`Thank you, ${rec.firstName}. We received your $145.99 USD verification fee.`, 'Your credentials and professional information are now being verified. You will receive notification once your verification status has been determined.']).catch(() => {});
        return true;
      }
    } catch (e) { console.error(iso(), 'stripe check failed', e.message); }
    return false;
  }

  function view(rec) {
    const id = rec.didit ? rec.didit.status : 'Not Started';
    const free = feeFree(rec);
    const paid = !!(rec.payment && rec.payment.status === 'paid');
    const review = rec.review ? rec.review.status : null;
    const step = review === 'approved' ? 5 : (paid || free) && id === 'Approved' ? 4 : id === 'Approved' ? 3 : 2;
    return { ok: true, step, as: rec.as, firstName: rec.firstName, name: nameOf(rec), email: rec.email,
      id: id === 'Approved' ? 'verified' : id === 'Declined' ? 'declined' : id === 'In Review' ? 'review' : rec.didit ? 'started' : 'not_started',
      paid, feeFree: free, review, reason: review === 'declined' ? rec.review.reason || '' : '', fee: FEE_CENTS / 100,
      idOn: diditOn(), payOn: stripeOn() };
  }

  // ---------- public routes (libertyguardapp.com) ----------
  async function route(req, res, parts) {
    if (req.method === 'OPTIONS') return preflight(req, res);
    const H = cors(req);
    if (req.method !== 'POST' || !H['access-control-allow-origin']) return send(res, 403, { error: 'forbidden' });
    if (limited('att:' + clientIp(req), 90, 900e3)) return send(res, 429, { error: 'Too many requests. Please wait a few minutes and try again.' }, H);
    const b = await body(req);
    const action = parts[0];

    if (action === 'start') {
      // Needs the invitation and the pass from the confirmed work email.
      const t = String(b.t || '');
      const inv = await loadInvite(t);
      // The personal invitation link (or its QR code) is the proof: it works once and expires after 30 days (Dec 26 2026).
      if (!inv || inv.kind !== 'law') return send(res, 404, { error: 'This invitation link is not valid. Please open the link from your invitation email again.' }, H);
      if (inv.status === 'revoked') return send(res, 410, { error: 'This invitation is no longer valid.' }, H);
      if (inv.status === 'registered') return send(res, 410, { error: 'This invitation has already been used. Check your email for the link to continue your pre-verification.' }, H);
      if (Date.parse(inv.expiresAt) < now()) return send(res, 410, { error: 'This invitation has expired. Please ask Liberty Guard for a new one.' }, H);
      const f = b.fields || {};
      const as = f.as === 'firm' ? 'firm' : 'attorney';
      const d = {
        as, firstName: clean(f.firstName, 80), lastName: clean(f.lastName, 80), firm: clean(f.firm, 160),
        bar: clean(f.bar, 60), year: Math.round(Number(f.year)), regulator: clean(f.regulator, 160)
      };
      const where = regions.normalize(f.country, f.region);
      if (!d.firstName || !d.lastName) return send(res, 400, { error: 'Please enter your first and last name.' }, H);
      if (as === 'firm' && !d.firm) return send(res, 400, { error: "Please enter your firm's name." }, H);
      if (!where) return send(res, 400, { error: String(f.country || '') === 'United Kingdom' ? 'Please choose your region in England.' : 'Please choose your state.' }, H);
      if (!d.bar) return send(res, 400, { error: as === 'firm' ? "Please enter your firm's registration or licence number." : 'Please enter your bar or licence number.' }, H);
      if (!Number.isFinite(d.year) || d.year < 1950 || d.year > YEAR_NOW()) return send(res, 400, { error: 'Please enter the year you were admitted.' }, H);
      if (!d.regulator) return send(res, 400, { error: 'Please enter your bar association or regulator.' }, H);
      if (!b.declaration || !b.agreement) return send(res, 400, { error: 'Please tick both boxes to continue.' }, H);
      const email = inv.email;
      const k = key(email);
      let rec = await getJSON(k).catch(() => null);
      if (rec && rec.review && rec.review.status === 'approved') return send(res, 409, { error: 'You are already approved. Check your email for your launch instructions.' }, H);
      const at = iso();
      rec = Object.assign(rec || { id: rid(8), email, createdAt: at, events: [] }, d, {
        country: where.country === 'US' ? 'United States' : 'United Kingdom', region: where.region,
        declaredAt: at, agreedAt: at, invite: inviteKey(t), ip: sha(clientIp(req) || '')
      });
      const pass = rid(32);
      rec.pass = { h: sha(pass), exp: new Date(now() + PASS_DAYS * 864e5).toISOString() };
      ev(rec, 'details_submitted');
      await putJSON(k, rec);
      // The invitation is now used (registered as Attorney / Law firm), like the earlier app-code form.
      inv.registration = { organization: nameOf(rec), type: as === 'firm' ? 'Law firm' : 'Attorney', as, country: rec.country, region: rec.region, email, registeredAt: at, preVerification: true };
      inv.status = 'registered'; inv.pass = null;
      inv.events = (inv.events || []).concat({ at, what: 'registered' }).slice(-50);
      await putJSON(inviteKey(t), inv);
      alerts.notify({ type: 'registered', who: nameOf(rec), category: as === 'firm' ? 'Law firm' : 'Attorney', region: rec.region, at }).catch(() => {});
      mail(email, 'Your Liberty Guard pre-verification', [`Thank you, ${rec.firstName}. Your professional details were received.`, 'You can continue your pre-verification (ID check and verification fee) any time from the link below. The link works for 30 days.'],
        resumeUrl(rec, pass), 'Continue my pre-verification').catch(() => {});
      return send(res, 200, { ...view(rec), pass }, H);
    }

    // Everything below: email + the pre-verification pass.
    const email = clean(b.email, 200).toLowerCase();
    const k = key(email);
    const rec = email ? await getJSON(k).catch(() => null) : null;
    const pass = String(b.pass || '');
    if (!rec || !rec.pass || !/^[0-9a-f]{64}$/.test(pass) || Date.parse(rec.pass.exp) < now() || !crypto.timingSafeEqual(Buffer.from(sha(pass)), Buffer.from(rec.pass.h)))
      return send(res, 401, { error: 'This link has expired. Please open your invitation again to continue.' }, H);

    if (action === 'status') {
      const a = await diditRefresh(rec), p = await payRefresh(rec);
      if (a || p) await putJSON(k, rec);
      return send(res, 200, view(rec), H);
    }

    if (action === 'identity') {
      if (!b.faceConsent) return send(res, 400, { error: 'Please agree to the face check first.' }, H);
      if (rec.didit && rec.didit.status === 'Approved') return send(res, 409, { error: 'Your ID is already verified.' }, H);
      if (!diditOn()) return send(res, 503, { error: 'ID checks are not switched on yet. Please try again later. Your details are saved.' }, H);
      if (limited('attid:' + rec.id, 6, 3600e3)) return send(res, 429, { error: 'Too many attempts. Please try again in an hour.' }, H);
      try {
        const s = await diditStart(rec, pass);
        rec.didit = { sessionId: s.sessionId, status: 'Not Started', documentType: b.documentType === 'passport' ? 'passport' : 'drivers_licence', consentAt: iso(), updatedAt: iso() };
        ev(rec, 'id_started'); await putJSON(k, rec);
        return send(res, 200, { ok: true, url: s.url }, H);
      } catch (e) { console.error(iso(), e.message); return send(res, 503, { error: 'The ID check could not start just now. Please try again.' }, H); }
    }

    if (action === 'pay') {
      if (!rec.didit || rec.didit.status !== 'Approved') return send(res, 400, { error: 'Please verify your ID first.' }, H);
      if (feeFree(rec)) return send(res, 409, { error: 'There is no verification fee for attorneys and law firms in England.' }, H);
      if (rec.payment && rec.payment.status === 'paid') return send(res, 409, { error: 'Your verification fee is already paid.' }, H);
      if (!stripeOn()) return send(res, 503, { error: 'Payments are not switched on yet. Please try again later. Your progress is saved.' }, H);
      if (limited('attpay:' + rec.id, 10, 3600e3)) return send(res, 429, { error: 'Too many attempts. Please try again in an hour.' }, H);
      try {
        const s = await stripe('POST', 'checkout/sessions', {
          mode: 'payment', client_reference_id: rec.id, customer_email: rec.email,
          success_url: resumeUrl(rec, pass, '&paid=1'), cancel_url: resumeUrl(rec, pass),
          line_items: { 0: { quantity: 1, price_data: { currency: 'usd', unit_amount: FEE_CENTS, product_data: { name: 'Third-Party Professional Verification Fee', description: 'Liberty Guard APP LLC · Attorney Connect Network. One-time, non-refundable.' } } } },
          metadata: { attorney_record: rec.id, purpose: 'attorney_verification_fee' },
          payment_intent_data: { description: 'Liberty Guard APP LLC attorney verification fee', metadata: { attorney_record: rec.id } }
        });
        rec.payment = { sessionId: s.id, status: 'open', createdAt: iso(), amount: FEE_CENTS / 100, currency: 'USD' };
        ev(rec, 'payment_started'); await putJSON(k, rec);
        return send(res, 200, { ok: true, url: s.url }, H);
      } catch (e) { console.error(iso(), 'stripe session failed', e.message); return send(res, 503, { error: 'The payment page could not open just now. Please try again.' }, H); }
    }
    return send(res, 404, { error: 'not found' }, H);
  }

  // ---------- admin (website server admin key) ----------
  async function all() {
    const keys = (await store.list(BUCKET, 'attorneys/')).filter((x) => x.endsWith('.json'));
    const out = [];
    for (const x of keys) { const r = await getJSON(x).catch(() => null); if (r && r.email) out.push({ x, r }); }
    return out;
  }
  async function find(id) { for (const o of await all()) if (o.r.id === id) return o; return null; }

  function screeningView(r) {
    const sc = r.screening; if (!sc) return null;
    const last = (sc.history || [])[sc.history.length - 1] || null;
    return {
      status: sc.status, requestedAt: sc.requestedAt || null, requestKind: sc.requestKind || 'initial', recheckWaiting: !!sc.recheckWaiting,
      businessDays: sc.requestedAt ? SCR.businessDays(sc.requestedAt) : 0, nextDueAt: sc.nextDueAt || null, blocked: !!sc.blocked,
      disputed: sc.disputed || null, decision: sc.decision || null,
      result: last ? { kind: last.result.kind, source: last.result.source, reference: last.result.reference, receivedAt: last.result.receivedAt, by: last.by,
        requirements: last.result.requirements, records: last.result.records } : null,
      timeline: (r.events || []).filter((e) => /screening|recheck|qualified|disqualified|pending_verification|record_disputed|approved|declined|applicant_emailed/.test(e.what)).slice(-8)
    };
  }
  async function list() {
    const out = (await all()).map(({ r }) => ({ id: r.id, as: r.as, name: nameOf(r), email: r.email, country: r.country, region: r.region, bar: r.bar, year: r.year, regulator: r.regulator,
      createdAt: r.createdAt, id_check: r.didit ? r.didit.status : 'Not Started', paid: !!(r.payment && r.payment.status === 'paid'), feeFree: feeFree(r), paidAt: r.payment && r.payment.paidAt || null,
      review: r.review ? r.review.status : null, reviewAt: r.review && r.review.at || null, screening: screeningView(r), events: (r.events || []).slice(-12) }));
    return out.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }

  async function qualify(r, x) {
    r.review = { status: 'approved', at: iso(), by: 'ai', since: (r.review || {}).since };
    ev(r, 'approved');
    // App code for the Attorney Portal at launch (same codes as the website's app-code form).
    let link = null, inv = null;
    if (r.invite) {
      inv = await getJSON(r.invite).catch(() => null);
      if (inv) {
        const place = regions.normalize(r.country, r.region);
        const p = { country: place ? place.country : r.country, region: r.region };
        link = await links.issue(inv, r.invite, r.as, r.as === 'firm' ? { organization: r.firm, firmName: r.firm, ...p } : { fullName: nameOf(r), ...p });
        await putJSON(r.invite, inv);
      }
    }
    await putJSON(x, r);
    mail(r.email, "Liberty Guard: you're approved", [`Congratulations, ${r.firstName}. Your verification is complete and you're on the Liberty Guard Attorney Connect prelaunch waiting list.`, 'Your approved status will be maintained in preparation for the official application launch. When Liberty Guard launches, you will receive instructions to download the application, access the Attorney Portal and complete your account activation.']).catch(() => {});
    if (link && inv) links.email(smtp, inv, link).catch(() => {});
    return link ? link.code : null;
  }
  function disqualifyMail(r) {
    // Wording drafted by Claude for David to confirm (Dec 30 2026); the two decision lines are David's own.
    return mail(r.email, 'Liberty Guard: verification result', [`Hello ${r.firstName}.`, 'Your professional verification for the Liberty Guard Attorney Connect Network is complete.', 'ATTORNEY ELIGIBILITY: DISQUALIFIED', 'ACCOUNT AUTHORIZATION: DENIED',
      "The verification results identified a professional record that does not meet Liberty Guard's Zero-Tolerance Attorney Professional Record Screening standard, so your registration cannot continue.",
      feeFree(r) ? 'If you believe this record does not belong to you, reply to this email.' : 'The $145.99 verification fee is non-refundable, as it covers the third-party verification service. If you believe this record does not belong to you, reply to this email.']);
  }

  // The AI verification system applies the provider's results (initial check or 6-month re-check).
  async function applyResult(r, x, input, by) {
    const result = SCR.normalize(input);
    const isRecheck = result.kind === 'six_month';
    if (isRecheck && !(r.review && r.review.status === 'approved')) return { error: 'A 6-month re-check applies only to an approved attorney.' };
    if (!isRecheck && r.review && r.review.status === 'approved') return { error: 'This attorney is already qualified. Enter the results as a 6-month re-check.' };
    const d = SCR.decide(result);
    const sc = r.screening || (r.screening = { history: [] });
    sc.history = (sc.history || []).concat({ result, decision: d, by }).slice(-12);
    sc.decision = d; sc.disputed = null; sc.recheckWaiting = false;
    ev(r, 'screening_result_received');
    let appCode = null;
    if (d.status === 'qualified') {
      sc.status = 'qualified'; sc.blocked = false; sc.nextDueAt = addMonths(Date.now(), 6); ev(r, 'qualified');
      if (!isRecheck) appCode = await qualify(r, x); else await putJSON(x, r);
    } else if (d.status === 'disqualified') {
      sc.status = 'disqualified'; sc.blocked = true; ev(r, 'disqualified');
      r.review = { status: 'declined', at: iso(), by: 'ai', reason: 'Zero-Tolerance Attorney Professional Record Screening', since: (r.review || {}).since };
      ev(r, 'applicant_emailed'); await putJSON(x, r);
      disqualifyMail(r).catch(() => {});
    } else {
      sc.status = 'pending'; sc.blocked = true; ev(r, 'pending_verification');
      if (!isRecheck) r.review = { status: 'pending', since: (r.review || {}).since || iso() };
      await putJSON(x, r);
    }
    return { ok: true, decision: d, appCode };
  }

  async function admin(req, res, parts) {
    if (req.method === 'GET' && parts.length === 0) return send(res, 200, await list());
    if (req.method !== 'POST' || parts.length !== 2 || !/^[0-9a-f]{16}$/.test(parts[0])) return send(res, 404, { error: 'not found' });
    const b = await body(req);
    const o = await find(parts[0]);
    if (!o) return send(res, 404, { error: 'not found' });
    const { r, x } = o;
    const act = parts[1];

    // Approval is never manual any more: the AI verification system decides (David, Dec 30 2026).
    if (act === 'approve') return send(res, 409, { error: 'Approval is decided automatically by the AI verification system from the screening results.' });

    if (act === 'screening') {
      if (!readyForScreening(r)) return send(res, 400, { error: 'The ID check and the fee must be complete first.' });
      const out = await applyResult(r, x, Object.assign({}, b.result || {}, { source: (b.result && b.result.source) || 'Screening provider report (entered by admin)' }), 'admin');
      return out.error ? send(res, 400, out) : send(res, 200, out);
    }

    if (act === 'recheck') {
      if (!(r.review && r.review.status === 'approved')) return send(res, 400, { error: 'Only approved attorneys are re-checked.' });
      startScreening(r, 'six_month'); await putJSON(x, r);
      return send(res, 200, { ok: true });
    }

    // A disqualified attorney disputes that the record is theirs: the admin moves them to Pending (still BLOCKED).
    if (act === 'dispute') {
      const sc = r.screening;
      if (!sc || sc.status !== 'disqualified' || !sc.history || !sc.history.length) return send(res, 400, { error: 'Only a disqualified result can be moved to Pending verification.' });
      const last = sc.history[sc.history.length - 1];
      const result = JSON.parse(JSON.stringify(last.result));
      for (const f of last.decision.found) if (result.records[f.id]) result.records[f.id].disputed = true;
      const d = SCR.decide(result);
      sc.history = sc.history.concat({ result, decision: d, by: 'admin' }).slice(-12);
      sc.decision = d; sc.status = 'pending'; sc.blocked = true;
      sc.disputed = { at: iso(), note: clean(b.note, 300) };
      if (last.result.kind !== 'six_month') r.review = { status: 'pending', since: (r.review || {}).since || iso() };
      ev(r, 'record_disputed'); ev(r, 'pending_verification');
      await putJSON(x, r);
      return send(res, 200, { ok: true, decision: d });
    }

    if (act === 'decline') {
      if (!readyForScreening(r)) return send(res, 400, { error: 'The ID check and the fee must be complete first.' });
      if (r.screening && r.screening.status !== 'pending') return send(res, 400, { error: 'Only an attorney in Pending verification can be declined by hand.' });
      r.review = { status: 'declined', at: iso(), by: 'admin', reason: clean(b.reason, 300), since: (r.review || {}).since };
      if (r.screening) { r.screening.status = 'declined'; r.screening.blocked = true; }
      ev(r, 'declined'); await putJSON(x, r);
      mail(r.email, 'Liberty Guard: verification result', [`Hello ${r.firstName}.`, 'We were not able to complete your professional verification for the Attorney Connect Network.', r.review.reason ? `Reason: ${r.review.reason}` : '', feeFree(r) ? 'If you believe this is a mistake, reply to this email.' : 'The $145.99 verification fee is non-refundable, as it covers the third-party verification service. If you believe this is a mistake, reply to this email.'].filter(Boolean)).catch(() => {});
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'not found' });
  }
  return { route, admin, list, applyResult, FEE_CENTS, SCREENING: { CHECKS: SCR.CHECKS, REQUIREMENTS: SCR.REQUIREMENTS } };
};
