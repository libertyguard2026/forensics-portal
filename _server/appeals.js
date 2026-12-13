'use strict';
// Appeals: investigators ask bystander members who recorded near a place and time to come forward.
// Members are reached through the Liberty Guard app (bridge /appeals) and stay anonymous unless they agree otherwise.
// An optional reward is only recorded here (offer, payer, amount) so it can be disclosed; payment is handled outside this server.
module.exports = function makeAppeals(d) {
  const { putJSON, getJSON, store, BUCKET, rid, clean, send, readBody, audit, PORTAL, inv, bridge } = d;
  const KINDS = { missing: 'Missing person', crime: 'Serious crime' };
  const REVIEW = ['new', 'useful', 'not_relevant', 'reward_recommended'];
  function out(req, res, status, body) {
    send(res, status, body, req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {});
  }
  const key = (id) => `appeals/${id}.json`;
  async function mine(email) {
    const keys = await store.list(BUCKET, 'appeals/'); const o = [];
    for (const k of keys) { const a = await getJSON(k).catch(() => null); if (a && a.investigator.email === email) o.push(a); }
    return o.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }
  async function responses(a) {
    try { const j = await bridge('/appeals/' + encodeURIComponent(a.id) + '/responses'); return ((j && j.responses) || []).slice(0, 200).map((r) => ({ id: clean(r.id, 40), ref: clean(r.ref, 20), recordedAt: clean(r.recordedAt, 40), area: clean(r.area, 120), sharedAt: clean(r.sharedAt, 40), status: (a.reviews || {})[r.id] || 'new' })); }
    catch (e) { return null; }
  }
  const pub = (a, resp) => ({ id: a.id, kind: a.kind, kindLabel: KINDS[a.kind], title: a.title, caseId: a.caseId || '', caseNumber: a.caseNumber || '', type: a.type || '', near: a.near, radiusMeters: a.radiusMeters,
    from: a.from, to: a.to, message: a.message, reward: a.reward, status: a.status, createdAt: a.createdAt, closedAt: a.closedAt || '', notified: a.notified, delivered: a.delivered,
    responses: resp || [], shared: resp ? resp.length : (a.lastShared || 0) });

  async function route(req, res, parts, s) {
    const email = s.email, who = `${s.acct.name} (${s.acct.agency})`;
    if (req.method === 'GET' && parts.length === 1) {
      const list = await mine(email); const o = [];
      for (const a of list) { const r = a.status === 'active' ? await responses(a) : null; if (r && r.length !== a.lastShared) { a.lastShared = r.length; await putJSON(key(a.id), a); } o.push(pub(a, r)); }
      return out(req, res, 200, { appeals: o, currency: s.acct.jurisdiction === 'uk' ? 'GBP' : 'USD', agency: s.acct.agency, appConnected: o.every((x) => x.delivered !== false) });
    }
    if (req.method === 'POST' && parts.length === 1) {
      let b; try { b = JSON.parse((await readBody(req, 20000)).toString() || '{}'); } catch (e) { return out(req, res, 400, { error: 'Invalid request' }); }
      const kind = KINDS[b.kind] ? b.kind : ''; const near = clean(b.near, 160), message = clean(b.message, 1200), title = clean(b.title, 120);
      const from = /^\d{4}-\d{2}-\d{2}$/.test(b.from || '') ? b.from : '', to = /^\d{4}-\d{2}-\d{2}$/.test(b.to || '') ? b.to : '';
      const radius = Math.max(100, Math.min(10000, Math.round(+b.radiusMeters || 0)));
      const missing = []; if (!kind) missing.push('the appeal type'); if (!title) missing.push(kind === 'missing' ? "the missing person's name" : 'a title');
      if (!near) missing.push('the place'); if (!from || !to || from > to) missing.push('a date range'); if (!message) missing.push('a message to members');
      let c = null;
      if (kind === 'crime') { c = b.caseId ? await getJSON(`cases/${clean(b.caseId, 40)}/record.json`).catch(() => null) : null;
        if (!c || c.investigator.email !== email || c.status !== 'approved' || !c.access || Date.parse(c.access.expiresAt) < Date.now()) missing.push('one of your cases with open access'); }
      if (missing.length) return out(req, res, 400, { error: 'Please add ' + missing.join(', ') + '.' });
      const amt = Math.max(0, Math.min(50000, Math.round(+b.rewardAmount || 0)));
      const a = { id: new Date().toISOString().slice(0, 10).replace(/-/g, '') + '-' + rid(6), kind, title, near, radiusMeters: radius, from, to, message,
        caseId: c ? c.id : '', caseNumber: c ? c.caseNumber : '', type: c ? (c.classification || '') : '',
        reward: amt ? { amount: amt, currency: s.acct.jurisdiction === 'uk' ? 'GBP' : 'USD', payer: s.acct.agency, terms: 'For information that helps the investigation, never for testimony, and not dependent on an arrest or conviction.' } : null,
        status: 'active', createdAt: new Date().toISOString(), investigator: { email, name: s.acct.name, agency: s.acct.agency, badge: s.acct.badge }, reviews: {}, notified: null, delivered: false };
      try { const j = await bridge('/appeals', { id: a.id, kind, title, near, radiusMeters: radius, from, to, message, agency: s.acct.agency, reward: a.reward });
        a.notified = j && typeof j.notified === 'number' ? j.notified : null; a.delivered = true; } catch (e) { a.delivered = false; }
      await putJSON(key(a.id), a);
      await audit(s.appId, who, 'appeal_created', `${KINDS[kind]}: ${title}${a.reward ? ` · reward offered ${a.reward.currency} ${a.reward.amount} paid by ${a.reward.payer}` : ' · no reward'}${c ? ` · case ${c.caseNumber}` : ''}`, req);
      return out(req, res, 200, { id: a.id, delivered: a.delivered, notified: a.notified });
    }
    const a = parts[1] ? await getJSON(key(clean(parts[1], 40))).catch(() => null) : null;
    if (!a || a.investigator.email !== email) return out(req, res, 404, { error: 'not found' });
    if (req.method === 'POST' && parts[2] === 'close') {
      a.status = 'closed'; a.closedAt = new Date().toISOString(); await putJSON(key(a.id), a);
      try { await bridge('/appeals/' + encodeURIComponent(a.id) + '/close', {}); } catch (e) { /* the app stops showing it on its own when it next checks */ }
      await audit(s.appId, who, 'appeal_closed', a.title, req); return out(req, res, 200, { ok: true });
    }
    if (req.method === 'POST' && parts[2] === 'responses' && parts[3]) {
      let b; try { b = JSON.parse((await readBody(req, 2000)).toString() || '{}'); } catch (e) { b = {}; }
      const st = REVIEW.includes(b.status) ? b.status : ''; if (!st) return out(req, res, 400, { error: 'Unknown status' });
      if (st === 'reward_recommended' && !a.reward) return out(req, res, 400, { error: 'This appeal did not offer a reward.' });
      a.reviews = a.reviews || {}; a.reviews[clean(parts[3], 40)] = st; await putJSON(key(a.id), a);
      await audit(s.appId, who, 'appeal_response_reviewed', `${a.title} · response ${clean(parts[3], 40)} · ${st}`, req); return out(req, res, 200, { ok: true });
    }
    return out(req, res, 404, { error: 'not found' });
  }
  return { route };
};
