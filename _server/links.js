'use strict';
// App account links (approved by David, Dec 21–23 2026).
// Attorneys, law firms, nonprofits and data collection agencies register on the website first. When they finish,
// the website gives them a one-time app code (XXXX-XXXX) and a QR code made from it. In the Liberty Guard app they
// choose "Organization" and scan the QR code or type the code; the app server then asks this server, over a
// same-server connection with the DFIP_BRIDGE_KEY secret, whether the code is real and which portal it belongs to.
// - A code never opens a portal by itself: the app still needs a signed-in account with the invited work email,
//   and attorneys and law firms still complete identity and licence verification inside the app.
// - Only a hash of each code is stored. A code works once, and expires after a year if never used.
// - Issuing a new code for the same registration cancels the old one.
const crypto = require('crypto');

const PORTALS = {
  attorney: { label: 'Attorney', role: 'attorney' },
  firm: { label: 'Law firm', role: 'attorney' },
  nonprofit: { label: 'Nonprofit', role: 'nonprofit' },
  agency: { label: 'Data collection agency', role: 'data_agency' },
};
// No I, L, O, 0 or 1, so a code can't be misread when typed.
const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const CODE_RE = /^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}$/;
const LINK_DAYS = 365;

function normCode(c) { return String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }
function newCode() { let s = ''; for (let i = 0; i < 8; i++) s += ALPHA[crypto.randomInt(0, ALPHA.length)]; return s; }
function pretty(c) { return c.slice(0, 4) + '-' + c.slice(4); }

module.exports = function makeLinks({ E, putJSON, getJSON, sha, send, readBody, limited, qrSvg }) {
  const SITE = (E.SITE_ORIGIN || 'https://libertyguardapp.com').replace(/\/$/, '');
  const key = (code) => `links/${sha('link:' + code)}.json`;
  const now = () => Date.now();
  const openUrl = (portal, code) => `${SITE}/open/${portal}/?link=${pretty(code)}`;

  /** Make a new app code for a registered invitation (cancels any earlier code). Saves the link record; the caller saves the invitation. */
  async function issue(inv, invKey, portal, details) {
    if (!PORTALS[portal]) throw new Error('unknown portal');
    if (inv.link && inv.link.key) {
      const old = await getJSON(inv.link.key);
      if (old && old.status === 'issued') { old.status = 'replaced'; old.replacedAt = new Date().toISOString(); await putJSON(inv.link.key, old); }
    }
    const code = newCode();
    const rec = {
      portal, inviteKey: invKey, inviteId: inv.id, email: inv.email, details: details || {},
      createdAt: new Date().toISOString(), expiresAt: new Date(now() + LINK_DAYS * 864e5).toISOString(), status: 'issued',
    };
    await putJSON(key(code), rec);
    inv.link = { key: key(code), portal, issuedAt: rec.createdAt, status: 'issued' };
    inv.events = (inv.events || []).concat({ at: rec.createdAt, what: 'app_code_issued' }).slice(-50);
    const url = openUrl(portal, code);
    return { code: pretty(code), portal, label: PORTALS[portal].label, url, qr: qrSvg(url) };
  }

  /** Email the app code to the invited work email (best effort; it is also shown on screen). */
  async function email(smtp, inv, link) {
    if (!smtp.ready()) return false;
    const text = `Your Liberty Guard app code is ${link.code}.\n\nDownload Liberty Guard, choose Organization when you create your account, and enter this code or scan your QR code: ${link.url}\n\nUse ${inv.email} for your app account. The code works once.`;
    const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">Your Liberty Guard app code is<div style="font-size:30px;letter-spacing:.2em;font-weight:bold;margin:14px 0">${link.code}</div>Download Liberty Guard, choose <b>Organization</b> when you create your account, and enter this code or scan your QR code.<p>Use <b>${inv.email}</b> for your app account. The code works once.</p><p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
    try { await smtp.send({ to: inv.email, subject: 'Your Liberty Guard app code', text, html }); return true; }
    catch (e) { console.error(new Date().toISOString(), 'app code email failed', e.message); return false; }
  }

  // ---------- same-server connection used by the Liberty Guard app server ----------
  function trusted(req) {
    const a = String(req.socket.remoteAddress || '').replace('::ffff:', '');
    if (req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.headers['forwarded']) return false;
    if (a !== '127.0.0.1' && a !== '::1') return false;
    const k = E.DFIP_BRIDGE_KEY || '', got = String(req.headers['x-dfip-bridge-key'] || '');
    if (k.length < 32) return false;
    const x = Buffer.from(k), y = Buffer.from(got);
    return x.length === y.length && crypto.timingSafeEqual(x, y);
  }
  const BAD = { error: "This code isn't valid. Please check it, or ask Liberty Guard for a new one.", code: 'LINK_INVALID' };

  async function lookup(raw) {
    const code = normCode(raw);
    if (!CODE_RE.test(code)) return { status: 400, body: BAD };
    const k = key(code); const rec = await getJSON(k);
    if (!rec) return { status: 404, body: BAD };
    const inv = rec.inviteKey ? await getJSON(rec.inviteKey) : null;
    if (!inv || inv.status === 'revoked') return { status: 410, body: { error: 'This invitation was cancelled. Please contact Liberty Guard.', code: 'LINK_CANCELLED' } };
    if (rec.status === 'replaced') return { status: 410, body: { error: 'A newer code was issued for this registration. Please use the newest code.', code: 'LINK_REPLACED' } };
    if (rec.status === 'issued' && Date.parse(rec.expiresAt) < now()) return { status: 410, body: { error: 'This code has expired. Please ask Liberty Guard for a new one.', code: 'LINK_EXPIRED' } };
    return { k, rec, inv };
  }
  const view = (rec) => ({ portal: rec.portal, role: PORTALS[rec.portal].role, label: PORTALS[rec.portal].label, email: rec.email, details: rec.details || {} });

  async function internal(req, res, parts) {
    if (req.method !== 'POST' || !trusted(req)) return send(res, 403, { error: 'forbidden' });
    if (limited('links:all', 600, 900e3)) return send(res, 429, { error: 'Too many requests. Please try again in a few minutes.' });
    let b; try { b = JSON.parse((await readBody(req, 4000)).toString() || '{}'); } catch (e) { b = {}; }
    const r = await lookup(b.code);
    if (!r.rec) return send(res, r.status, r.body);
    const { k, rec, inv } = r;
    if (parts[0] === 'peek') {
      if (rec.status === 'linked') return send(res, 409, { error: 'This code has already been used to link an account.', code: 'LINK_USED' });
      return send(res, 200, { ok: true, ...view(rec) });
    }
    if (parts[0] === 'redeem') {
      const uidHash = sha('uid:' + String(b.uid || ''));
      if (!b.uid) return send(res, 400, { error: 'missing account' });
      if (rec.status === 'linked') {
        if (rec.uidHash === uidHash) return send(res, 200, { ok: true, again: true, ...view(rec) });
        return send(res, 409, { error: 'This code has already been used to link an account.', code: 'LINK_USED' });
      }
      rec.status = 'linked'; rec.linkedAt = new Date().toISOString(); rec.uidHash = uidHash;
      await putJSON(k, rec);
      if (inv.link && inv.link.key === k) { inv.link.status = 'linked'; inv.link.linkedAt = rec.linkedAt; }
      inv.events = (inv.events || []).concat({ at: rec.linkedAt, what: 'app_linked' }).slice(-50);
      await putJSON(rec.inviteKey, inv);
      return send(res, 200, { ok: true, ...view(rec) });
    }
    return send(res, 404, { error: 'not found' });
  }

  return { PORTALS, issue, email, internal, normCode, CODE_RE, pretty, trusted };
};
