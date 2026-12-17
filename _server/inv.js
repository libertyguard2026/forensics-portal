'use strict';
/*
  DFIP investigator accounts and sign-in.
  - Account setup only after an application is approved (private status link from the application, or a setup link made by an admin)
  - Sign-in = official email + password (scrypt) + Google Authenticator code (TOTP, RFC 6238) + a registered device (passkey / WebAuthn)
  - A new device stays blocked until an administrator approves it
  - Short sessions: 15 minutes without activity, 8 hours at most; HttpOnly, Secure, SameSite=Strict cookie
  No outside packages. Every account record is encrypted by the caller's putJSON/getJSON.
*/
const crypto = require('crypto');

const IDLE_MS = 15 * 60e3, MAX_MS = 8 * 3600e3, CHALLENGE_MS = 5 * 60e3;
const COOKIE = 'dfip_s';

// ---------- base32 + TOTP ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) { let bits = 0, val = 0, out = ''; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; }
function b32dec(s) { let bits = 0, val = 0; const out = []; for (const c of s.replace(/[=\s]/g, '').toUpperCase()) { const i = B32.indexOf(c); if (i < 0) throw new Error('bad base32'); val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); }
function hotp(secret, counter) {
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', secret).update(c).digest(); const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, '0');
}
/** Returns the time step that matched (to block re-use), or -1. Allows one step of clock drift either way. */
function totpCheck(secretB32, code, lastStep, now = Date.now()) {
  if (!/^\d{6}$/.test(String(code || ''))) return -1;
  const secret = b32dec(secretB32); const step = Math.floor(now / 30000);
  for (const s of [step, step - 1, step + 1]) { if (s <= (lastStep || 0)) continue; const a = Buffer.from(hotp(secret, s)), b = Buffer.from(String(code)); if (crypto.timingSafeEqual(a, b)) return s; }
  return -1;
}

// ---------- passwords ----------
function hashPassword(pw) { const salt = crypto.randomBytes(16); const h = crypto.scryptSync(pw, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 }); return `scrypt$${salt.toString('hex')}$${h.toString('hex')}`; }
function checkPassword(pw, stored) {
  const [k, s, h] = String(stored || '').split('$'); if (k !== 'scrypt') return false;
  const d = crypto.scryptSync(String(pw), Buffer.from(s, 'hex'), 64, { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 });
  return crypto.timingSafeEqual(d, Buffer.from(h, 'hex'));
}
function passwordProblem(pw) {
  if (typeof pw !== 'string' || pw.length < 12) return 'Use at least 12 characters.';
  if (pw.length > 200) return 'Password is too long.';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/\d/.test(pw)) return 'Use upper and lower case letters and at least one number.';
  return '';
}

// ---------- minimal CBOR (enough for WebAuthn) ----------
function cbor(buf, pos = 0) {
  const ib = buf[pos++]; const mt = ib >> 5; let ai = ib & 31, len;
  if (ai < 24) len = ai; else if (ai === 24) len = buf[pos++]; else if (ai === 25) { len = buf.readUInt16BE(pos); pos += 2; } else if (ai === 26) { len = buf.readUInt32BE(pos); pos += 4; } else if (ai === 27) { len = Number(buf.readBigUInt64BE(pos)); pos += 8; } else throw new Error('cbor: unsupported length');
  switch (mt) {
    case 0: return [len, pos];
    case 1: return [-1 - len, pos];
    case 2: return [buf.subarray(pos, pos + len), pos + len];
    case 3: return [buf.subarray(pos, pos + len).toString('utf8'), pos + len];
    case 4: { const a = []; for (let i = 0; i < len; i++) { const [v, p] = cbor(buf, pos); a.push(v); pos = p; } return [a, pos]; }
    case 5: { const m = new Map(); for (let i = 0; i < len; i++) { const [k, p1] = cbor(buf, pos); const [v, p2] = cbor(buf, p1); m.set(k, v); pos = p2; } return [m, pos]; }
    case 7: return [ai === 20 ? false : ai === 21 ? true : null, pos];
    default: throw new Error('cbor: unsupported type');
  }
}
const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(String(s || ''), 'base64url');

function coseToJwk(m) {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) return { alg: -7, jwk: { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)) } };
  if (kty === 3 && alg === -257) return { alg: -257, jwk: { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)) } };
  throw new Error('Unsupported passkey type');
}
function parseAuthData(ad) {
  const out = { rpIdHash: ad.subarray(0, 32), flags: ad[32], signCount: ad.readUInt32BE(33) };
  if (out.flags & 0x40) {
    const idLen = ad.readUInt16BE(53); out.credId = ad.subarray(55, 55 + idLen);
    const [key] = cbor(ad, 55 + idLen); out.cose = key;
  }
  return out;
}
function checkClientData(cdjB64, type, challenge, origin) {
  const raw = fromB64u(cdjB64); const c = JSON.parse(raw.toString('utf8'));
  if (c.type !== type) throw new Error('wrong type');
  if (!challenge || c.challenge !== challenge) throw new Error('wrong challenge');
  if (c.origin !== origin) throw new Error('wrong origin');
  return raw;
}
function verifyRegistration(resp, challenge, origin, rpId) {
  checkClientData(resp.clientDataJSON, 'webauthn.create', challenge, origin);
  const [att] = cbor(fromB64u(resp.attestationObject)); const a = parseAuthData(att.get('authData'));
  if (!a.rpIdHash.equals(crypto.createHash('sha256').update(rpId).digest())) throw new Error('wrong site');
  if (!(a.flags & 1) || !(a.flags & 4)) throw new Error('device unlock (Face ID, fingerprint or PIN) is required');
  if (!a.credId) throw new Error('no passkey returned');
  const { alg, jwk } = coseToJwk(a.cose);
  return { credId: b64u(a.credId), alg, jwk, signCount: a.signCount };
}
function verifyAssertion(resp, device, challenge, origin, rpId) {
  const cdj = checkClientData(resp.clientDataJSON, 'webauthn.get', challenge, origin);
  const ad = fromB64u(resp.authenticatorData); const a = parseAuthData(ad);
  if (!a.rpIdHash.equals(crypto.createHash('sha256').update(rpId).digest())) throw new Error('wrong site');
  if (!(a.flags & 1) || !(a.flags & 4)) throw new Error('device unlock (Face ID, fingerprint or PIN) is required');
  const data = Buffer.concat([ad, crypto.createHash('sha256').update(cdj).digest()]);
  const key = crypto.createPublicKey({ key: device.jwk, format: 'jwk' });
  const ok = device.alg === -7 ? crypto.verify('sha256', data, { key, dsaEncoding: 'der' }, fromB64u(resp.signature)) : crypto.verify('sha256', data, key, fromB64u(resp.signature));
  if (!ok) throw new Error('passkey signature did not verify');
  if (a.signCount && device.signCount && a.signCount <= device.signCount) throw new Error('passkey counter went backwards (possible cloned device)');
  return a.signCount;
}

module.exports = function makeInvestigators(ctx) {
  const { E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, readBody, audit, clientIp, limited, PORTAL } = ctx;
  const RP_ID = E.WEBAUTHN_RP_ID || new URL(PORTAL).hostname;
  const sessions = new Map(); // sid -> { email, appId, created, seen }
  const pend = new Map();     // short-lived challenges and half-finished sign-ins

  const acctKey = (email) => `investigators/${sha(String(email).toLowerCase())}.json`;

  // ---------- mandatory Investigator Confidentiality and Unauthorized Media Disclosure Acknowledgment ----------
  // David's text, word for word (iv-agreement.json). Must be signed before any case, index or report data opens.
  const IV_AGREEMENT = require('./iv-agreement.json');
  const IV_SHA = crypto.createHash('sha256').update(JSON.stringify([IV_AGREEMENT.version, IV_AGREEMENT.title, IV_AGREEMENT.blocks, IV_AGREEMENT.confirm])).digest('hex');
  function agreed(acct) { return !!(acct && acct.agreement && acct.agreement.version === IV_AGREEMENT.version); }
  async function agreementSign(req, res) {
    const s = await session(req); if (!s) return out(req, res, 401, { error: 'Signed out' });
    let b; try { b = JSON.parse((await readBody(req, 600 * 1024)).toString() || '{}'); } catch (e) { b = {}; }
    if (b.version !== IV_AGREEMENT.version) return out(req, res, 409, { error: 'The acknowledgment has been updated. Please reload and read the new version.' });
    if (b.readToEnd !== true || b.confirmed !== true) return out(req, res, 400, { error: 'Please read the acknowledgment to the end and tick the box.' });
    const fields = {};
    for (const [k] of IV_AGREEMENT.fields) { const v = clean(b.fields && b.fields[k], 160); if (v.length < 2) return out(req, res, 400, { error: 'Please fill in every field.' }); fields[k] = v; }
    const sig = typeof b.signaturePng === 'string' ? b.signaturePng : '';
    if (!/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(sig) || sig.length < 200 || sig.length > 500000) return out(req, res, 400, { error: 'Please sign with your finger.' });
    const acct = s.acct;
    acct.agreement = { version: IV_AGREEMENT.version, textSha256: IV_SHA, acceptedAt: new Date().toISOString(), fields, signaturePng: sig, ip: clientIp(req), ua: clean(req.headers['user-agent'], 200) };
    await putJSON(acctKey(acct.email), acct);
    await audit(acct.appId, 'investigator', 'agreement_signed', IV_AGREEMENT.version, req);
    return out(req, res, 200, { ok: true, acceptedAt: acct.agreement.acceptedAt });
  }
  const issuer = 'Liberty Guard DFIP';

  function corsC(req) { return req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}; }
  const out = (req, res, status, obj, extra) => send(res, status, obj, Object.assign(corsC(req), extra || {}));
  async function body(req) { try { return JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}'); } catch (e) { return {}; } }
  function cookieOf(req) { const m = /(?:^|;\s*)dfip_s=([0-9a-f]{64})/.exec(req.headers.cookie || ''); return m ? m[1] : ''; }
  const setCookie = (sid, maxAge) => ({ 'set-cookie': `${COOKIE}=${sid}; Path=/api/inv; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}` });
  function putPend(v) { const k = rid(32); pend.set(k, Object.assign({ exp: Date.now() + CHALLENGE_MS }, v)); return k; }
  function takePend(k, kind) { const v = pend.get(String(k || '')); pend.delete(String(k || '')); return v && v.kind === kind && v.exp > Date.now() ? v : null; }
  setInterval(() => { const now = Date.now(); for (const [k, v] of pend) if (v.exp < now) pend.delete(k); for (const [k, s] of sessions) if (now - s.seen > IDLE_MS || now - s.created > MAX_MS) sessions.delete(k); }, 60e3).unref();

  /** Opens an application from its private status link + 8-digit access number. 5 wrong numbers lock the link. */
  async function appByStatusToken(token, number, req) {
    if (!/^[0-9a-f]{64}$/.test(String(token || ''))) return { error: 'This status link is not valid.', code: 404 };
    const k = `status/${sha(token)}.json`; const ref = await getJSON(k); if (!ref) return { error: 'This status link is not valid.', code: 404 };
    if (ref.locked) return { error: 'This link is locked after too many wrong access numbers. Contact Liberty Guard to get a new one.', code: 423 };
    const num = String(number || '').replace(/\D/g, '');
    const good = num.length === 8 && ref.numHash && crypto.timingSafeEqual(Buffer.from(sha(ref.salt + num)), Buffer.from(ref.numHash));
    if (!good) {
      ref.tries = (ref.tries || 0) + 1; if (ref.tries >= 5) ref.locked = true; await putJSON(k, ref);
      await audit(ref.appId, 'applicant', ref.locked ? 'status_link_locked' : 'status_wrong_access_number', `try ${ref.tries} of 5`, req);
      return { error: ref.locked ? 'This link is now locked after 5 wrong access numbers. Contact Liberty Guard to get a new one.' : `That access number is not right. ${5 - ref.tries} ${5 - ref.tries === 1 ? 'try' : 'tries'} left.`, code: ref.locked ? 423 : 401 };
    }
    if (ref.tries) { ref.tries = 0; await putJSON(k, ref); }
    const rec = await getJSON(`applications/${ref.appId}/record.json`); return rec ? { rec } : { error: 'Application not found.', code: 404 };
  }
  function rpOptions() { return { name: issuer, id: RP_ID }; }

  /** Called when an application is submitted: returns the private status token for the applicant. */
  async function newStatusToken(appId) {
    const token = rid(32); const number = String(crypto.randomInt(10000000, 100000000)); const salt = rid(16);
    await putJSON(`status/${sha(token)}.json`, { appId, salt, numHash: sha(salt + number), tries: 0, locked: false, createdAt: new Date().toISOString() });
    return { token, number };
  }

  // ---------- status + account setup ----------
  async function status(req, res, b) {
    if (limited('invstatus:' + clientIp(req), 30, 900e3)) return out(req, res, 429, { error: 'Too many attempts. Wait 15 minutes and try again.' });
    const r = await appByStatusToken(b.token, b.number, req); if (r.error) return out(req, res, r.code, { error: r.error }); const rec = r.rec;
    const acct = await getJSON(acctKey(rec.credentials.email));
    return out(req, res, 200, { status: rec.status, name: rec.credentials.name, email: rec.credentials.email, accountReady: !!(acct && acct.devices && acct.devices.some((d) => d.approved)) });
  }
  async function setupStart(req, res, b) {
    const r = await appByStatusToken(b.token, b.number, req); if (r.error) return out(req, res, r.code, { error: r.error }); const rec = r.rec;
    if (rec.status !== 'approved') return out(req, res, 403, { error: 'Your application has not been approved yet.' });
    const existing = await getJSON(acctKey(rec.credentials.email));
    if (existing && existing.devices && existing.devices.some((d) => d.approved)) return out(req, res, 409, { error: 'Your account is already set up. Sign in instead.' });
    const secret = b32enc(crypto.randomBytes(20));
    const k = putPend({ kind: 'setup', appId: rec.id, email: rec.credentials.email, secret });
    const label = encodeURIComponent(`${issuer}:${rec.credentials.email}`);
    return out(req, res, 200, { setupId: k, secret, otpauth: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30` });
  }
  async function setupFinish(req, res, b) {
    const p = pend.get(String(b.setupId || '')); if (!p || p.kind !== 'setup' || p.exp < Date.now()) return out(req, res, 400, { error: 'Setup timed out. Start again.' });
    const problem = passwordProblem(b.password); if (problem) return out(req, res, 400, { error: problem });
    const step = totpCheck(p.secret, b.code, 0); if (step < 0) return out(req, res, 400, { error: 'That Google Authenticator code is not right. Try the newest code.' });
    pend.delete(String(b.setupId));
    const rec = await getJSON(`applications/${p.appId}/record.json`); if (!rec || rec.status !== 'approved') return out(req, res, 403, { error: 'Your application is not approved.' });
    const acct = { email: p.email, appId: p.appId, name: rec.credentials.name, agency: rec.credentials.agency, badge: rec.credentials.badge, jurisdiction: rec.credentials.jurisdiction,
      classification: rec.credentials.classification, password: hashPassword(b.password), totp: p.secret, totpStep: step, devices: [], status: 'active', createdAt: new Date().toISOString() };
    await putJSON(acctKey(p.email), acct);
    await audit(p.appId, 'investigator', 'account_created', 'password and Google Authenticator set', req);
    const challenge = b64u(crypto.randomBytes(32));
    const regId = putPend({ kind: 'reg', email: p.email, challenge, first: true });
    return out(req, res, 200, { regId, publicKey: regOptions(acct, challenge) });
  }
  function regOptions(acct, challenge) {
    return { challenge, rp: rpOptions(), user: { id: b64u(Buffer.from(sha(acct.email).slice(0, 32))), name: acct.email, displayName: acct.name },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 120000, attestation: 'none',
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
      excludeCredentials: (acct.devices || []).map((d) => ({ type: 'public-key', id: d.credId })) };
  }
  async function deviceRegister(req, res, b) {
    const p = takePend(b.regId, 'reg'); if (!p) return out(req, res, 400, { error: 'Device setup timed out. Start again.' });
    const acct = await getJSON(acctKey(p.email)); if (!acct || acct.status !== 'active') return out(req, res, 403, { error: 'Account not active.' });
    let dev; try { dev = verifyRegistration(b.credential || {}, p.challenge, PORTAL, RP_ID); } catch (e) { return out(req, res, 400, { error: 'This device could not be registered: ' + e.message }); }
    const ua = clean(req.headers['user-agent'], 200);
    acct.devices.push(Object.assign(dev, { id: rid(6), label: clean(b.label, 60) || ua.slice(0, 60), ua, ip: clientIp(req), addedAt: new Date().toISOString(), approved: !!p.first }));
    await putJSON(acctKey(p.email), acct);
    await audit(acct.appId, 'investigator', p.first ? 'device_registered' : 'device_waiting_for_approval', ua, req);
    return out(req, res, 200, { approved: !!p.first });
  }

  // ---------- sign-in ----------
  async function login(req, res, b) {
    const ip = clientIp(req); const email = clean(b.email, 200).toLowerCase();
    if (limited('invlogin:' + ip, 20, 900e3) || limited('invlogin:' + email, 8, 900e3)) return out(req, res, 429, { error: 'Too many attempts. Wait 15 minutes and try again.' });
    const acct = email ? await getJSON(acctKey(email)) : null;
    const pwOk = acct ? checkPassword(b.password, acct.password) : (checkPassword(String(b.password), 'scrypt$00$' + '0'.repeat(128)), false);
    const step = pwOk ? totpCheck(acct.totp, b.code, acct.totpStep) : -1;
    if (!acct || !pwOk || step < 0) { if (acct) await audit(acct.appId, 'investigator', 'sign_in_failed', '', req); return out(req, res, 401, { error: 'Email, password or code is not right.' }); }
    if (acct.status !== 'active') { await audit(acct.appId, 'investigator', 'sign_in_blocked', acct.status, req); return out(req, res, 403, { error: 'This account is suspended. Contact Liberty Guard.' }); }
    const rec = await getJSON(`applications/${acct.appId}/record.json`);
    if (!rec || rec.status !== 'approved') { await audit(acct.appId, 'investigator', 'sign_in_blocked', 'application no longer approved', req); return out(req, res, 403, { error: 'Your professional access has been withdrawn.' }); }
    acct.totpStep = step; await putJSON(acctKey(email), acct);
    const approved = acct.devices.filter((d) => d.approved);
    const challenge = b64u(crypto.randomBytes(32));
    const loginId = putPend({ kind: 'login', email, challenge });
    const regChallenge = b64u(crypto.randomBytes(32));
    const regId = putPend({ kind: 'reg', email, challenge: regChallenge, first: false });
    return out(req, res, 200, { loginId, publicKey: { challenge, rpId: RP_ID, timeout: 120000, userVerification: 'required', allowCredentials: approved.map((d) => ({ type: 'public-key', id: d.credId, transports: ['internal', 'hybrid'] })) },
      newDevice: { regId, publicKey: regOptions(acct, regChallenge) } });
  }
  async function loginDevice(req, res, b) {
    const p = takePend(b.loginId, 'login'); if (!p) return out(req, res, 400, { error: 'Sign-in timed out. Start again.' });
    const acct = await getJSON(acctKey(p.email)); if (!acct || acct.status !== 'active') return out(req, res, 403, { error: 'Account not active.' });
    const cred = b.credential || {}; const dev = acct.devices.find((d) => d.credId === cred.id);
    if (!dev) { await audit(acct.appId, 'investigator', 'sign_in_unknown_device', clean(req.headers['user-agent'], 200), req); return out(req, res, 403, { error: 'This device is not registered.' }); }
    if (!dev.approved) { await audit(acct.appId, 'investigator', 'sign_in_device_not_approved', dev.label, req); return out(req, res, 403, { error: 'This device is waiting for approval by Liberty Guard.' }); }
    try { dev.signCount = verifyAssertion(cred, dev, p.challenge, PORTAL, RP_ID); } catch (e) { await audit(acct.appId, 'investigator', 'sign_in_device_failed', e.message, req); return out(req, res, 403, { error: 'Device check failed: ' + e.message }); }
    dev.lastUsed = new Date().toISOString(); await putJSON(acctKey(p.email), acct);
    const sid = rid(32); sessions.set(sid, { email: p.email, appId: acct.appId, device: dev.id, created: Date.now(), seen: Date.now(), ip: clientIp(req) });
    await audit(acct.appId, 'investigator', 'signed_in', dev.label, req);
    return out(req, res, 200, { ok: true }, setCookie(sid, MAX_MS / 1000));
  }
  /** Returns the signed-in session (and refreshes its idle timer), or null. */
  async function session(req) {
    const sid = cookieOf(req); const s = sid && sessions.get(sid); if (!s) return null;
    const now = Date.now(); if (now - s.seen > IDLE_MS || now - s.created > MAX_MS) { sessions.delete(sid); return null; }
    const acct = await getJSON(acctKey(s.email)); if (!acct || acct.status !== 'active') { sessions.delete(sid); return null; }
    s.seen = now; return Object.assign({ sid, acct }, s);
  }
  async function me(req, res) {
    const s = await session(req); if (!s) return out(req, res, 401, { error: 'Signed out' });
    const a = s.acct; return out(req, res, 200, { name: a.name, agency: a.agency, badge: a.badge, classification: a.classification, jurisdiction: a.jurisdiction,
      expiresAt: new Date(Math.min(s.created + MAX_MS, s.seen + IDLE_MS)).toISOString(), idleMinutes: IDLE_MS / 60e3,
      agreementNeeded: !agreed(a), agreementVersion: IV_AGREEMENT.version });
  }
  async function logout(req, res) {
    const s = await session(req); if (s) { sessions.delete(s.sid); await audit(s.appId, 'investigator', 'signed_out', '', req); }
    return out(req, res, 200, { ok: true }, setCookie('', 0));
  }

  async function route(req, res, parts) {
    if (req.method === 'OPTIONS') {
      if (req.headers.origin !== PORTAL) { res.writeHead(403); return res.end(); }
      res.writeHead(204, Object.assign(corsC(req), { 'access-control-allow-methods': 'POST, GET', 'access-control-allow-headers': 'content-type, x-file-name, x-cam-name', 'access-control-max-age': '600' })); return res.end();
    }
    if (req.method === 'POST' && req.headers.origin !== PORTAL) return send(res, 403, { error: 'forbidden' });
    if (limited('inv:' + clientIp(req), 300, 900e3)) return out(req, res, 429, { error: 'Too many requests' });
    const name = parts.join('/');
    if (req.method === 'GET' && name === 'me') return me(req, res);
    if (req.method !== 'POST') return out(req, res, 404, { error: 'not found' });
    if (name === 'agreement') return agreementSign(req, res);
    const b = await body(req);
    if (name === 'status') return status(req, res, b);
    if (name === 'setup/start') return setupStart(req, res, b);
    if (name === 'setup/finish') return setupFinish(req, res, b);
    if (name === 'device/register') return deviceRegister(req, res, b);
    if (name === 'login') return login(req, res, b);
    if (name === 'login/device') return loginDevice(req, res, b);
    if (name === 'logout') return logout(req, res);
    return out(req, res, 404, { error: 'not found' });
  }

  // ---------- admin helpers ----------
  async function listAccounts() {
    const keys = await store.list(BUCKET, 'investigators/'); const outl = [];
    for (const k of keys) { const a = await getJSON(k); outl.push({ email: a.email, name: a.name, agency: a.agency, appId: a.appId, status: a.status,
      devices: a.devices.map((d) => ({ id: d.id, label: d.label, approved: d.approved, addedAt: d.addedAt, lastUsed: d.lastUsed || null, ip: d.ip })) }); }
    return outl;
  }
  async function adminAction(req, b) {
    const acct = await getJSON(acctKey(clean(b.email, 200).toLowerCase())); if (!acct) return { status: 404, body: { error: 'not found' } };
    if (b.action === 'approve_device' || b.action === 'remove_device') {
      const i = acct.devices.findIndex((d) => d.id === b.device); if (i < 0) return { status: 404, body: { error: 'device not found' } };
      const label = acct.devices[i].label;
      if (b.action === 'approve_device') acct.devices[i].approved = true; else acct.devices.splice(i, 1);
      await putJSON(acctKey(acct.email), acct); await audit(acct.appId, 'admin', b.action, label, req);
    } else if (b.action === 'suspend' || b.action === 'reactivate') {
      acct.status = b.action === 'suspend' ? 'suspended' : 'active'; await putJSON(acctKey(acct.email), acct);
      if (acct.status === 'suspended') for (const [k, s] of sessions) if (s.email === acct.email) sessions.delete(k);
      await audit(acct.appId, 'admin', 'account_' + acct.status, clean(b.note, 300), req);
    } else return { status: 400, body: { error: 'unknown action' } };
    return { status: 200, body: { ok: true } };
  }
  /** A fresh private setup/status link for an approved applicant (e.g. if they lost theirs). */
  async function adminSetupLink(appId, req) { const t = await newStatusToken(appId); await audit(appId, 'admin', 'setup_link_created', '', req); return { url: `${PORTAL}/#account=${t.token}`, number: t.number }; }

  return { route, session, agreed, IV_AGREEMENT, newStatusToken, listAccounts, adminAction, adminSetupLink, _test: { b32enc, b32dec, hotp, totpCheck, cbor, verifyRegistration, verifyAssertion } };
};
