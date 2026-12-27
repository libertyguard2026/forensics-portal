'use strict';
/*
  Liberty Guard DFIP — investigator verification server.
  - Receives investigator applications from forensics.libertyguardapp.com
  - Encrypts every document, signature and record (AES-256-GCM) before it is stored in MinIO
  - Starts a Didit government-ID check and records the result from Didit's signed webhook
  - Admin review page (/admin) and time-limited, logged attorney access links (/review)
  Secrets come only from the .env file on the server. Nothing secret is in this code.
*/
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { makeClient } = require('./s3');
const makeInvestigators = require('./inv');
const makeCases = require('./cases');

// ---------- config ----------
function loadEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/); if (!m) continue;
    let v = m[2]; if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
}
loadEnv(path.join(__dirname, '.env'));
const E = process.env;
const PORT = +E.PORT || 4100;
const BUCKET = E.DFIP_BUCKET || 'dfip-verification';
const PORTAL = E.PORTAL_ORIGIN || 'https://forensics.libertyguardapp.com';
const PUBLIC_URL = E.PUBLIC_URL || 'https://api.libertyguardapp.com';
if (!/^[0-9a-f]{64}$/i.test(E.DFIP_MASTER_KEY || '')) { console.error('DFIP_MASTER_KEY missing or not 64 hex characters'); process.exit(1); }
if ((E.DFIP_ADMIN_KEY || '').length < 32) { console.error('DFIP_ADMIN_KEY missing or shorter than 32 characters'); process.exit(1); }
const KEY = Buffer.from(E.DFIP_MASTER_KEY, 'hex');

// ---------- storage (MinIO, or a local folder for testing only) ----------
let store;
if (E.STORAGE_DRIVER === 'fs') {
  const root = E.FS_ROOT || path.join(__dirname, 'data');
  store = {
    async ensureBucket() { fs.mkdirSync(path.join(root, BUCKET), { recursive: true }); },
    async put(b, k, body) { const f = path.join(root, b, k); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); },
    async get(b, k) { const f = path.join(root, b, k); return fs.existsSync(f) ? fs.readFileSync(f) : null; },
    async list(b, prefix) { const out = []; const base = path.join(root, b);
      (function walk(d) { if (!fs.existsSync(d)) return; for (const n of fs.readdirSync(d)) { const p = path.join(d, n); if (fs.statSync(p).isDirectory()) walk(p); else out.push(path.relative(base, p).split(path.sep).join('/')); } })(base);
      return out.filter((k) => k.startsWith(prefix)).sort(); },
  };
} else {
  store = makeClient({ endpoint: E.STORAGE_ENDPOINT_URL || 'http://127.0.0.1:9000', accessKey: E.STORAGE_ACCESS_KEY, secretKey: E.STORAGE_SECRET_KEY });
}

// ---------- encryption ----------
const MAGIC = Buffer.from('LGD1');
function seal(buf, aad) {
  const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', KEY, iv); c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(buf), c.final()]); return Buffer.concat([MAGIC, iv, c.getAuthTag(), ct]);
}
function open(buf, aad) {
  if (!buf || !buf.subarray(0, 4).equals(MAGIC)) throw new Error('bad envelope');
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, buf.subarray(4, 16)); d.setAAD(Buffer.from(aad)); d.setAuthTag(buf.subarray(16, 32));
  return Buffer.concat([d.update(buf.subarray(32)), d.final()]);
}
const putJSON = (k, o) => store.put(BUCKET, k, seal(Buffer.from(JSON.stringify(o)), k));
async function getJSON(k) { const b = await store.get(BUCKET, k); return b ? JSON.parse(open(b, k).toString()) : null; }
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rid = (n = 16) => crypto.randomBytes(n).toString('hex');
function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }

// ---------- audit log (append-only, encrypted) ----------
async function audit(appId, actor, action, detail, req) {
  const at = new Date().toISOString();
  const k = `audit/${appId}/${at.replace(/[:.]/g, '-')}-${rid(4)}.json`;
  await putJSON(k, { at, actor, action, detail: detail || '', ip: req ? clientIp(req) : '' });
}
async function auditList(appId) {
  const keys = await store.list(BUCKET, `audit/${appId}/`);
  const out = []; for (const k of keys) { try { out.push(await getJSON(k)); } catch (e) { out.push({ at: '', action: 'unreadable', detail: k }); } }
  return out.sort((a, b) => (a.at < b.at ? -1 : 1));
}

// ---------- helpers ----------
function clientIp(req) { return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || ''; }
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now(); const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
  arr.push(now); hits.set(key, arr); return arr.length > max;
}
function send(res, status, obj, extra) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, Object.assign({ 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': body.length }, extra || {}));
  res.end(body);
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks))); req.on('error', reject);
  });
}
function parseMultipart(buf, ctype) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(ctype || ''); if (!m) throw new Error('no boundary');
  const bnd = Buffer.from('--' + (m[1] || m[2]).trim());
  const fields = {}, files = {}; let pos = buf.indexOf(bnd); if (pos < 0) throw new Error('bad multipart');
  for (;;) {
    pos += bnd.length; if (buf.slice(pos, pos + 2).toString() === '--') break; pos += 2;
    const he = buf.indexOf('\r\n\r\n', pos); if (he < 0) break;
    const head = buf.slice(pos, he).toString('utf8'); const next = buf.indexOf(bnd, he); if (next < 0) break;
    const data = buf.slice(he + 4, next - 2);
    const name = (/name="([^"]*)"/i.exec(head) || [])[1]; const fn = (/filename="([^"]*)"/i.exec(head) || [])[1];
    const ct = (/content-type:\s*([^\r\n]+)/i.exec(head) || [])[1] || 'application/octet-stream';
    if (name) { if (fn !== undefined) files[name] = { filename: path.basename(fn).slice(0, 120), type: ct.trim(), data }; else fields[name] = data.toString('utf8'); }
    pos = next;
  }
  return { fields, files };
}
function sniff(data) {
  const h = data.subarray(0, 12);
  if (h.subarray(0, 4).toString() === '%PDF') return 'application/pdf';
  if (h[0] === 0xff && h[1] === 0xd8) return 'image/jpeg';
  if (h.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (h.subarray(4, 8).toString() === 'ftyp') return 'image/heic';
  if (h.subarray(0, 4).toString() === 'RIFF' && h.subarray(8, 12).toString() === 'WEBP') return 'image/webp';
  return null;
}
const DOCS = [['doc_id', 'Government-issued identification'], ['doc_licence', 'Applicable professional licences or certifications'], ['doc_auth', 'Supporting authorization documentation']];
const CLASSES = ['Sworn law enforcement officer', 'Authorized criminal investigator', 'Government investigative personnel', 'Licensed private investigator', 'Digital forensic examiner', 'Authorized forensic laboratory', 'Approved investigative organization'];
const PLANS = ['single', 'pro', 'inst', 'large', 'ent'];
const clean = (s, n = 200) => String(s || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);

// ---------- Didit ----------
async function diditStart(appId) {
  if (!E.DIDIT_API_KEY || !E.DIDIT_WORKFLOW_ID) return null;
  const r = await fetch((E.DIDIT_BASE || 'https://verification.didit.me') + '/v3/session/', { method: 'POST',
    headers: { 'x-api-key': E.DIDIT_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ workflow_id: E.DIDIT_WORKFLOW_ID, vendor_data: appId, callback: PORTAL + '/#apply-done' }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.url) throw new Error('Didit session failed ' + r.status + ' ' + JSON.stringify(j).slice(0, 200));
  return { sessionId: j.session_id, url: j.url };
}
const ID_STATUS = { 'Approved': 'id_approved', 'Declined': 'id_declined', 'In Review': 'id_review', 'Abandoned': 'id_abandoned', 'Expired': 'id_expired' };

// ---------- automatic verification (Didit ID + official email + AI document review) ----------
const OFFICIAL_REQUIRED = ['Sworn law enforcement officer', 'Authorized criminal investigator', 'Government investigative personnel'];
function emailCheck(email, classification, jurisdiction) {
  const dom = (email.split('@')[1] || '').toLowerCase();
  const us = /\.(gov|mil)$/.test(dom) || /\.[a-z]{2}\.us$/.test(dom) || /\.us$/.test(dom);
  const uk = /(^|\.)police\.uk$/.test(dom) || /(^|\.)gov\.uk$/.test(dom) || /(^|\.)mod\.uk$/.test(dom) || /\.gov\.(scot|wales)$/.test(dom);
  const official = jurisdiction === 'uk' ? uk : us;
  const required = OFFICIAL_REQUIRED.includes(classification);
  return { domain: dom, official, required, ok: official || !required };
}
function stripMedia(o, depth = 0) {
  if (depth > 8 || o === null || typeof o !== 'object') return typeof o === 'string' && o.length > 300 ? '[omitted]' : o;
  if (Array.isArray(o)) return o.slice(0, 20).map((x) => stripMedia(x, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(o)) { if (/url|image|video|photo|selfie|portrait|front|back|signature|pdf/i.test(k) && typeof v === 'string') continue; out[k] = stripMedia(v, depth + 1); }
  return out;
}
async function diditDecision(sessionId) {
  if (!E.DIDIT_API_KEY || !sessionId) return null;
  const r = await fetch(`${E.DIDIT_BASE || 'https://verification.didit.me'}/v3/session/${encodeURIComponent(sessionId)}/decision/`, { headers: { 'x-api-key': E.DIDIT_API_KEY } });
  return r.ok ? r.json() : null;
}
async function aiReview(rec, decision) {
  if (!E.GEMINI_API_KEY) return { recommendation: 'unsure', summary: 'AI review is not configured (no GEMINI_API_KEY).', checks: {}, red_flags: [] };
  const c = rec.credentials;
  const prompt = `You are a strict credential-verification assistant for Liberty Guard's Digital Forensic Intelligence Portal (United States and United Kingdom only).
An applicant asks for professional access as: ${c.classification}.
Details they typed: full legal name "${c.name}", title "${c.title}", agency "${c.agency}", badge/ID number "${c.badge}", official email "${c.email}", jurisdiction ${c.jurisdiction.toUpperCase()}, supervisor "${c.supervisor}".
The government-ID check by Didit (identity provider) returned this data (images removed): ${JSON.stringify(stripMedia(decision || {})).slice(0, 12000)}
Three uploaded documents follow, in order: (1) government-issued identification, (2) professional licence or certification, (3) supporting authorization documentation.
Check: does the name on the Didit result and on the documents match the typed name; do the documents look genuine, legible and unaltered; is the licence or certification current (not expired) and issued by a plausible US or UK authority for this classification; does the agency on the documents match the typed agency; does the badge or licence number match; are there any red flags (edits, mismatched fonts, expired dates, placeholder text, wrong country, unrelated documents).
Answer ONLY with JSON: {"name_matches_id":bool,"documents_look_genuine":bool,"licence_current":bool,"agency_matches":bool,"number_matches":bool,"red_flags":[string],"summary":string,"recommendation":"pass"|"fail"|"unsure"}.
Use "pass" only if every check is true and there are no red flags. If anything cannot be confirmed from the documents, use "unsure".`;
  const parts = [{ text: prompt }];
  for (const d of rec.docs) parts.push({ inline_data: { mime_type: d.type, data: open(await store.get(BUCKET, d.key), d.key).toString('base64') } });
  const model = E.GEMINI_MODEL || 'gemini-3.5-flash';
  const r = await fetch(`${E.GEMINI_BASE || 'https://generativelanguage.googleapis.com'}/v1beta/models/${encodeURIComponent(model)}:generateContent`, { method: 'POST',
    headers: { 'x-goog-api-key': E.GEMINI_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ contents: [{ role: 'user', parts }], generationConfig: { responseMimeType: 'application/json', temperature: 0 } }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) return { recommendation: 'unsure', summary: 'AI review failed: ' + ((j.error && j.error.message) || r.status), checks: {}, red_flags: [] };
  let out; try { out = JSON.parse(((((j.candidates || [])[0] || {}).content || {}).parts || []).map((x) => x.text || '').join('')); } catch (e) { out = null; }
  if (!out) return { recommendation: 'unsure', summary: 'AI review returned an unreadable answer.', checks: {}, red_flags: [] };
  const checks = { name_matches_id: !!out.name_matches_id, documents_look_genuine: !!out.documents_look_genuine, licence_current: !!out.licence_current, agency_matches: !!out.agency_matches, number_matches: !!out.number_matches };
  const red = Array.isArray(out.red_flags) ? out.red_flags.map((x) => clean(x, 300)).slice(0, 10) : [];
  let rec2 = ['pass', 'fail', 'unsure'].includes(out.recommendation) ? out.recommendation : 'unsure';
  if (rec2 === 'pass' && (!Object.values(checks).every(Boolean) || red.length)) rec2 = 'unsure';
  return { recommendation: rec2, summary: clean(out.summary, 1500), checks, red_flags: red, model };
}
// UK police barred list (College of Policing, England and Wales). The public search form is read live,
// so the check keeps working if the site's field names change. Any failure means "could not check" -> review.
const BARRED_BASE = E.BARRED_BASE || 'https://www.college.police.uk';
const BARRED_PATH = '/ethics/barred-list/search-the-barred-list';
const UA = 'Mozilla/5.0 (compatible; LibertyGuardDFIP/1.0; +https://forensics.libertyguardapp.com)';
const norm = (x) => String(x || '').toLowerCase().normalize('NFKD').replace(/[^a-z ]/g, ' ').replace(/\s+/g, ' ').trim();
function decodeHtml(x) { return x.replace(/&amp;/g, '&').replace(/&#39;|&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>'); }
async function barredCheck(fullName, agency) {
  const words = norm(fullName).split(' ').filter(Boolean); if (words.length < 2) return { status: 'unavailable', detail: 'name too short' };
  const first = words[0], last = words[words.length - 1];
  const page = await fetch(BARRED_BASE + BARRED_PATH, { headers: { 'user-agent': UA } }).then((r) => r.text());
  let action = BARRED_PATH, method = 'GET', fName = '', lName = '', hidden = [];
  for (const fm of page.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const inputs = [...fm[2].matchAll(/<input\b[^>]*>/gi)].map((m) => m[0]);
    const nameOf = (tag) => (/\bname="([^"]+)"/i.exec(tag) || [])[1] || '';
    const f = inputs.find((t) => /first/i.test(nameOf(t)) || /first/i.test(t)); const l = inputs.find((t) => /last|surname/i.test(nameOf(t)) || /last name|surname/i.test(t));
    if (f && l && nameOf(f) && nameOf(l)) {
      fName = nameOf(f); lName = nameOf(l);
      action = decodeHtml((/\baction="([^"]*)"/i.exec(fm[1]) || [])[1] || BARRED_PATH); method = ((/\bmethod="([^"]*)"/i.exec(fm[1]) || [])[1] || 'GET').toUpperCase();
      hidden = inputs.filter((t) => /type="hidden"/i.test(t)).map((t) => [nameOf(t), decodeHtml((/\bvalue="([^"]*)"/i.exec(t) || [])[1] || '')]).filter((x) => x[0]);
      break;
    }
  }
  if (!fName) return { status: 'unavailable', detail: 'search form not found' };
  const params = new URLSearchParams(hidden); params.set(fName, first); params.set(lName, last);
  const url = new URL(action || BARRED_PATH, BARRED_BASE + BARRED_PATH);
  const html = method === 'POST'
    ? await fetch(url, { method: 'POST', headers: { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded' }, body: params.toString() }).then((r) => r.text())
    : await fetch(url + (url.search ? '&' : '?') + params.toString(), { headers: { 'user-agent': UA } }).then((r) => r.text());
  const links = [...html.matchAll(/href="([^"]*search-the-barred-list\/[0-9A-Fa-f-]{36}\/([^"/]+)\/([^"/?#]+))"/g)];
  const matches = [];
  for (const m of links) {
    const lf = norm(decodeURIComponent(m[2])), ll = norm(decodeURIComponent(m[3]));
    if (!(lf.split(' ').includes(first) && ll.split(' ').includes(last))) continue;
    let force = '';
    try { const d = await fetch(new URL(decodeHtml(m[1]), BARRED_BASE).toString(), { headers: { 'user-agent': UA } }).then((r) => r.text());
      force = norm(((/Police force\s*(?:<[^>]*>\s*)*([^<]+)/i.exec(d) || [])[1]) || ''); } catch (e) { /* keep empty */ }
    matches.push({ name: `${decodeURIComponent(m[2])} ${decodeURIComponent(m[3])}`, force });
  }
  if (!matches.length) return { status: 'clear', detail: `No barred-list entry for ${first} ${last}` };
  const ag = norm(agency); const sameForce = matches.some((x) => x.force && (ag.includes(x.force) || x.force.includes(ag.replace(/\b(police|constabulary|service|force)\b/g, '').trim())));
  return { status: sameForce ? 'match' : 'possible', detail: matches.map((x) => x.name + (x.force ? ' (' + x.force + ')' : '')).join('; ') };
}
const UK_OFFICER = ['Sworn law enforcement officer', 'Authorized criminal investigator', 'Government investigative personnel'];
const running = new Set();
async function autoVerify(appId, decisionFromWebhook) {
  if (running.has(appId)) return; running.add(appId);
  try {
    const k = `applications/${appId}/record.json`; const rec = await getJSON(k); if (!rec) return;
    if (rec.decision && rec.decision.by === 'admin') return;
    const reasons = []; const em = emailCheck(rec.credentials.email, rec.credentials.classification, rec.credentials.jurisdiction);
    const idStatus = rec.didit && rec.didit.status;
    let ai = null, status;
    if (idStatus === 'Declined') { status = 'rejected'; reasons.push('Government-ID check (Didit) was declined.'); }
    else if (idStatus !== 'Approved') { return; }
    else {
      if (!em.ok) reasons.push(`Email domain ${em.domain} is not an official ${rec.credentials.jurisdiction === 'uk' ? 'UK police or government' : 'US government'} address, which is required for this classification.`);
      const decision = decisionFromWebhook || await diditDecision(rec.didit.sessionId).catch(() => null);
      let barred = null;
      if (rec.credentials.jurisdiction === 'uk' && UK_OFFICER.includes(rec.credentials.classification)) {
        barred = await barredCheck(rec.credentials.name, rec.credentials.agency).catch((e) => ({ status: 'unavailable', detail: e.message }));
        if (barred.status === 'match') reasons.push('Applicant appears on the UK police barred list: ' + barred.detail);
        else if (barred.status === 'possible') reasons.push('A person with the same name is on the UK police barred list (different force) — confirm it is not the applicant: ' + barred.detail);
        else if (barred.status === 'unavailable') reasons.push('The UK police barred list could not be checked automatically (' + barred.detail + ').');
      }
      rec.barred = barred;
      ai = await aiReview(rec, decision);
      if (ai.recommendation === 'fail') reasons.push('AI document review failed: ' + ai.summary);
      else if (ai.recommendation !== 'pass') reasons.push('AI document review could not confirm everything: ' + ai.summary);
      status = reasons.length ? ((ai.recommendation === 'fail' || (rec.barred && rec.barred.status === 'match')) ? 'rejected' : 'needs_review') : 'approved';
    }
    rec.verification = { at: new Date().toISOString(), email: em, ai, reasons, barred: rec.barred || null,
      employment: 'Employment verification (MicroBilt Verified POE / POST) not connected yet' };
    rec.status = status;
    rec.decision = { decision: status, by: 'automatic', note: reasons.join(' ') || 'Didit ID approved, official email confirmed where required, AI document review passed.', at: new Date().toISOString() };
    await putJSON(k, rec);
    await audit(appId, 'automatic', 'automatic_' + status, reasons.join(' ') || 'all checks passed');
  } catch (e) { console.error('autoVerify', appId, e.message); }
  finally { running.delete(appId); }
}

// ---------- routes ----------
async function submit(req, res) {
  const ip = clientIp(req);
  if (limited('sub:' + ip, 10, 3600e3)) return send(res, 429, { error: 'Too many applications from this connection. Try again later.' });
  const buf = await readBody(req, 45 * 1024 * 1024);
  const { fields: f, files } = parseMultipart(buf, req.headers['content-type']);
  const cred = { name: clean(f.name), title: clean(f.title), classification: clean(f.classification), agency: clean(f.agency), badge: clean(f.badge, 60),
    email: clean(f.email, 200).toLowerCase(), jurisdiction: f.jurisdiction === 'uk' ? 'uk' : f.jurisdiction === 'us' ? 'us' : '', supervisor: clean(f.supervisor, 300) };
  for (const k of Object.keys(cred)) if (!cred[k]) return send(res, 400, { error: 'Missing ' + k });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cred.email)) return send(res, 400, { error: 'Invalid email' });
  if (!CLASSES.includes(cred.classification)) return send(res, 400, { error: 'Invalid classification' });
  if (cred.jurisdiction === 'uk' && cred.classification === 'Licensed private investigator') return send(res, 400, { error: 'Licensed private investigators in the United Kingdom are not accepted at this time' }, cors(req));
  let decl; try { decl = JSON.parse(f.declarations || '[]'); } catch (e) { decl = []; }
  if (!Array.isArray(decl) || decl.length !== 12 || !decl.every((x) => x === true)) return send(res, 400, { error: 'All 12 declarations are required' });
  if (!PLANS.includes(f.plan)) return send(res, 400, { error: 'Invalid plan' });
  const sigM = /^data:image\/png;base64,([A-Za-z0-9+/=]+)$/.exec(f.signature || '');
  if (!sigM) return send(res, 400, { error: 'Signature required' });
  const sig = Buffer.from(sigM[1], 'base64'); if (sig.length < 200 || sig.length > 2e6) return send(res, 400, { error: 'Invalid signature' });

  const appId = new Date().toISOString().slice(0, 10).replace(/-/g, '') + '-' + rid(6);
  const docs = [];
  for (const [field, label] of DOCS) {
    const file = files[field];
    if (!file || !file.data.length) return send(res, 400, { error: 'Missing document: ' + label });
    if (file.data.length > 12 * 1024 * 1024) return send(res, 413, { error: label + ' is larger than 12 MB' });
    const type = sniff(file.data); if (!type) return send(res, 415, { error: label + ' must be a PDF or a photo (JPG, PNG, HEIC, WEBP)' });
    const key = `applications/${appId}/docs/${field}.bin`;
    await store.put(BUCKET, key, seal(file.data, key));
    docs.push({ field, label, filename: file.filename, type, size: file.data.length, sha256: sha(file.data), key });
  }
  const sigKey = `applications/${appId}/signature.bin`;
  await store.put(BUCKET, sigKey, seal(sig, sigKey));
  const record = { id: appId, createdAt: new Date().toISOString(), ip, userAgent: clean(req.headers['user-agent'], 300), status: 'submitted', credentials: cred,
    agreement: { name: 'Digital Forensic Access and Authorized Use Agreement', version: '1.0', declarations: decl, articlesRead: Math.max(0, Math.min(34, +f.articlesRead || 0)),
      signedAt: clean(f.signedAt, 60), signatureKey: sigKey, signatureSha256: sha(sig) }, plan: f.plan, docs, didit: null, decision: null };
  let didit = null;
  try { didit = await diditStart(appId); } catch (e) { console.error(e.message); }
  if (didit) { record.didit = { sessionId: didit.sessionId, status: 'Not Started', updatedAt: new Date().toISOString() }; record.status = 'id_pending'; }
  await putJSON(`applications/${appId}/record.json`, record);
  await audit(appId, 'applicant', 'submitted', `${docs.length} documents, signature, plan ${f.plan}`, req);
  const st = await inv.newStatusToken(appId);
  send(res, 201, { id: appId, diditUrl: didit ? didit.url : null, statusToken: st.token, accessNumber: st.number }, cors(req));
}

async function diditWebhook(req, res) {
  const raw = await readBody(req, 2 * 1024 * 1024);
  const secret = E.DIDIT_WEBHOOK_SECRET || ''; const ts = +req.headers['x-timestamp'];
  const sig = String(req.headers['x-signature'] || '').trim().toLowerCase();
  const expected = crypto.createHmac('sha256', secret).update(raw).digest('hex');
  if (!secret || !ts || Math.abs(Date.now() / 1000 - ts) > 300 || !safeEq(sig, expected)) return send(res, 401, { error: 'invalid signature' });
  let ev; try { ev = JSON.parse(raw.toString()); } catch (e) { return send(res, 400, { error: 'bad json' }); }
  const appId = clean(ev.vendor_data, 60); if (!/^\d{8}-[0-9a-f]{12}$/.test(appId)) return send(res, 200, { ok: true });
  const k = `applications/${appId}/record.json`; const rec = await getJSON(k); if (!rec) return send(res, 200, { ok: true });
  if (rec.didit && rec.didit.sessionId && ev.session_id && rec.didit.sessionId !== ev.session_id) return send(res, 200, { ok: true });
  rec.didit = Object.assign({}, rec.didit, { sessionId: ev.session_id || (rec.didit || {}).sessionId, status: clean(ev.status, 40), updatedAt: new Date().toISOString() });
  if (ID_STATUS[ev.status] && !rec.decision) rec.status = ID_STATUS[ev.status];
  if (rec.decision && rec.decision.by === 'automatic' && ev.status !== 'Approved' && ev.status !== 'Declined') { /* keep automatic decision */ }
  await putJSON(k, rec);
  await audit(appId, 'didit', 'id_check_' + String(ev.status || '').toLowerCase().replace(/\s+/g, '_'), clean(ev.webhook_type, 40), req);
  send(res, 200, { ok: true });
  if (ev.status === 'Approved' || ev.status === 'Declined') autoVerify(appId, ev.decision || null);
}

function isAdmin(req) {
  const ip = clientIp(req); const tok = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (limited('adm:' + ip, 300, 900e3)) { req._lim = true; return false; }
  const ok = !!tok && safeEq(tok, E.DFIP_ADMIN_KEY);
  if (!ok && limited('admfail:' + ip, 10, 900e3)) { req._lim = true; return false; }
  return ok;
}
async function listApps() {
  const keys = (await store.list(BUCKET, 'applications/')).filter((k) => k.endsWith('/record.json'));
  const out = [];
  for (const k of keys) { const r = await getJSON(k); out.push({ id: r.id, createdAt: r.createdAt, status: r.status, name: r.credentials.name, agency: r.credentials.agency, classification: r.credentials.classification, jurisdiction: r.credentials.jurisdiction, didit: r.didit ? r.didit.status : null, by: r.decision ? r.decision.by : null }); }
  return out.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
}
async function streamDoc(res, rec, n) {
  const d = rec.docs[n]; if (!d) return send(res, 404, { error: 'not found' });
  const b = open(await store.get(BUCKET, d.key), d.key);
  if (sha(b) !== d.sha256) return send(res, 500, { error: 'integrity check failed' });
  res.writeHead(200, { 'content-type': d.type, 'content-length': b.length, 'cache-control': 'no-store', 'content-disposition': `inline; filename="${d.filename.replace(/[^\w.\- ]/g, '_')}"`, 'x-content-type-options': 'nosniff' });
  res.end(b);
}
function publicRecord(r) { const x = JSON.parse(JSON.stringify(r)); x.docs = x.docs.map((d, i) => ({ n: i, label: d.label, filename: d.filename, type: d.type, size: d.size, sha256: d.sha256 })); return x; }

async function admin(req, res, parts) {
  if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' });
  if (req.method === 'GET' && parts.length === 1) return send(res, 200, await listApps());
  const id = parts[1]; if (!/^\d{8}-[0-9a-f]{12}$/.test(id || '')) return send(res, 404, { error: 'not found' });
  const k = `applications/${id}/record.json`; const rec = await getJSON(k); if (!rec) return send(res, 404, { error: 'not found' });
  if (req.method === 'GET' && parts.length === 2) { await audit(id, 'admin', 'viewed_record', '', req); return send(res, 200, { record: publicRecord(rec), audit: await auditList(id) }); }
  if (req.method === 'GET' && parts[2] === 'docs') { await audit(id, 'admin', 'opened_document', rec.docs[+parts[3]] ? rec.docs[+parts[3]].label : '', req); return streamDoc(res, rec, +parts[3]); }
  if (req.method === 'GET' && parts[2] === 'signature') { const b = open(await store.get(BUCKET, rec.agreement.signatureKey), rec.agreement.signatureKey); await audit(id, 'admin', 'opened_signature', '', req); res.writeHead(200, { 'content-type': 'image/png', 'cache-control': 'no-store' }); return res.end(b); }
  if (req.method === 'POST' && parts[2] === 'decision') {
    const b = JSON.parse((await readBody(req, 20000)).toString() || '{}');
    if (!['approved', 'rejected'].includes(b.decision)) return send(res, 400, { error: 'decision must be approved or rejected' });
    rec.decision = { decision: b.decision, by: 'admin', note: clean(b.note, 1000), at: new Date().toISOString() }; rec.status = b.decision;
    await putJSON(k, rec); await audit(id, 'admin', 'decision_' + b.decision, rec.decision.note, req); return send(res, 200, { ok: true });
  }
  if (req.method === 'POST' && parts[2] === 'recheck') {
    if (rec.decision && rec.decision.by === 'automatic') { rec.decision = null; await putJSON(k, rec); }
    await audit(id, 'admin', 'automatic_check_rerun', '', req); await autoVerify(id, null); return send(res, 200, { ok: true });
  }
  if (req.method === 'POST' && parts[2] === 'setup-link') {
    if (rec.status !== 'approved') return send(res, 400, { error: 'Only approved applicants can get a setup link' });
    return send(res, 200, await inv.adminSetupLink(id, req));
  }
  if (req.method === 'POST' && parts[2] === 'grants') {
    const b = JSON.parse((await readBody(req, 20000)).toString() || '{}');
    const role = b.role === 'member_attorney' ? 'member_attorney' : b.role === 'company_attorney' ? 'company_attorney' : '';
    const grantee = clean(b.grantee, 120), reason = clean(b.reason, 500), hours = Math.max(1, Math.min(720, +b.hours || 72));
    if (!role || !grantee || !reason) return send(res, 400, { error: 'grantee, role and reason are required' });
    const token = rid(32); const expiresAt = new Date(Date.now() + hours * 3600e3).toISOString();
    await putJSON(`grants/${sha(token)}.json`, { appId: id, grantee, email: clean(b.email, 200), role, reason, expiresAt, createdAt: new Date().toISOString(), revoked: false });
    await audit(id, 'admin', 'attorney_access_granted', `${grantee} (${role}) until ${expiresAt}: ${reason}`, req);
    return send(res, 200, { url: `${PUBLIC_URL}/review#${token}`, expiresAt });
  }
  send(res, 404, { error: 'not found' });
}

async function grant(req, res, parts) {
  const ip = clientIp(req); if (limited('grant:' + ip, 120, 900e3)) return send(res, 429, { error: 'Too many requests' });
  const token = parts[1] || ''; if (!/^[0-9a-f]{64}$/.test(token)) return send(res, 404, { error: 'This access link is not valid.' });
  const g = await getJSON(`grants/${sha(token)}.json`);
  if (!g || g.revoked || Date.parse(g.expiresAt) < Date.now()) return send(res, 403, { error: 'This access link has expired or is not valid.' });
  const rec = await getJSON(`applications/${g.appId}/record.json`); if (!rec) return send(res, 404, { error: 'not found' });
  const who = `${g.grantee} (${g.role})`;
  if (parts.length === 2) { await audit(g.appId, who, 'attorney_viewed_record', '', req);
    return send(res, 200, { grant: { grantee: g.grantee, role: g.role, reason: g.reason, expiresAt: g.expiresAt }, record: publicRecord(rec), audit: await auditList(g.appId) }); }
  if (parts[2] === 'docs') { await audit(g.appId, who, 'attorney_opened_document', rec.docs[+parts[3]] ? rec.docs[+parts[3]].label : '', req); return streamDoc(res, rec, +parts[3]); }
  if (parts[2] === 'signature') { const b = open(await store.get(BUCKET, rec.agreement.signatureKey), rec.agreement.signatureKey); await audit(g.appId, who, 'attorney_opened_signature', '', req); res.writeHead(200, { 'content-type': 'image/png', 'cache-control': 'no-store' }); return res.end(b); }
  send(res, 404, { error: 'not found' });
}

const inv = makeInvestigators({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, readBody, audit, clientIp, limited, PORTAL });

const caseExt = {};
const cases = makeCases({ E, putJSON, getJSON, store, BUCKET, seal, open, sha, rid, clean, send, readBody, parseMultipart, sniff, audit, inv, PORTAL, ext: caseExt });
const ai = require('./ai')(E);
const afia = require('./afia')({ E, putJSON, getJSON, clean, send, readBody, audit, PORTAL, ai, cases, limited });
const cctv = require('./cctv')({ putJSON, getJSON, store, BUCKET, seal, open, sha, rid, clean, send, readBody, audit, PORTAL, ai, cases, afia });
const reports = require('./reports')({ putJSON, getJSON, sha, clean, send, readBody, audit, auditList, PORTAL, ai, cases, afia, cctv });
const appeals = require('./appeals')({ putJSON, getJSON, store, BUCKET, rid, clean, send, readBody, audit, PORTAL, inv, bridge: cases.bridge });
const testmode = require('./testmode')({ E, store, BUCKET, seal, open, sha, rid, clean, send, readBody, parseMultipart, sniff, clientIp, limited, PORTAL });
const invites = require('./invites')({ E, putJSON, getJSON, store, BUCKET, sha, rid, clean, send, readBody, clientIp, limited });
const referrals = require('./referrals')({ E, putJSON, getJSON, store, BUCKET, sha, clean, send, readBody, clientIp, limited, qrSvg: invites.qrSvg });

async function adminInvestigators(req, res) {
  if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' });
  if (req.method === 'GET') return send(res, 200, await inv.listAccounts());
  if (req.method === 'POST') { let b; try { b = JSON.parse((await readBody(req, 20000)).toString() || '{}'); } catch (e) { b = {}; } const r = await inv.adminAction(req, b); return send(res, r.status, r.body); }
  send(res, 404, { error: 'not found' });
}

function cors(req) {
  return req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, vary: 'Origin' } : {};
}
const SEC = { 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()' };
const PAGE_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; frame-src blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
  const url = new URL(req.url, 'http://x'); const parts = url.pathname.split('/').filter(Boolean);
  try {
    if (req.method === 'OPTIONS' && url.pathname === '/api/applications') {
      if (req.headers.origin !== PORTAL) { res.writeHead(403); return res.end(); }
      res.writeHead(204, { 'access-control-allow-origin': PORTAL, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600', vary: 'Origin' }); return res.end();
    }
    if (url.pathname === '/api/health') return send(res, 200, { ok: true });
    if (parts[0] === 'api' && parts[1] === 'invite') return await invites.route(req, res, parts.slice(2));
    if (parts[0] === 'api' && parts[1] === 'waitlist') return await invites.waitlist.route(req, res, parts.slice(2));
    if (parts[0] === 'api' && parts[1] === 'attorney') return await invites.attorneys.route(req, res, parts.slice(2));
    if (parts[0] === 'api' && parts[1] === 'nonprofit') return await invites.nonprofits.route(req, res, parts.slice(2));
    if (parts[0] === 'internal' && parts[1] === 'link') return await invites.links.internal(req, res, parts.slice(2));
    if (parts[0] === 'internal' && parts[1] === 'activity') return await invites.internal(req, res, parts.slice(2));
    if (parts[0] === 'api' && parts[1] === 'ref') return await referrals.route(req, res, parts.slice(2));
    if (req.method === 'POST' && url.pathname === '/api/applications') return await submit(req, res);
    if (req.method === 'POST' && url.pathname === '/api/didit/webhook') return await diditWebhook(req, res);
    if (parts[0] === 'api' && parts[1] === 'inv' && req.method !== 'OPTIONS' && (testmode.owns(req) || testmode.isTestEnter(parts.slice(2)))) {
      if (limited('test:' + clientIp(req), 3000, 900e3)) return send(res, 429, { error: 'Too many requests' });
      return await testmode.route(req, res, parts.slice(2));
    }
    if (parts[0] === 'api' && parts[1] === 'inv' && parts[2] === 'appeals' && req.method !== 'OPTIONS') {
      if (req.method === 'POST' && req.headers.origin !== PORTAL) return send(res, 403, { error: 'forbidden' });
      if (limited('appeals:' + clientIp(req), 600, 900e3)) return send(res, 429, { error: 'Too many requests' });
      const s = await inv.session(req); if (!s) return send(res, 401, { error: 'Signed out' }, req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {});
      if (!inv.agreed(s.acct)) return send(res, 403, { error: 'Please sign the Investigator Confidentiality and Unauthorized Media Disclosure Acknowledgment first.', code: 'AGREEMENT_REQUIRED' }, req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {});
      return await appeals.route(req, res, parts.slice(2), s);
    }
    if (parts[0] === 'api' && parts[1] === 'inv' && (parts[2] === 'cases' || parts[2] === 'index') && req.method !== 'OPTIONS') {
      if (req.method === 'POST' && req.headers.origin !== PORTAL) return send(res, 403, { error: 'forbidden' });
      if (limited('cases:' + clientIp(req), 3000, 900e3)) return send(res, 429, { error: 'Too many requests' });
      { const s0 = await inv.session(req); if (s0 && !inv.agreed(s0.acct)) return send(res, 403, { error: 'Please sign the Investigator Confidentiality and Unauthorized Media Disclosure Acknowledgment first.', code: 'AGREEMENT_REQUIRED' }, req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}); }
      return await cases.route(req, res, parts.slice(2));
    }
    if (parts[0] === 'api' && parts[1] === 'inv') return await inv.route(req, res, parts.slice(2));
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'cases') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await cases.admin(req, res, parts.slice(3)); }
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'investigators' && parts.length === 3) return await adminInvestigators(req, res);
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'test-mode' && req.method === 'POST') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await testmode.admin(req, res); }
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'referrals') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await referrals.admin(req, res, parts.slice(3)); }
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'nonprofits') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await invites.nonprofits.admin(req, res, parts.slice(3)); }
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'attorneys') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await invites.attorneys.admin(req, res, parts.slice(3)); }
    if (parts[0] === 'api' && parts[1] === 'admin' && parts[2] === 'invites') { if (!isAdmin(req)) return send(res, req._lim ? 429 : 401, { error: req._lim ? 'too many tries' : 'unauthorized' }); return await invites.admin(req, res, parts.slice(3)); }
    if (parts[0] === 'api' && parts[1] === 'admin') return await admin(req, res, parts.slice(2).length ? ['x'].concat(parts.slice(3)) : ['x']);
    if (parts[0] === 'api' && parts[1] === 'grant') return await grant(req, res, ['x'].concat(parts.slice(2)));
    if (req.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/review')) {
      const b = fs.readFileSync(path.join(__dirname, url.pathname.slice(1) + '.html'));
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': PAGE_CSP }); return res.end(b);
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(new Date().toISOString(), req.method, url.pathname, e.message);
    if (!res.headersSent) send(res, e.code === 413 ? 413 : 500, { error: e.code === 413 ? 'Upload too large' : 'Server error' }, cors(req));
  }
});
server.requestTimeout = 20 * 60 * 1000; // large CCTV footage uploads
server.headersTimeout = 60000;
store.ensureBucket(BUCKET).then(() => server.listen(PORT, '127.0.0.1', () => console.log('DFIP verification server on 127.0.0.1:' + PORT)))
  .catch((e) => { console.error('Storage not reachable:', e.message); process.exit(1); });

Object.assign(caseExt, { afia, cctv, reports });
