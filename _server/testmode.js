'use strict';
// DFIP test mode: a completely separate copy of the investigator workspace with sample data only.
// - Opened by the owner from the admin page (admin key) with a one-time link.
// - Everything is stored under "test/<world>/" and never mixed with real cases, real audit logs or real investigators.
// - Evidence comes from a built-in stand-in for the app (127.0.0.1 only) serving a synthetic sample recording.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

module.exports = function makeTestMode(d) {
  const { E, store, BUCKET, seal, open, sha, rid, clean, send, readBody, parseMultipart, sniff, clientIp, limited, PORTAL } = d;
  const IDLE_MS = 30 * 60e3, MAX_MS = 8 * 3600e3, PORT = +(E.TEST_BRIDGE_PORT || 4199);
  const VIDEO = path.join(__dirname, 'testmode', 'sample.mp4');
  const BRIDGE_KEY = crypto.randomBytes(24).toString('hex');
  const ACCT = { email: 'test.investigator@libertyguardapp.com', name: 'Test Investigator', agency: 'Liberty Guard Test Agency', badge: 'TEST-0001',
    classification: 'Sworn law enforcement officer', jurisdiction: 'us', status: 'active', appId: 'test' };
  const sessions = new Map(), links = new Map();
  let world = null, built = null;

  // ---------- separate storage area ----------
  async function worldId() {
    if (world) return world;
    try { const b = await store.get(BUCKET, 'testmode/world.json'); world = b ? JSON.parse(open(b, 'testmode/world.json').toString()).id : null; } catch (e) { world = null; }
    if (!world) await newWorld();
    return world;
  }
  async function newWorld() {
    world = 'w' + Date.now().toString(36);
    await store.put(BUCKET, 'testmode/world.json', seal(Buffer.from(JSON.stringify({ id: world, at: new Date().toISOString() })), 'testmode/world.json'));
    built = null; sessions.clear();
  }
  function build() {
    if (built && built.world === world) return built;
    const pre = `test/${world}/`;
    const tstore = { ensureBucket: (b) => store.ensureBucket(b), put: (b, k, body) => store.put(b, pre + k, body), get: (b, k) => store.get(b, pre + k),
      list: async (b, p) => (await store.list(b, pre + p)).map((k) => k.slice(pre.length)) };
    const putJSON = (k, o) => tstore.put(BUCKET, k, seal(Buffer.from(JSON.stringify(o)), k));
    const getJSON = async (k) => { const b = await tstore.get(BUCKET, k); return b ? JSON.parse(open(b, k).toString()) : null; };
    const audit = async (appId, actor, action, detail, req) => { const at = new Date().toISOString();
      await putJSON(`audit/${appId}/${at.replace(/[:.]/g, '-')}-${rid(4)}.json`, { at, actor, action, detail: detail || '', ip: req ? clientIp(req) : '' }); };
    const auditList = async (appId) => { const keys = await tstore.list(BUCKET, `audit/${appId}/`); const o = []; for (const k of keys) { try { o.push(await getJSON(k)); } catch (e) { /* skip */ } } return o.sort((a, b) => (a.at < b.at ? -1 : 1)); };
    const TE = Object.assign({}, E, { APP_BRIDGE_URL: `http://127.0.0.1:${PORT}`, DFIP_BRIDGE_KEY: BRIDGE_KEY });
    const inv = { session: (req) => session(req) };
    const ext = {};
    const cases = require('./cases')({ E: TE, putJSON, getJSON, store: tstore, BUCKET, seal, open, sha, rid, clean, send, readBody, parseMultipart, sniff, audit, inv, PORTAL, ext });
    const ai = require('./ai')(TE);
    const afia = require('./afia')({ E: TE, putJSON, getJSON, clean, send, readBody, audit, PORTAL, ai, cases, limited });
    const cctv = require('./cctv')({ putJSON, getJSON, store: tstore, BUCKET, seal, open, sha, rid, clean, send, readBody, audit, PORTAL, ai, cases, afia });
    const reports = require('./reports')({ putJSON, getJSON, sha, clean, send, readBody, audit, auditList, PORTAL, ai, cases, afia, cctv });
    Object.assign(ext, { afia, cctv, reports });
    const appeals = require('./appeals')({ putJSON, getJSON, store: tstore, BUCKET, rid, clean, send, readBody, audit, PORTAL, inv, bridge: cases.bridge });
    built = { world, cases, appeals, putJSON, getJSON };
    return built;
  }

  // ---------- sessions (own map, own cookie value) ----------
  const cookieOf = (req) => { const m = /(?:^|;\s*)dfip_s=([0-9a-f]{64})/.exec(req.headers.cookie || ''); return m ? m[1] : ''; };
  const setCookie = (v, age) => ({ 'set-cookie': `dfip_s=${v}; Path=/api/inv; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}` });
  function session(req) {
    const sid = cookieOf(req); const s = sid && sessions.get(sid); if (!s) return null;
    const now = Date.now(); if (now - s.seen > IDLE_MS || now - s.created > MAX_MS || s.world !== world) { sessions.delete(sid); return null; }
    s.seen = now; return Object.assign({ sid, acct: ACCT, test: true }, s);
  }
  const owns = (req) => { const sid = cookieOf(req); return !!(sid && sessions.has(sid)); };
  function out(req, res, status, body, extra) {
    send(res, status, body, Object.assign(req.headers.origin === PORTAL ? { 'access-control-allow-origin': PORTAL, 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}, extra || {}));
  }

  // ---------- sample data ----------
  const DAY = (n, h) => { const t = new Date(Date.now() - n * 864e5); t.setUTCHours(h, 0, 0, 0); return t.toISOString(); };
  const CENTER = { lat: 35.0844, lon: -106.6504 }; // sample location (Albuquerque, New Mexico)
  const SAMPLES = [
    ['LG-7E57AA000001', 5, 21, 'Homicide', true, 'A man is shot outside a shop and falls; a silver car drives away. | Sound: Gunshot'],
    ['LG-7E57AA000002', 5, 21, 'Homicide', true, 'Second angle: a silver car stops, two men argue, a bang is heard, the car leaves.'],
    ['LG-7E57AA000003', 1, 14, 'Traffic', false, 'A silver car hits a cyclist at the crossing and drives off. | Sound: Bang'],
    ['LG-7E57AA000004', 2, 8, 'Police interaction', false, 'An officer speaks with a man at a traffic stop.'],
    ['LG-7E57AA000005', 4, 19, 'Disturbance', false, 'A crowd shouts outside a bar; bottles are thrown.'],
    ['LG-7E57AA000006', 6, 11, 'Robbery', false, 'Two men force a woman to hand over her phone.'],
    ['LG-7E57AA000007', 7, 23, 'Assault', true, 'A man strikes another man; a child is crying nearby.'],
    ['LG-7E57AA000008', 10, 9, 'Theft', false, 'A person takes a bag from a market stall and walks away.'],
    ['LG-7E57AA000009', 3, 12, 'Shooting or weapon', false, 'A man shows a knife during an argument; no one is hurt.']
  ];
  const byRef = (ref) => SAMPLES.find((x) => x[0] === ref);
  function evidence(ref) {
    const x = byRef(ref); if (!x) return null; const start = DAY(x[1], x[2]); const t0 = Date.parse(start);
    const at = (s) => new Date(t0 + s * 1000).toISOString();
    return {
      ref, kind: 'bystander', recordingMode: 'bystander', startDate: start, durationSeconds: 40, locationName: 'Sample City (test data)',
      gpsPath: [0, 10, 20, 30, 40].map((s, i) => ({ latitude: CENTER.lat + i * 0.000004, longitude: CENTER.lon + i * 0.000003, timestamp: at(s), accuracyMeters: 5, headingDegrees: 20 })),
      reconstructionLog: { compass: 'recorded', startedAt: start, samples: Array.from({ length: 40 }, (_, i) => ({ at: at(i), lat: CENTER.lat, lon: CENTER.lon, acc: 4, cameraHeading: 20, headingAccuracy: 10, cameraPitch: 2, headingSource: 'absolute-orientation' })) },
      transcript: [{ startTime: '00:13', endTime: '00:16', voiceId: 'Voice 1', text: 'Hey! What are you doing?' }, { startTime: '00:24', endTime: '00:26', voiceId: 'Voice 2', text: 'Back off.' }],
      soundEvents: [{ time: '00:28', type: 'impact', label: x[3] === 'Homicide' || x[3] === 'Shooting or weapon' ? 'Gunshot' : 'Bang' }],
      observations: [{ timestamp: '00:12', label: 'Vehicle', detail: 'A silver car stops beside the pavement.', confidence: 90 }, { timestamp: '00:28', label: 'Incident', detail: x[5].split(' | ')[0], confidence: 75 }],
      timeline: [], sha256: null, hasVideo: true, videoParts: 1,
      cctv: { queriedAt: start, radiusMeters: 150, center: { latitude: CENTER.lat, longitude: CENTER.lon }, cameras: [
        { id: 't1', latitude: CENTER.lat + 0.0002, longitude: CENTER.lon - 0.0001, distanceMeters: 24, directionFromIncident: 'north-west', kind: 'surveillance', access: 'Private', operator: 'Corner shop (sample)', name: 'Corner shop camera', mount: 'wall', facing: 'south-east', facingDegrees: 135, cameraType: 'fixed', facesIncident: true, osmUrl: '' },
        { id: 't2', latitude: CENTER.lat - 0.0003, longitude: CENTER.lon + 0.0004, distanceMeters: 48, directionFromIncident: 'south-east', kind: 'traffic', access: 'Public', operator: 'City traffic (sample)', name: 'Traffic camera', mount: 'pole', facing: 'north', facingDegrees: 0, cameraType: 'dome', facesIncident: false, osmUrl: '' }] }
    };
  }
  function indexList(q) {
    const from = String(q.get('from') || ''), to = String(q.get('to') || ''), a = String(q.get('area') || '').toLowerCase();
    return SAMPLES.map((x) => { const st = DAY(x[1], x[2]); return { ref: x[0], date: st.slice(0, 10), startHour: st, area: 'Downtown, Sample City', durationSeconds: 40, kind: 'bystander',
      levels: Array.from({ length: 24 }, (_, i) => (i === 16 ? 98 : Math.round(25 + 20 * Math.abs(Math.sin(i * 0.8 + x[1]))))), about: x[5] }; })
      .filter((x) => (!from || x.date >= from) && (!to || x.date <= to) && (!a || x.area.toLowerCase().includes(a)));
  }
  async function seed() {
    const B = build(); if (B.seeded) return;
    const keys = (await d.store.list(BUCKET, `test/${world}/cases/`)).filter((k) => k.endsWith('/record.json'));
    if (keys.length) { B.seeded = true; return; }
    for (const x of SAMPLES) await B.putJSON(`index/types2/${x[0]}.json`, { type: x[3], sensitive: x[4], at: new Date().toISOString(), model: 'sample' });
    const inv = { email: ACCT.email, name: ACCT.name, agency: ACCT.agency, badge: ACCT.badge, classification: ACCT.classification, jurisdiction: ACCT.jurisdiction, appId: 'test' };
    const mk = async (n, num, cls, basis, ref2, refs, startDays, lenDays, status, extra) => {
      const id = new Date(Date.now() - startDays * 864e5).toISOString().slice(0, 10).replace(/-/g, '') + '-7e57' + String(n).padStart(8, '0');
      const approvedAt = new Date(Date.now() - startDays * 864e5).toISOString(), expiresAt = new Date(Date.now() + (lenDays - startDays) * 864e5).toISOString();
      await B.putJSON(`cases/${id}/record.json`, Object.assign({ id, status, caseNumber: num, classification: cls, legalBasis: basis, issuingAuthority: 'Superior Court, Sample County',
        authorizationRef: ref2, issuedOn: approvedAt.slice(0, 10), purpose: 'Sample investigation (test data).', relevance: 'Sample.', area: 'Downtown, Sample City', accessDays: lenDays,
        scope: ['Original video recording', 'Original audio recording', 'Recording metadata', 'Incident timestamps', 'Geographical information', 'Existing transcripts'],
        tools: ['Interactive forensic video player', 'Automated transcription', 'Forensic report generation'], nondisclosureClaimed: false, declarationsAccepted: 9, signatureName: ACCT.name,
        createdAt: new Date(Date.parse(approvedAt) - 3600e3).toISOString(), investigator: inv, evidence: { mode: 'bystander', refs }, test: true },
        status === 'approved' || status === 'expired' ? { access: { refs, approvedAt, expiresAt } } : {}, extra || {}));
    };
    await mk(1, 'TEST-2026-0220', 'Homicide', 'Judicial warrant', 'W-5602', ['LG-7E57AA000001', 'LG-7E57AA000002'], 4, 45, 'approved');
    await mk(2, 'TEST-2026-0211', 'Hit and run', 'Court order', 'CO-5530', ['LG-7E57AA000003'], 10, 30, 'approved');
    await mk(3, 'TEST-2026-0205', 'Armed robbery', 'Court order', 'CO-5547', ['LG-7E57AA000006'], 7, 30, 'approved');
    await mk(4, 'TEST-2026-0187', 'Disturbance in a bar', 'Subpoena or production order', 'S-4410', ['LG-7E57AA000005'], 22, 25, 'approved');
    await mk(5, 'TEST-2026-0162', 'Shoplifting', 'Court order', 'CO-5102', ['LG-7E57AA000008'], 60, 30, 'expired');
    await mk(6, 'TEST-2026-0231', 'Knife threat', 'Judicial warrant', 'W-5640', ['LG-7E57AA000009'], 0, 30, 'needs_review', { reasons: ['Sample: waiting for a Liberty Guard reviewer.'] });
    B.seeded = true;
  }

  // ---------- built-in stand-in for the app (127.0.0.1 only) ----------
  const bridge = http.createServer(async (q, s) => {
    if (q.headers['x-dfip-bridge-key'] !== BRIDGE_KEY) { s.writeHead(401); return s.end(); }
    const u = new URL(q.url, 'http://x'); const j = (code, o) => { s.writeHead(code, { 'content-type': 'application/json' }); s.end(JSON.stringify(o)); };
    if (u.pathname === '/index') return j(200, { results: indexList(u.searchParams) });
    if (u.pathname === '/lookup') return j(200, { found: false, results: [] });
    if (u.pathname === '/notify') return j(200, { ok: true });
    if (u.pathname === '/appeals' && q.method === 'POST') return j(200, { ok: true, notified: 180 + Math.floor(Math.random() * 300) });
    const ap = /^\/appeals\/([\w-]+)\/(responses|close)$/.exec(u.pathname);
    if (ap && ap[2] === 'close') return j(200, { ok: true });
    if (ap) { const n = (parseInt(ap[1].slice(-2), 16) % 3) + 2, t = Date.now();
      return j(200, { responses: Array.from({ length: n }, (_, i) => ({ id: 'r' + ap[1].slice(-4) + i, ref: 'LG-7E57BB00000' + (i + 1), recordedAt: new Date(t - (i + 1) * 864e5).toISOString(), area: 'Sample City', sharedAt: new Date(t - i * 3600e3).toISOString() })) }); }
    const m = /^\/evidence\/(LG-[0-9A-F]{12})(\/video|\/verify)?$/.exec(u.pathname); if (!m || !byRef(m[1])) return j(404, { error: 'not found' });
    if (!m[2]) return j(200, evidence(m[1]));
    if (m[2] === '/verify') { const h = sha(fs.readFileSync(VIDEO)); return j(200, { ref: m[1], at: new Date().toISOString(), outcome: 'verified', files: [{ filename: 'sample.mp4', storedFingerprint: h, computedFingerprint: h, match: true }] }); }
    const size = fs.statSync(VIDEO).size; const r = /^bytes=(\d*)-(\d*)$/.exec(String(q.headers.range || '')); let a = 0, b = size - 1;
    if (r) { if (r[1] === '') a = Math.max(0, size - (+r[2] || 0)); else { a = +r[1]; if (r[2] !== '') b = Math.min(size - 1, +r[2]); } }
    if (a > b || a >= size) { s.writeHead(416, { 'content-range': `bytes */${size}` }); return s.end(); }
    s.writeHead(r ? 206 : 200, Object.assign({ 'content-type': 'video/mp4', 'accept-ranges': 'bytes', 'content-length': String(b - a + 1), 'x-dfip-parts': '1' }, r ? { 'content-range': `bytes ${a}-${b}/${size}` } : {}));
    fs.createReadStream(VIDEO, { start: a, end: b }).pipe(s);
  });
  bridge.listen(PORT, '127.0.0.1');

  // ---------- admin: one-time link, reset ----------
  async function admin(req, res) {
    let b; try { b = JSON.parse((await readBody(req, 5000)).toString() || '{}'); } catch (e) { b = {}; }
    if (b.action === 'reset') { await newWorld(); return send(res, 200, { ok: true }); }
    await worldId();
    const t = rid(32); links.set(sha(t), Date.now() + 60 * 60e3);
    return send(res, 200, { url: `${PORTAL}/#test=${t}`, expiresInMinutes: 10 });
  }

  // ---------- investigator routes inside test mode ----------
  async function route(req, res, parts) {
    if (req.method === 'POST' && parts[0] === 'test' && parts[1] === 'enter') {
      if (req.headers.origin !== PORTAL) return out(req, res, 403, { error: 'forbidden' });
      if (limited('testenter:' + clientIp(req), 20, 900e3)) return out(req, res, 429, { error: 'Too many requests' });
      let b; try { b = JSON.parse((await readBody(req, 2000)).toString() || '{}'); } catch (e) { b = {}; }
      const k = sha(String(b.token || '')); const exp = links.get(k); links.delete(k);
      if (!exp || exp < Date.now()) return out(req, res, 403, { error: 'This test link has expired or was already used. Please make a new one.' });
      await worldId(); build(); await seed();
      const sid = rid(32); sessions.set(sid, { email: ACCT.email, appId: 'test', created: Date.now(), seen: Date.now(), world });
      return out(req, res, 200, { ok: true }, setCookie(sid, MAX_MS / 1000));
    }
    const s = session(req); if (!s) return out(req, res, 401, { error: 'Signed out' });
    if (parts[0] === 'me') return out(req, res, 200, { name: ACCT.name, agency: ACCT.agency, badge: ACCT.badge, classification: ACCT.classification, jurisdiction: ACCT.jurisdiction, test: true,
      expiresAt: new Date(Math.min(s.created + MAX_MS, s.seen + IDLE_MS)).toISOString(), idleMinutes: IDLE_MS / 60e3,
      agreementNeeded: !s.agreed, agreementVersion: 'iv-2026-12-16.2' });
    if (parts[0] === 'agreement' && req.method === 'POST') {
      // Test mode: the signature only lives in this test session (sample data, never stored).
      if (req.headers.origin !== PORTAL) return out(req, res, 403, { error: 'forbidden' });
      let b; try { b = JSON.parse((await readBody(req, 600 * 1024)).toString() || '{}'); } catch (e) { b = {}; }
      if (b.readToEnd !== true || b.confirmed !== true || !/^data:image\/png;base64,/.test(String(b.signaturePng || ''))) return out(req, res, 400, { error: 'Please read, tick the box and sign.' });
      const live = sessions.get(s.sid); if (live) live.agreed = true; return out(req, res, 200, { ok: true, acceptedAt: new Date().toISOString() });
    }
    if (parts[0] === 'logout') { sessions.delete(s.sid); return out(req, res, 200, { ok: true }, setCookie('', 0)); }
    if (parts[0] === 'appeals') { if (req.method === 'POST' && req.headers.origin !== PORTAL) return out(req, res, 403, { error: 'forbidden' }); return build().appeals.route(req, res, parts, s); }
    if (parts[0] === 'cases' || parts[0] === 'index' || parts[0] === 'reports') {
      if (req.method === 'POST' && req.headers.origin !== PORTAL) return out(req, res, 403, { error: 'forbidden' });
      return build().cases.route(req, res, parts);
    }
    return out(req, res, 404, { error: 'Not available in test mode.' });
  }
  return { owns, route, admin, isTestEnter: (parts) => parts[0] === 'test' && parts[1] === 'enter' };
};
