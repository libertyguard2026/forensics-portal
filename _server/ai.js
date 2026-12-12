'use strict';
/*
  Gemini helpers for AFIA (no extra packages).
  - json(): asks for a JSON answer and parses it.
  - uploadVideo(): sends a video to the Gemini Files API so the model can watch it, then waits until it is ready.
    The uploaded copy is deleted again straight after the analysis (deleteFile).
*/
module.exports = function makeAI(E) {
  const BASE = (E.GEMINI_BASE || 'https://generativelanguage.googleapis.com').replace(/\/$/, '');
  const MODEL = () => E.GEMINI_MODEL || 'gemini-3.5-flash';
  const H = () => ({ 'x-goog-api-key': E.GEMINI_API_KEY, 'content-type': 'application/json' });
  const configured = () => !!E.GEMINI_API_KEY;

  async function json(parts, { temperature = 0.1, system } = {}) {
    if (!configured()) throw new Error('AI is not configured (no GEMINI_API_KEY).');
    const body = { contents: [{ role: 'user', parts }], generationConfig: { responseMimeType: 'application/json', temperature } };
    if (system) body.systemInstruction = { parts: [{ text: system }] };
    const r = await fetch(`${BASE}/v1beta/models/${encodeURIComponent(MODEL())}:generateContent`, { method: 'POST', headers: H(), body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error('AI request failed: ' + ((j.error && j.error.message) || r.status));
    const txt = ((((j.candidates || [])[0] || {}).content || {}).parts || []).map((x) => x.text || '').join('');
    try { return JSON.parse(txt); } catch (e) {
      const m = /\{[\s\S]*\}/.exec(txt); if (m) { try { return JSON.parse(m[0]); } catch (e2) { /* fall through */ } }
      throw new Error('AI returned an unreadable answer.');
    }
  }

  async function uploadVideo(buf, mime, name) {
    if (!configured()) throw new Error('AI is not configured (no GEMINI_API_KEY).');
    const start = await fetch(`${BASE}/upload/v1beta/files`, { method: 'POST', headers: { 'x-goog-api-key': E.GEMINI_API_KEY, 'content-type': 'application/json',
      'x-goog-upload-protocol': 'resumable', 'x-goog-upload-command': 'start', 'x-goog-upload-header-content-length': String(buf.length), 'x-goog-upload-header-content-type': mime },
      body: JSON.stringify({ file: { display_name: name } }) });
    const url = start.headers.get('x-goog-upload-url'); if (!start.ok || !url) throw new Error('AI video upload could not start (' + start.status + ').');
    const up = await fetch(url, { method: 'POST', headers: { 'content-length': String(buf.length), 'x-goog-upload-offset': '0', 'x-goog-upload-command': 'upload, finalize' }, body: buf });
    const j = await up.json().catch(() => ({})); const f = j.file || {}; if (!up.ok || !f.name) throw new Error('AI video upload failed (' + up.status + ').');
    for (let i = 0; i < 90 && f.state !== 'ACTIVE'; i++) {
      if (f.state === 'FAILED') throw new Error('AI could not process the video.');
      await new Promise((r) => setTimeout(r, 2000));
      const g = await fetch(`${BASE}/v1beta/${f.name}`, { headers: H() }); const gj = await g.json().catch(() => ({})); Object.assign(f, gj);
    }
    if (f.state !== 'ACTIVE') throw new Error('AI video processing timed out.');
    return { name: f.name, uri: f.uri, mime };
  }
  async function deleteFile(name) { try { await fetch(`${BASE}/v1beta/${name}`, { method: 'DELETE', headers: H() }); } catch (e) { /* best effort */ } }

  return { json, uploadVideo, deleteFile, configured, model: MODEL };
};
