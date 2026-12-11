'use strict';
// Minimal S3 client (AWS Signature V4, path-style) for the self-hosted MinIO server.
// No outside packages, so the verification server has nothing extra to install.
const crypto = require('crypto');
const http = require('http');
const https = require('https');

const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hmac = (k, s) => crypto.createHmac('sha256', k).update(s).digest();
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());

function sign({ method, host, path, query = {}, headers = {}, payloadHash, accessKey, secretKey, region = 'us-east-1', service = 's3', now = new Date() }) {
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const day = amzDate.slice(0, 8);
  const h = Object.assign({}, headers, { host, 'x-amz-date': amzDate, 'x-amz-content-sha256': payloadHash });
  const names = Object.keys(h).map((k) => k.toLowerCase()).sort();
  const lower = {}; for (const k of Object.keys(h)) lower[k.toLowerCase()] = String(h[k]).trim().replace(/\s+/g, ' ');
  const canonHeaders = names.map((n) => n + ':' + lower[n] + '\n').join('');
  const signed = names.join(';');
  const canonQuery = Object.keys(query).sort().map((k) => enc(k) + '=' + enc(query[k])).join('&');
  const canonPath = path.split('/').map(enc).join('/');
  const canonReq = [method, canonPath, canonQuery, canonHeaders, signed, payloadHash].join('\n');
  const scope = `${day}/${region}/${service}/aws4_request`;
  const sts = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonReq)].join('\n');
  const kSign = hmac(hmac(hmac(hmac('AWS4' + secretKey, day), region), service), 'aws4_request');
  const signature = crypto.createHmac('sha256', kSign).update(sts).digest('hex');
  h.authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signed}, Signature=${signature}`;
  return { headers: h, signature, canonQuery, canonPath };
}

function makeClient({ endpoint, accessKey, secretKey, region = 'us-east-1' }) {
  const u = new URL(endpoint);
  const lib = u.protocol === 'https:' ? https : http;
  function request(method, bucket, key, { body = Buffer.alloc(0), query = {}, headers = {} } = {}) {
    const path = '/' + bucket + (key ? '/' + key : '');
    const s = sign({ method, host: u.host, path, query, headers, payloadHash: sha256hex(body), accessKey, secretKey, region });
    return new Promise((resolve, reject) => {
      const req = lib.request({ method, hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: s.canonPath + (s.canonQuery ? '?' + s.canonQuery : ''), headers: Object.assign(s.headers, { 'content-length': body.length }) }, (res) => {
        const chunks = []; res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
      });
      req.on('error', reject); req.setTimeout(30000, () => req.destroy(new Error('storage timeout')));
      req.end(body);
    });
  }
  return {
    async ensureBucket(bucket) {
      const r = await request('HEAD', bucket, '');
      if (r.status === 200) return;
      const c = await request('PUT', bucket, '');
      if (c.status !== 200 && c.status !== 409) throw new Error('bucket create failed ' + c.status + ' ' + c.body.toString().slice(0, 200));
    },
    async put(bucket, key, body) {
      const r = await request('PUT', bucket, key, { body, headers: { 'content-type': 'application/octet-stream' } });
      if (r.status !== 200) throw new Error('put failed ' + r.status + ' ' + r.body.toString().slice(0, 200));
    },
    async get(bucket, key) {
      const r = await request('GET', bucket, key);
      if (r.status === 404) return null;
      if (r.status !== 200) throw new Error('get failed ' + r.status);
      return r.body;
    },
    async list(bucket, prefix) {
      const out = []; let token = '';
      for (;;) {
        const q = { 'list-type': '2', prefix }; if (token) q['continuation-token'] = token;
        const r = await request('GET', bucket, '', { query: q });
        if (r.status !== 200) throw new Error('list failed ' + r.status);
        const x = r.body.toString();
        for (const m of x.matchAll(/<Key>([^<]+)<\/Key>/g)) out.push(m[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'"));
        const t = x.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/);
        if (!t) break; token = t[1];
      }
      return out;
    },
  };
}

module.exports = { makeClient, sign, sha256hex };
