'use strict';
// Minimal SMTP sender (implicit TLS, AUTH LOGIN) for transactional emails such as invitation codes.
// Uses only Node's built-in tls module. Settings come from the server's .env file:
//   SMTP_HOST (e.g. smtppro.zoho.com), SMTP_PORT (465), SMTP_USER (support@libertyguardapp.com), SMTP_PASS (Zoho app password)
const tls = require('tls');
const fs = require('fs');
const crypto = require('crypto');

function encodeHeader(s) { return /^[\x20-\x7e]*$/.test(s) ? s : '=?UTF-8?B?' + Buffer.from(s).toString('base64') + '?='; }
function wrap64(s) { return Buffer.from(s).toString('base64').replace(/.{1,76}/g, '$&\r\n'); }

module.exports = function makeSmtp(E) {
  const host = E.SMTP_HOST || 'smtppro.zoho.com';
  const port = +E.SMTP_PORT || 465;
  const user = E.SMTP_USER || 'support@libertyguardapp.com';
  const ready = () => !!E.SMTP_PASS;

  function send({ to, subject, text, html, fromName }) {
    return new Promise((resolve, reject) => {
      const opts = { host, port, servername: host };
      if (E.SMTP_CA_FILE) opts.ca = fs.readFileSync(E.SMTP_CA_FILE);
      const sock = tls.connect(opts);
      sock.setTimeout(20000, () => { sock.destroy(); reject(new Error('SMTP timeout')); });
      let buf = '', step = 0, done = false;
      const boundary = 'lg' + crypto.randomBytes(12).toString('hex');
      const domain = user.split('@')[1] || 'localhost';
      const msg = [
        `From: ${encodeHeader(fromName || 'Liberty Guard Support')} <${user}>`,
        `To: <${to}>`,
        `Subject: ${encodeHeader(subject)}`,
        `Date: ${new Date().toUTCString()}`,
        `Message-ID: <${crypto.randomBytes(16).toString('hex')}@${domain}>`,
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`, 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', wrap64(text),
        `--${boundary}`, 'Content-Type: text/html; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', wrap64(html || text),
        `--${boundary}--`, '',
      ].join('\r\n').replace(/\r\n\./g, '\r\n..');
      const script = [
        [220, () => `EHLO ${domain}`],
        [250, () => 'AUTH LOGIN'],
        [334, () => Buffer.from(user).toString('base64')],
        [334, () => Buffer.from(E.SMTP_PASS || '').toString('base64')],
        [235, () => `MAIL FROM:<${user}>`],
        [250, () => `RCPT TO:<${to}>`],
        [250, () => 'DATA'],
        [354, () => msg + '\r\n.'],
        [250, () => 'QUIT'],
      ];
      const fail = (e) => { if (done) return; done = true; sock.destroy(); reject(e); };
      sock.on('error', fail);
      sock.on('data', (d) => {
        buf += d.toString('utf8');
        // wait for a complete reply (last line has "NNN " form)
        const lines = buf.split('\r\n'); if (lines[lines.length - 1] !== '') return;
        const last = lines[lines.length - 2] || ''; if (!/^\d{3} /.test(last)) return;
        buf = '';
        const code = +last.slice(0, 3);
        if (step >= script.length) { done = true; sock.end(); return resolve(); }
        const [want, next] = script[step];
        if (code !== want) return fail(new Error(`SMTP step ${step} expected ${want}, got: ${last.slice(0, 120)}`));
        step += 1; sock.write(next() + '\r\n');
        if (step === script.length) { done = true; setTimeout(() => sock.end(), 50); resolve(); }
      });
    });
  }
  return { send, ready, host };
};
