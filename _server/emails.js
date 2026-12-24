'use strict';
// Liberty Guard member emails sent for the app (approved by David, Dec 23 2026):
//  - unlock_code: the one-time code when Face ID fails (then the member types a secret phrase in the app)
//  - launch:      "Liberty Guard is live" to everyone on the Personal / Family waiting list (light email design)
// Store addresses: STORE_IOS / STORE_ANDROID in .env once the app is published (until then the buttons open the
// Liberty Guard portal page, which sends phones to the right store).
const SITE = 'https://libertyguardapp.com';
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function unlockCode(code, minutes) {
  const text = `Your Liberty Guard unlock code is ${code}. It expires in ${minutes} minutes. After entering it, the app will ask for one of your secret phrases. If you didn't try to unlock Liberty Guard, contact support@libertyguardapp.com right away.`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111">Your Liberty Guard unlock code is<div style="font-size:30px;letter-spacing:.3em;font-weight:bold;margin:14px 0">${esc(code)}</div>It expires in ${esc(minutes)} minutes. After entering it, the app will ask for one of your secret phrases.<p style="margin-top:16px">If you didn't try to unlock Liberty Guard, contact <a href="mailto:support@libertyguardapp.com" style="color:#5b3fd6">support@libertyguardapp.com</a> right away.</p><p style="margin-top:22px;color:#666;font-size:12px">Liberty Guard Support</p></div>`;
  return { subject: 'Your Liberty Guard unlock code', text, html };
}

function launch(r, E) {
  const kind = r.kind === 'family' ? 'family' : 'personal';
  const plan = kind === 'family' ? 'Family Subscription' : 'Personal Subscription';
  const ios = E.STORE_IOS || `${SITE}/open/${kind}/`;
  const android = E.STORE_ANDROID || `${SITE}/open/${kind}/`;
  const name = r.firstName ? `, ${esc(r.firstName)}` : '';
  const where = r.region ? ` IN ${esc(String(r.region).toUpperCase())}` : '';
  const step3 = r.idVerified
    ? [`Your ${plan} is ready`, "Your ID is already verified, so you're protected right away."]
    : ['Finish your ID check in the app', `Then your ${plan} is ready.`];
  const subject = 'Liberty Guard is live. Your account is ready.';
  const text = [
    `Liberty Guard is live${r.firstName ? ', ' + r.firstName : ''}.`,
    `Thank you for joining the waiting list early. Your Liberty Guard account is ready. Download the app and sign in with this email to get started.`,
    `App Store: ${ios}`,
    `Google Play: ${android}`,
    `1. Download Liberty Guard. 2. Sign in with ${r.email}. 3. ${step3[0]}. ${step3[1]}`,
    `You're receiving this because you joined the Liberty Guard waiting list.`,
    `Liberty Guard Support · support@libertyguardapp.com · libertyguardapp.com`
  ].join('\n\n');
  const btn = (href, small, big) => `<a href="${esc(href)}" style="display:block;text-decoration:none;border:1px solid #8b6cf0;border-radius:14px;padding:12px 16px;background:#f4f0ff;font-family:Arial,Helvetica,sans-serif;color:#4c2fbf"><span style="display:block;font-size:11px;color:#6e6a86">${small}</span><span style="display:block;font-size:17px">${big}</span></a>`;
  const step = (n, t, s) => `<tr><td width="40" valign="top" style="padding:0 0 14px"><div style="width:28px;height:28px;border-radius:50%;border:1px solid #8b6cf0;color:#4c2fbf;font-size:13px;line-height:28px;text-align:center;font-family:Arial,Helvetica,sans-serif">${n}</div></td><td style="padding:3px 0 14px;font-family:Arial,Helvetica,sans-serif;font-size:15px;color:#111;line-height:1.5">${t}<div style="font-size:13px;color:#6e6a86">${s}</div></td></tr>`;
  const html = `<!doctype html><html><body style="margin:0;padding:0;background:#ffffff">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#ffffff"><tr><td align="center" style="padding:20px 10px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:600px;max-width:100%;background:#f6f5fb;border-radius:18px"><tr><td align="center" style="padding:34px 16px 36px">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="width:560px;max-width:100%">
<tr><td align="center" style="padding-bottom:24px"><img src="${SITE}/email/cube-light.png" width="54" height="54" alt="Liberty Guard" style="display:block;margin:0 auto 12px;border:0"><div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;letter-spacing:.34em;color:#1a1a1a">LIBERTY GUARD</div></td></tr>
<tr><td style="background:#ffffff;border:1px solid #e6e3f3;border-radius:24px;padding:36px 32px 28px">
<div style="font-family:Arial,Helvetica,sans-serif;font-size:11px;letter-spacing:.24em;color:#16a34a;margin-bottom:12px">&#9679; NOW AVAILABLE${where}</div>
<div style="font-family:Arial,Helvetica,sans-serif;font-size:28px;line-height:1.25;color:#111;margin-bottom:14px">Liberty Guard is live${name}.</div>
<div style="font-family:Arial,Helvetica,sans-serif;font-size:15.5px;line-height:1.7;color:#4b4b55">Thank you for joining the waiting list early. Your Liberty Guard account is ready. Download the app and sign in with this email to get started.</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:24px"><tr><td width="50%" style="padding-right:6px">${btn(ios, 'Download on the', 'App Store')}</td><td width="50%" style="padding-left:6px">${btn(android, 'Get it on', 'Google Play')}</td></tr></table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:14px;border:1px solid #e6e3f3;border-radius:16px;background:#faf9ff"><tr><td width="96" style="padding:12px"><img src="${SITE}/email/qr-${kind}.png" width="76" height="76" alt="" style="display:block;border:0"></td><td style="padding:12px 14px 12px 0;font-family:Arial,Helvetica,sans-serif;font-size:13.5px;line-height:1.55;color:#4b4b55"><span style="color:#111">Reading this on a computer?</span><br>Scan this code with your phone to get the Liberty Guard app.</td></tr></table>
<div style="font-family:Arial,Helvetica,sans-serif;font-size:11px;letter-spacing:.24em;color:#6e6a86;margin:26px 0 14px">GET STARTED IN THREE STEPS</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">${step(1, 'Download Liberty Guard', 'From the App Store or Google Play.')}${step(2, `Sign in with ${esc(r.email)}`, 'Use the same email you joined with.')}${step(3, esc(step3[0]), esc(step3[1]))}</table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-top:1px solid #ece9f6;margin-top:10px"><tr>
<td width="33%" valign="top" style="padding:18px 8px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:13.5px;color:#5b3fd6;line-height:1.4">Individual Rights &amp; Personal Protection</td>
<td width="33%" valign="top" style="padding:18px 8px 0;font-family:Arial,Helvetica,sans-serif;font-size:13.5px;color:#5b3fd6;line-height:1.4">Advanced Digital Forensic Protection</td>
<td width="33%" valign="top" style="padding:18px 0 0 8px;font-family:Arial,Helvetica,sans-serif;font-size:13.5px;color:#5b3fd6;line-height:1.4">Direct Access to Legal Counsel</td></tr></table>
</td></tr>
<tr><td align="center" style="padding:24px 10px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:1.7;color:#8a8796">You're receiving this because you joined the Liberty Guard waiting list.<br>Liberty Guard Support &middot; support@libertyguardapp.com &middot; libertyguardapp.com</td></tr>
</table></td></tr></table></td></tr></table></body></html>`;
  return { subject, text, html };
}

module.exports = function makeEmails({ E, smtp }) {
  const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$/;
  async function handle(b) {
    if (!smtp.ready()) return { status: 503, body: { ok: false, error: 'email off' } };
    if (b.type === 'unlock_code') {
      const to = String(b.to || '').trim();
      const code = String(b.code || '');
      if (!EMAIL_RE.test(to) || !/^\d{6}$/.test(code)) return { status: 400, body: { ok: false } };
      const m = unlockCode(code, Math.max(1, Math.min(60, Number(b.minutes) || 10)));
      try { await smtp.send({ to, ...m, fromName: 'Liberty Guard' }); return { status: 200, body: { ok: true } }; }
      catch (e) { console.error(new Date().toISOString(), 'unlock code email failed', e.message); return { status: 502, body: { ok: false } }; }
    }
    if (b.type === 'launch') {
      const list = Array.isArray(b.recipients) ? b.recipients.slice(0, 50000) : [];
      let sent = 0, failed = 0;
      for (const r of list) {
        if (!r || !EMAIL_RE.test(String(r.email || ''))) { failed++; continue; }
        try { await smtp.send({ to: String(r.email), ...launch(r, E), fromName: 'Liberty Guard' }); sent++; }
        catch (e) { failed++; console.error(new Date().toISOString(), 'launch email failed', e.message); }
        await new Promise((ok) => setTimeout(ok, 250)); // gentle pace for the Zoho mailbox
      }
      return { status: 200, body: { ok: true, sent, failed } };
    }
    return { status: 400, body: { ok: false } };
  }
  return { handle, launch, unlockCode };
};
