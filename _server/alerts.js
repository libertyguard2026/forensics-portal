'use strict';
// Registration alerts (approved by David, Dec 23 2026): an email through Zoho and a text message for
//   opened invitation · email confirmed · registered · ID verified or failed.
// .env settings:  ALERT_EMAIL     where the alert emails go (default: the Zoho sender, support@libertyguardapp.com)
//                 ALERT_SMS_EMAIL the phone's carrier email-to-text address (texts are off until it is set)
// Each alert type can be switched on or off from the Liberty Guard admin portal (Admin → Registrations).
const KEY = 'settings/registration-alerts.json';
const TYPES = ['opened', 'email_confirmed', 'registered', 'id_verified'];
const LABEL = { opened: 'Opened invitation', email_confirmed: 'Email confirmed', registered: 'Registered', id_verified: 'ID verified', id_failed: 'ID check failed' };

module.exports = function makeAlerts({ E, putJSON, getJSON, smtp }) {
  async function settings() {
    const s = (await getJSON(KEY).catch(() => null)) || {};
    const out = {};
    for (const t of TYPES) out[t] = s[t] !== false;
    return out;
  }
  async function save(patch) {
    const cur = await settings();
    for (const t of TYPES) if (typeof (patch || {})[t] === 'boolean') cur[t] = patch[t];
    await putJSON(KEY, cur);
    return cur;
  }
  const toEmail = () => E.ALERT_EMAIL || E.SMTP_USER || 'support@libertyguardapp.com';
  const channels = () => ({ email: smtp.ready(), text: smtp.ready() && !!E.ALERT_SMS_EMAIL });

  /** ev: { type, who, category, region, at } — sends quietly; never throws. */
  async function notify(ev, force) {
    try {
      const type = ev.type === 'id_failed' ? 'id_verified' : ev.type;
      if (!TYPES.includes(type) || !smtp.ready()) return { email: false, text: false };
      if (!force && !(await settings())[type]) return { email: false, text: false };
      const what = LABEL[ev.type] || ev.type;
      const when = new Date(ev.at || Date.now()).toLocaleString('en-US', { timeZone: 'America/Toronto', dateStyle: 'medium', timeStyle: 'short' });
      const who = String(ev.who || 'Someone').slice(0, 120);
      const line = `${what}: ${who}${ev.category ? ' · ' + ev.category : ''}${ev.region ? ' · ' + ev.region : ''}`;
      const r = { email: false, text: false };
      try {
        await smtp.send({ to: toEmail(), subject: `Liberty Guard · ${what}`, fromName: 'Liberty Guard Alerts',
          text: `${line}\n${when} (Toronto time)\n\nSee Admin → Registrations in the Liberty Guard admin portal.`,
          html: `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#111"><b>${esc(what)}</b><br>${esc(who)}${ev.category ? ' · ' + esc(ev.category) : ''}${ev.region ? ' · ' + esc(ev.region) : ''}<br><span style="color:#666">${esc(when)} (Toronto time)</span><p style="margin-top:18px;color:#666;font-size:12px">See Admin → Registrations in the Liberty Guard admin portal.</p></div>` });
        r.email = true;
      } catch (e) { console.error(new Date().toISOString(), 'alert email failed', e.message); }
      if (E.ALERT_SMS_EMAIL) {
        try { await smtp.send({ to: E.ALERT_SMS_EMAIL, subject: 'Liberty Guard', fromName: 'Liberty Guard', text: `${line} · ${when}`.slice(0, 150) }); r.text = true; }
        catch (e) { console.error(new Date().toISOString(), 'alert text failed', e.message); }
      }
      return r;
    } catch (e) { return { email: false, text: false }; }
  }
  return { TYPES, settings, save, notify, channels };
};
function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
