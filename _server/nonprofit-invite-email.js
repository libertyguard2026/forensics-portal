'use strict';
// Nonprofit Community Partnership invitation email (David's own text, approved Dec 27 2026).
// Built with tables and inline styles so it looks the same in Gmail, Outlook, Apple Mail and Zoho.
// Each attorney's email carries their own tracked invitation link (the button) and QR code image.

const LOGO = 'https://libertyguardapp.com/email/cube-lavender.png';
const SUBJECT = 'Invitation to the Liberty Guard Nonprofit Community Partnership Initiative';
const GREETING = 'Dear Nonprofit Organization Representative,';
const NET = 'NONPROFIT COMMUNITY PARTNERSHIP';
const BUTTON = 'Begin Organizational Registration';
const SCAN = 'Scan Your Organizational QR Code';
const INTRO = [
  'Liberty Guard APP LLC is pleased to extend an invitation to your organization to participate in the Liberty Guard Nonprofit Community Partnership Initiative.',
  'Liberty Guard is developing a community-focused platform designed to support personal protection, family preparedness, digital evidence documentation, and greater accessibility to legal resources.',
  'We recognize the important role nonprofit organizations play in supporting individuals, families, and communities. Through this initiative, we are seeking to establish relationships with qualified organizations interested in helping introduce these resources to the communities they serve.'
];
const SECTIONS = [
  ['Community Partnership Opportunity', ['Participating organizations will have an opportunity to become part of a growing community outreach network focused on increasing awareness of personal protection and proactive legal preparedness.','Through this initiative, nonprofits can help introduce individuals and families to Liberty Guard\u2019s Personal and Family Care programs, providing another resource for communities seeking greater preparedness and accessibility to legal assistance.']],
  ['Organizational Outreach and Referral Access', ['Each participating organization will receive a designated organizational registration link and unique QR code.','These resources will allow your organization to direct interested individuals and families to the appropriate Liberty Guard registration pages.','The referral system will also provide a way to track organizational engagement, including attributable website visits and registrations.']],
  ['Community Distribution Materials', ['Participating organizations will receive access to a printable invitation packet containing promotional materials for Liberty Guard Personal Protection and Family Care.','These materials are intended for distribution through your existing community outreach activities, allowing your organization to introduce the initiative directly to individuals and families.','Organizations may distribute these materials through community events, outreach programs, organizational facilities, and other appropriate channels.']],
  ['Community Trends and Incident Intelligence', ['Liberty Guard is also developing community-level intelligence capabilities designed to provide insight into incident patterns and emerging concerns.','These capabilities are intended to make aggregated geographic and demographic information more accessible, helping participating organizations develop a better understanding of trends affecting the communities they serve.']],
  ['Organizational Prequalification', ['Your organization has been identified through a preliminary organizational screening process.','Liberty Guard conducts an initial review of applicable organizational credentials and publicly available information before extending participation invitations.','Before joining the nonprofit prelaunch waiting list, your organization will complete a brief third-party verification of the organization and its representative. A one-time, non-refundable Organization Verification Fee of $10.00 USD covers this verification.']],
  ['Early Registration and Prelaunch Participation', ['We encourage your organization to complete early registration using the designated invitation link or QR code.','Once registration is completed, your organization will be added to the Liberty Guard nonprofit prelaunch waiting list.','Early registration establishes your organization\u2019s participation record and allows us to coordinate the applicable outreach materials and onboarding information.','Importantly, organizations do not need to wait until the public launch to receive their printable Personal and Family Care invitation packet.']],
  ['An Invitation to Participate', ['Liberty Guard believes that community preparedness begins with awareness, accessibility, and the availability of appropriate resources before circumstances become urgent.','We welcome the opportunity to have your organization participate in this initiative and help introduce a more proactive approach to personal protection and legal preparedness within the communities you serve.','Thank you for considering this invitation. We look forward to the possibility of welcoming your organization into the Liberty Guard community partnership network.']]
];
const CLOSING = null;
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const FONT = "font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif";
const P = `margin:0 0 16px;${FONT};font-size:15px;line-height:1.7;color:#2b2a33`;

function blocks(items) {
  return items.map((it) => {
    if (typeof it === 'string') return `<p style="${P}">${esc(it)}</p>`;
    if (it.fee) return `<p style="${P};font-weight:600;color:#111111">${esc(it.fee)}</p>`;
    return `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px">${it.list.map((li) =>
      `<tr><td valign="top" style="padding:9px 12px 0 2px"><div style="width:7px;height:7px;border-radius:50%;background:#a78bfa;font-size:0;line-height:0">&nbsp;</div></td><td style="${FONT};font-size:15px;line-height:1.7;color:#2b2a33;padding:0 0 4px">${esc(li)}</td></tr>`).join('')}</table>`;
  }).join('');
}

function build({ url, qrUrl }) {
  const sections = SECTIONS.map(([h, items], i) => `
<tr><td style="padding:24px 44px 4px;border-top:1px solid #f1eefa">
  <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 12px"><tr>
    <td width="30" height="30" align="center" valign="middle" style="width:30px;height:30px;border:1.5px solid #a78bfa;border-radius:50%;${FONT};font-size:13px;color:#7c5ce6">${i + 1}</td>
    <td style="padding-left:12px;${FONT};font-size:17px;font-weight:600;color:#111111;line-height:1.35">${esc(h)}</td>
  </tr></table>
  ${blocks(items)}
</td></tr>`).join('');

  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light only"><title>${esc(SUBJECT)}</title></head>
<body style="margin:0;padding:0;background:#f4f2fa">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f4f2fa"><tr><td align="center" style="padding:24px 10px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:640px;background:#ffffff;border-radius:18px;overflow:hidden">
<tr><td style="height:4px;background:#a78bfa;font-size:0;line-height:0">&nbsp;</td></tr>
<tr><td align="center" style="padding:40px 40px 28px;border-bottom:1px solid #eeeaf8">
  <img src="${LOGO}" width="58" height="64" alt="Liberty Guard" style="display:block;width:58px;height:64px;border:0;margin:0 auto 14px">
  <p style="margin:0;${FONT};font-size:13px;letter-spacing:.32em;color:#111111">LIBERTY GUARD</p>
  <p style="margin:6px 0 0;${FONT};font-size:11px;letter-spacing:.18em;color:#8b6cf0">${NET}</p>
</td></tr>
<tr><td style="padding:34px 44px 8px">
  <p style="${P};font-size:16px;color:#111111">${esc(GREETING)}</p>
  ${INTRO.map((t) => `<p style="${P}">${esc(t)}</p>`).join('')}
</td></tr>
${sections}
<tr><td style="padding:10px 16px 8px">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f3eeff;border:1px solid #e4dcff;border-radius:20px"><tr><td align="center" style="padding:34px 14px">
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td align="center" style="border-radius:999px;background:#a78bfa">
      <a href="${esc(url)}" target="_blank" style="display:inline-block;padding:14px 22px;${FONT};font-size:15px;font-weight:600;color:#111111;text-decoration:none;border-radius:999px;white-space:nowrap">${esc(BUTTON)}</a>
    </td></tr></table>
    <p style="margin:26px 0 14px;${FONT};font-size:14px;color:#3a3846">${esc(SCAN)}</p>
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="background:#ffffff;border:1px solid #e4dcff;border-radius:16px;padding:10px">
      <img src="${esc(qrUrl)}" width="168" height="168" alt="QR code to begin registration" style="display:block;width:168px;height:168px;border:0">
    </td></tr></table>
  </td></tr></table>
</td></tr>
<tr><td style="padding:26px 44px 10px">
  <p style="${P}">Sincerely,</p>
</td></tr>
<tr><td align="center" style="padding:26px 40px 40px;border-top:1px solid #eeeaf8">
  <img src="${LOGO}" width="40" height="44" alt="" style="display:block;width:40px;height:44px;border:0;margin:0 auto 12px">
  <p style="margin:0;${FONT};font-size:13px;letter-spacing:.32em;color:#111111">LIBERTY GUARD APP LLC</p>
  <p style="margin:6px 0 0;${FONT};font-size:14px;color:#111111">Liberty Guard</p>
  <p style="margin:4px 0 0;${FONT};font-size:11px;letter-spacing:.18em;color:#8b6cf0">NONPROFIT COMMUNITY PARTNERSHIP INITIATIVE</p>
  <p style="margin:8px 0 0;${FONT};font-size:13px;letter-spacing:.06em;color:#8b6cf0">Prepare. Protect. Preserve.</p>
</td></tr>
</table></td></tr></table></body></html>`;

  const listText = (items) => items.map((it) => typeof it === 'string' ? it : it.fee ? it.fee : it.list.map((l) => '* ' + l).join('\n')).join('\n\n');
  const text = ['${esc(GREETING)}', ...INTRO,
    ...SECTIONS.map(([h, items], i) => `${i + 1}. ${h}\n\n${listText(items)}`),
    'Begin Attorney Registration:', url, CLOSING, 'Sincerely,', 'LIBERTY GUARD', 'Attorney Connect Network', 'Prepare. Protect. Preserve.'].join('\n\n');
  return { subject: SUBJECT, html, text };
}

module.exports = { build, SUBJECT };
