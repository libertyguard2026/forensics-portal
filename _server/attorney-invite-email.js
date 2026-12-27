'use strict';
// Attorney Connect invitation email (David's own text, approved Dec 26 2026).
// Built with tables and inline styles so it looks the same in Gmail, Outlook, Apple Mail and Zoho.
// Each attorney's email carries their own tracked invitation link (the button) and QR code image.

const LOGO = 'https://libertyguardapp.com/email/cube-lavender.png';
const SUBJECT = 'Invitation to the Liberty Guard Attorney Connect Network';

const INTRO = [
  'Liberty Guard invites you to become part of an emerging legal accessibility network designed to introduce a more proactive approach to legal preparedness, professional accessibility, and attorney-client engagement.',
  'The Liberty Guard Attorney Connect Network is being developed to create additional opportunities for independent attorneys and established law firms to connect with individuals seeking legal resources and preparedness before circumstances become urgent.',
  'Our objective is to establish a network of verified legal professionals who can participate in a platform designed to bring legal accessibility, digital forensic evidence, and proactive legal preparedness into a more integrated environment.'
];

// Each section: [heading, [paragraphs or { list: [...] } or { fee: '...' }]]
const SECTIONS = [
  ['Proactive Legal Preparedness', [
    'Liberty Guard is built around the principle that access to legal assistance should be considered before circumstances become urgent.',
    'Participating attorneys have an opportunity to become part of a network designed to support earlier legal accessibility and preparedness, particularly when individuals encounter unexpected circumstances involving law enforcement, questioning, traffic stops, searches, or other situations where legal assistance may become important.',
    'Additional information concerning the network\u2019s emergency-response capabilities and attorney participation will be provided through the Attorney Portal.'
  ]],
  ['Convenient Attorney-Client Connection', [
    'Attorney Connect is designed to provide a more structured approach to attorney-client communication.',
    'Participating attorneys can establish their availability and designated communication schedules, creating a more organized way for clients to connect with their legal representatives without relying exclusively on traditional telephone calls, unpredictable inquiries, or conventional appointment arrangements.',
    'The objective is to support more convenient communication while allowing attorneys to maintain greater control over their availability.'
  ]],
  ['Expanding Professional Reach and Reducing Advertising Dependence', [
    'Participating in the Attorney Connect Network creates opportunities to reach potential clients beyond traditional client acquisition and advertising channels.',
    'Maintaining professional visibility through billboard placements, digital advertising campaigns, sponsored search results, and other promotional strategies can require substantial and recurring financial investment.',
    'Liberty Guard introduces an additional channel through which participating attorneys and law firms can expand their professional reach and become accessible to individuals already engaging with a platform centered around legal preparedness.',
    'This creates an opportunity to diversify client acquisition channels and potentially reduce reliance on recurring advertising and promotional expenditures.'
  ]],
  ['Professional Collaboration', [
    'The Attorney Connect Network is intended to bring independent attorneys and established law firms into a broader professional environment.',
    'The platform provides an opportunity for participating legal professionals to establish their presence, expand professional accessibility, and participate in an initiative centered around proactive legal preparedness and digital forensic documentation.',
    'Further information concerning professional participation and collaboration opportunities will be presented during onboarding.'
  ]],
  ['Client Payment Services', [
    'Liberty Guard is also developing financial services designed to facilitate a more streamlined payment experience between clients and participating legal professionals.',
    'Through the planned Legal Reserve infrastructure, the objective is to support authorized payments to verified legal professionals while providing clients with a more organized approach to managing funds intended for legal services.',
    'Additional information concerning payment functionality, eligibility, and participation will be provided through the Attorney Portal.'
  ]],
  ['Prelaunch Verification & Standby Process', [
    'Before Liberty Guard officially launches, interested attorneys and law firms will undergo a preliminary third-party professional verification process.',
    'This process is intended to establish the professional eligibility of participants and confirm essential credentials before they are admitted into the network.',
    'Verification requirements include:',
    { list: [
      'Confirmation of authorization to practice law within the jurisdiction selected during registration.',
      'Verification of professional standing and essential licensing information.',
      'Additional applicable professional status checks.'
    ] },
    { fee: 'Verification fee: $145 USD' },
    'The $145 verification fee is non-refundable and covers the third-party professional verification process.',
    'Upon successful completion and approval of verification, participating attorneys and law firms will be placed on the Liberty Guard prelaunch waiting list.'
  ]],
  ['Post-Registration & Launch Activation', [
    'Approved participants will remain on the prelaunch waiting list until Liberty Guard officially launches.',
    'Following the official launch, verified attorneys and law firms will receive instructions to:',
    { list: [
      'Download the Liberty Guard application.',
      'Access their verified professional accounts.',
      'Complete their professional profiles and onboarding requirements.',
      'Review the available network features and participation procedures.'
    ] },
    'This prelaunch process allows Liberty Guard to establish a verified professional network before opening the platform to its broader membership.'
  ]],
  ['An Invitation to Participate', [
    'Liberty Guard is being developed with the objective of creating a more proactive relationship between legal preparedness and access to professional legal assistance.',
    'We invite you to consider becoming part of the Attorney Connect Network and participating in the initial group of verified legal professionals preparing for the platform\u2019s official launch.',
    'By completing preliminary registration and verification, you will have the opportunity to secure your place in the prelaunch professional network.'
  ]]
];

const CLOSING = 'We appreciate your interest in Liberty Guard and look forward to the opportunity to welcome you into the Attorney Connect Network.';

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
  <p style="margin:6px 0 0;${FONT};font-size:11px;letter-spacing:.18em;color:#8b6cf0">ATTORNEY CONNECT NETWORK</p>
</td></tr>
<tr><td style="padding:34px 44px 8px">
  <p style="${P};font-size:16px;color:#111111">Dear Legal Representative,</p>
  ${INTRO.map((t) => `<p style="${P}">${esc(t)}</p>`).join('')}
</td></tr>
${sections}
<tr><td style="padding:10px 16px 8px">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f3eeff;border:1px solid #e4dcff;border-radius:20px"><tr><td align="center" style="padding:34px 14px">
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td align="center" style="border-radius:999px;background:#a78bfa">
      <a href="${esc(url)}" target="_blank" style="display:inline-block;padding:14px 22px;${FONT};font-size:15px;font-weight:600;color:#111111;text-decoration:none;border-radius:999px;white-space:nowrap">Begin Attorney Registration</a>
    </td></tr></table>
    <p style="margin:26px 0 14px;${FONT};font-size:14px;color:#3a3846">Scan the QR Code Below to Begin Registration:</p>
    <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="background:#ffffff;border:1px solid #e4dcff;border-radius:16px;padding:10px">
      <img src="${esc(qrUrl)}" width="168" height="168" alt="QR code to begin registration" style="display:block;width:168px;height:168px;border:0">
    </td></tr></table>
  </td></tr></table>
</td></tr>
<tr><td style="padding:26px 44px 10px">
  <p style="${P}">${esc(CLOSING)}</p>
  <p style="${P}">Sincerely,</p>
</td></tr>
<tr><td align="center" style="padding:26px 40px 40px;border-top:1px solid #eeeaf8">
  <img src="${LOGO}" width="40" height="44" alt="" style="display:block;width:40px;height:44px;border:0;margin:0 auto 12px">
  <p style="margin:0;${FONT};font-size:13px;letter-spacing:.32em;color:#111111">LIBERTY GUARD</p>
  <p style="margin:6px 0 0;${FONT};font-size:11px;letter-spacing:.18em;color:#8b6cf0">ATTORNEY CONNECT NETWORK</p>
  <p style="margin:8px 0 0;${FONT};font-size:13px;letter-spacing:.06em;color:#8b6cf0">Prepare. Protect. Preserve.</p>
</td></tr>
</table></td></tr></table></body></html>`;

  const listText = (items) => items.map((it) => typeof it === 'string' ? it : it.fee ? it.fee : it.list.map((l) => '* ' + l).join('\n')).join('\n\n');
  const text = ['Dear Legal Representative,', ...INTRO,
    ...SECTIONS.map(([h, items], i) => `${i + 1}. ${h}\n\n${listText(items)}`),
    'Begin Attorney Registration:', url, CLOSING, 'Sincerely,', 'LIBERTY GUARD', 'Attorney Connect Network', 'Prepare. Protect. Preserve.'].join('\n\n');
  return { subject: SUBJECT, html, text };
}

module.exports = { build, SUBJECT };
