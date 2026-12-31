'use strict';
// LIBERTY GUARD APP LLC — Zero-Tolerance Attorney Professional Record Screening (David's document, Dec 30 2026).
// The AI verification system: reads the third-party verification results and decides automatically.
// Pure logic, no I/O, unit-tested. The same rule is used when joining and at every 6-month re-check (David, Dec 30 2026).
//
//   ANY disqualifying record found and correctly attributed to the applicant -> DISQUALIFIED / DENIED
//   a record incomplete, ambiguous, disputed or not reliably attributed       -> PENDING VERIFICATION / BLOCKED
//   missing information is never treated as a clean record                    -> PENDING VERIFICATION / BLOCKED
//   every mandatory requirement confirmed and none of the records found        -> QUALIFIED / APPROVED

const CHECKS = [
  ['misconduct_allegation', 'A recorded professional misconduct allegation'],
  ['active_investigation', 'An active professional investigation'],
  ['formal_complaint', 'A formal complaint concerning professional conduct'],
  ['pending_discipline', 'A pending disciplinary investigation or proceeding'],
  ['ethical_violation', 'A substantiated ethical violation'],
  ['previous_suspension', 'A previous professional license suspension'],
  ['disbarment_revocation', 'A previous disbarment or license revocation'],
  ['reprimand_censure', 'A formal disciplinary reprimand or censure'],
  ['fraud_dishonesty', 'A substantiated finding of fraud or dishonesty'],
  ['financial_misconduct', 'Professional financial misconduct'],
  ['client_funds', 'Misappropriation of client funds'],
  ['regulatory_sanction', 'A professional regulatory warning or sanction'],
  ['practice_restriction', 'A current restriction on legal practice'],
  ['concealment', 'Falsification or deliberate concealment of professional information']
].map(([id, label]) => ({ id, label }));

const REQUIREMENTS = [
  ['active_licence', 'Active licence to practise'],
  ['licence_number_match', 'Licence number matches the application'],
  ['identity_match', 'Identity matches the ID check (Didit)']
].map(([id, label]) => ({ id, label }));

const RESULT = {
  qualified: { status: 'qualified', eligibility: 'QUALIFIED', authorization: 'APPROVED' },
  disqualified: { status: 'disqualified', eligibility: 'DISQUALIFIED', authorization: 'DENIED' },
  pending: { status: 'pending', eligibility: 'PENDING VERIFICATION', authorization: 'BLOCKED' }
};

const str = (v, n) => (v == null ? '' : String(v)).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
const yes = (v) => v === true || v === 'yes' || v === 'confirmed' || v === 'true';
const no = (v) => v === false || v === 'no' || v === 'not_confirmed' || v === 'false';

// One result from the screening provider (or entered by the admin from the provider's report), in a fixed shape.
// records[id].status: 'none' | 'found' | 'unclear'   (anything else, or missing, counts as not reported)
// records[id].attributed: 'yes' | 'uncertain' | 'no' (for a found record: does it belong to this applicant?)
function normalize(input) {
  const i = input && typeof input === 'object' ? input : {};
  const req = {};
  for (const r of REQUIREMENTS) {
    const v = i.requirements ? i.requirements[r.id] : undefined;
    req[r.id] = yes(v) ? true : no(v) ? false : null;
  }
  const records = {};
  for (const c of CHECKS) {
    const v = i.records && typeof i.records[c.id] === 'object' && i.records[c.id] ? i.records[c.id] : {};
    const status = ['none', 'found', 'unclear'].includes(v.status) ? v.status : 'not_reported';
    const attributed = status === 'found' ? (['yes', 'uncertain', 'no'].includes(v.attributed) ? v.attributed : 'uncertain') : null;
    records[c.id] = { status, attributed, detail: str(v.detail, 300), disputed: !!v.disputed };
  }
  return {
    kind: i.kind === 'six_month' ? 'six_month' : 'initial',
    source: str(i.source, 120) || 'Screening provider',
    reference: str(i.reference, 120),
    receivedAt: str(i.receivedAt, 40) || new Date().toISOString(),
    requirements: req,
    records
  };
}

function decide(result) {
  const r = result && result.records ? result : normalize(result);
  const found = [], unclear = [], missing = [], unmet = [];
  for (const c of CHECKS) {
    const x = r.records[c.id] || { status: 'not_reported' };
    if (x.status === 'found' && x.attributed === 'yes' && !x.disputed) found.push({ id: c.id, label: c.label, detail: x.detail });
    else if (x.status === 'found' && x.attributed === 'no' && !x.disputed) continue; // reliably shown to belong to someone else
    else if (x.status === 'found' || x.status === 'unclear') unclear.push({ id: c.id, label: c.label, detail: x.detail, why: x.disputed ? 'disputed' : x.status === 'unclear' ? 'incomplete or ambiguous' : 'not reliably attributed' });
    else if (x.status !== 'none') missing.push({ id: c.id, label: c.label });
  }
  for (const q of REQUIREMENTS) {
    if (r.requirements[q.id] !== true) unmet.push({ id: q.id, label: q.label, why: r.requirements[q.id] === false ? 'not confirmed' : 'not reported' });
  }
  let out;
  if (found.length) out = RESULT.disqualified;
  else if (unclear.length || missing.length || unmet.length) out = RESULT.pending;
  else out = RESULT.qualified;
  return { ...out, found, unclear, missing, unmet, kind: r.kind, decidedAt: new Date().toISOString() };
}

// Business days between two dates (for "day 2 of 3–5").
function businessDays(fromIso, now = Date.now()) {
  const a = Date.parse(fromIso); if (!Number.isFinite(a) || now < a) return 0;
  let d = new Date(a), n = 0;
  d.setUTCHours(0, 0, 0, 0);
  const end = new Date(now); end.setUTCHours(0, 0, 0, 0);
  while (d < end) { d = new Date(d.getTime() + 864e5); const w = d.getUTCDay(); if (w !== 0 && w !== 6) n++; }
  return n;
}

module.exports = { CHECKS, REQUIREMENTS, RESULT, normalize, decide, businessDays };
