'use strict';
// Registration regions (approved by David, Dec 23 2026): the 50 US states plus Washington, D.C., and the
// 9 regions of England (the UK launch covers England only).
const US = ['Alabama','Alaska','Arizona','Arkansas','California','Colorado','Connecticut','Delaware','District of Columbia','Florida','Georgia','Hawaii','Idaho','Illinois','Indiana','Iowa','Kansas','Kentucky','Louisiana','Maine','Maryland','Massachusetts','Michigan','Minnesota','Mississippi','Missouri','Montana','Nebraska','Nevada','New Hampshire','New Jersey','New Mexico','New York','North Carolina','North Dakota','Ohio','Oklahoma','Oregon','Pennsylvania','Rhode Island','South Carolina','South Dakota','Tennessee','Texas','Utah','Vermont','Virginia','Washington','West Virginia','Wisconsin','Wyoming'];
const ENGLAND = ['North East','North West','Yorkshire and the Humber','East Midlands','West Midlands','East of England','London','South East','South West'];
/** "United States" + "New York" → { country: 'US', region: 'New York' }; null when it isn't a covered region. */
function normalize(country, region) {
  const c = String(country || '').trim().toLowerCase();
  const r = String(region || '').trim();
  if (c === 'us' || c === 'usa' || c === 'united states' || c === 'united states of america') {
    const hit = US.find((s) => s.toLowerCase() === r.toLowerCase() || (r.toLowerCase() === 'washington, d.c.' && s === 'District of Columbia'));
    return hit ? { country: 'US', region: hit } : null;
  }
  if (c === 'gb' || c === 'uk' || c === 'united kingdom' || c === 'england') {
    const hit = ENGLAND.find((s) => s.toLowerCase() === r.toLowerCase());
    return hit ? { country: 'GB', region: hit } : null;
  }
  return null;
}
module.exports = { US, ENGLAND, normalize };
