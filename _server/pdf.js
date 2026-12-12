"use strict";
/*
  Minimal PDF writer for the CDFIR report (white printable pages, Helvetica, Liberty Guard cube logo). No extra packages.
  Text uses Windows-1252 (WinAnsi); characters outside it are replaced with close equivalents.
*/
const W = {" ":[32,278],"!":[33,278],"\"":[34,355],"#":[35,556],"$":[36,556],"%":[37,889],"&":[38,667],"'":[39,191],"(":[40,333],")":[41,333],"*":[42,389],"+":[43,584],",":[44,278],"-":[45,333],".":[46,278],"/":[47,278],"0":[48,556],"1":[49,556],"2":[50,556],"3":[51,556],"4":[52,556],"5":[53,556],"6":[54,556],"7":[55,556],"8":[56,556],"9":[57,556],":":[58,278],";":[59,278],"<":[60,584],"=":[61,584],">":[62,584],"?":[63,556],"@":[64,1015],"A":[65,667],"B":[66,667],"C":[67,722],"D":[68,722],"E":[69,667],"F":[70,611],"G":[71,778],"H":[72,722],"I":[73,278],"J":[74,500],"K":[75,667],"L":[76,556],"M":[77,833],"N":[78,722],"O":[79,778],"P":[80,667],"Q":[81,778],"R":[82,722],"S":[83,667],"T":[84,611],"U":[85,722],"V":[86,667],"W":[87,944],"X":[88,667],"Y":[89,667],"Z":[90,611],"[":[91,278],"\\":[92,278],"]":[93,278],"^":[94,469],"_":[95,556],"`":[96,333],"a":[97,556],"b":[98,556],"c":[99,500],"d":[100,556],"e":[101,556],"f":[102,278],"g":[103,556],"h":[104,556],"i":[105,222],"j":[106,222],"k":[107,500],"l":[108,222],"m":[109,833],"n":[110,556],"o":[111,556],"p":[112,556],"q":[113,556],"r":[114,333],"s":[115,500],"t":[116,278],"u":[117,556],"v":[118,500],"w":[119,722],"x":[120,500],"y":[121,500],"z":[122,500],"{":[123,334],"|":[124,260],"}":[125,334],"~":[126,584],"":[127,761],"€":[128,556],"‚":[130,222],"ƒ":[131,556],"„":[132,333],"…":[133,1000],"†":[134,556],"‡":[135,556],"ˆ":[136,333],"‰":[137,1000],"Š":[138,667],"‹":[139,333],"Œ":[140,1000],"Ž":[142,611],"‘":[145,222],"’":[146,222],"“":[147,333],"”":[148,333],"•":[149,350],"–":[150,556],"—":[151,1000],"˜":[152,333],"™":[153,1000],"š":[154,500],"›":[155,333],"œ":[156,944],"ž":[158,500],"Ÿ":[159,667]," ":[160,278],"¡":[161,333],"¢":[162,556],"£":[163,556],"¤":[164,556],"¥":[165,556],"¦":[166,260],"§":[167,556],"¨":[168,333],"©":[169,737],"ª":[170,370],"«":[171,556],"¬":[172,584],"­":[173,333],"®":[174,737],"¯":[175,333],"°":[176,400],"±":[177,584],"²":[178,333],"³":[179,333],"´":[180,333],"µ":[181,556],"¶":[182,537],"·":[183,278],"¸":[184,333],"¹":[185,333],"º":[186,365],"»":[187,556],"¼":[188,834],"½":[189,834],"¾":[190,834],"¿":[191,611],"À":[192,667],"Á":[193,667],"Â":[194,667],"Ã":[195,667],"Ä":[196,667],"Å":[197,667],"Æ":[198,1000],"Ç":[199,722],"È":[200,667],"É":[201,667],"Ê":[202,667],"Ë":[203,667],"Ì":[204,278],"Í":[205,278],"Î":[206,278],"Ï":[207,278],"Ð":[208,722],"Ñ":[209,722],"Ò":[210,778],"Ó":[211,778],"Ô":[212,778],"Õ":[213,778],"Ö":[214,778],"×":[215,584],"Ø":[216,778],"Ù":[217,722],"Ú":[218,722],"Û":[219,722],"Ü":[220,722],"Ý":[221,667],"Þ":[222,667],"ß":[223,611],"à":[224,556],"á":[225,556],"â":[226,556],"ã":[227,556],"ä":[228,556],"å":[229,556],"æ":[230,889],"ç":[231,500],"è":[232,556],"é":[233,556],"ê":[234,556],"ë":[235,556],"ì":[236,278],"í":[237,278],"î":[238,278],"ï":[239,278],"ð":[240,556],"ñ":[241,556],"ò":[242,556],"ó":[243,556],"ô":[244,556],"õ":[245,556],"ö":[246,556],"÷":[247,584],"ø":[248,611],"ù":[249,556],"ú":[250,556],"û":[251,556],"ü":[252,556],"ý":[253,500],"þ":[254,556],"ÿ":[255,500]};
const SUB = { '≈': '~', '✓': '', '→': '->', '←': '<-', '−': '-', '×': 'x', '′': "'", '″': '"', ' ': ' ' };
function enc(s) { let o = []; for (const ch0 of String(s || '')) { let ch = SUB[ch0] !== undefined ? SUB[ch0] : ch0; for (const ch2 of ch) { const e = W[ch2]; o.push(e ? e[0] : 63); } } return Buffer.from(o); }
function width(s, size, track) { let w = 0, n = 0; for (const ch0 of String(s || '')) { const ch = SUB[ch0] !== undefined ? SUB[ch0] : ch0; for (const ch2 of ch) { const e = W[ch2]; w += e ? e[1] : 556; n++; } } return (w * size) / 1000 + (track || 0) * n; }
function esc(buf) { let s = ''; for (const b of buf) { if (b === 40 || b === 41 || b === 92) s += '\\' + String.fromCharCode(b); else if (b < 32 || b > 126) s += '\\' + b.toString(8).padStart(3, '0'); else s += String.fromCharCode(b); } return s; }
function rgb(h) { const n = parseInt(h.replace('#', ''), 16); return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255].map((x) => x.toFixed(3)).join(' '); }
function wrap(s, size, maxW, track) {
  const out = []; for (const para of String(s || '').split('\n')) { let line = ''; for (const word of para.split(/\s+/).filter(Boolean)) {
    const tryL = line ? line + ' ' + word : word; if (width(tryL, size, track) <= maxW) { line = tryL; continue; }
    if (line) out.push(line); line = word; while (width(line, size, track) > maxW) { let k = line.length - 1; while (k > 1 && width(line.slice(0, k), size, track) > maxW) k--; out.push(line.slice(0, k)); line = line.slice(k); } }
    out.push(line); } return out;
}
const PW = 612, PH = 792, M = 50, CW = PW - 2 * M;
const C = { ink: '#1b1b22', body: '#2a2a33', grey: '#6a6a78', soft: '#e2e0ea', lav: '#b9a6f5', lavD: '#5a4bb8', lavBg: '#f6f4fe', lavBd: '#cfc7f2', green: '#2f8a4f', greenBg: '#f1f8f3', greenInk: '#1f4d2f', num: '#8a7fd0', cube: '#9a86ec' };

function renderCDFIR(R) {
  const pages = []; let ops = null, y = 0;
  const T = (x, yy, size, str, col, track) => ops.push(`BT /F1 ${size} Tf ${rgb(col || C.ink)} rg ${(track || 0).toFixed(2)} Tc ${x.toFixed(2)} ${(PH - yy).toFixed(2)} Td (${esc(enc(str))}) Tj ET`);
  const L = (x1, y1, x2, y2, col, w) => ops.push(`${rgb(col)} RG ${w} w ${x1.toFixed(2)} ${(PH - y1).toFixed(2)} m ${x2.toFixed(2)} ${(PH - y2).toFixed(2)} l S`);
  const Rect = (x, yy, w, h, fill, stroke) => ops.push(`${fill ? rgb(fill) + ' rg ' : ''}${stroke ? rgb(stroke) + ' RG 0.8 w ' : ''}${x.toFixed(2)} ${(PH - yy - h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re ${fill && stroke ? 'B' : fill ? 'f' : 'S'}`);
  function circle(cx, cy, r) { const k = 0.5523 * r, Y = PH - cy; return `${(cx + r).toFixed(2)} ${Y.toFixed(2)} m ${(cx + r).toFixed(2)} ${(Y + k).toFixed(2)} ${(cx + k).toFixed(2)} ${(Y + r).toFixed(2)} ${cx.toFixed(2)} ${(Y + r).toFixed(2)} c ${(cx - k).toFixed(2)} ${(Y + r).toFixed(2)} ${(cx - r).toFixed(2)} ${(Y + k).toFixed(2)} ${(cx - r).toFixed(2)} ${Y.toFixed(2)} c ${(cx - r).toFixed(2)} ${(Y - k).toFixed(2)} ${(cx - k).toFixed(2)} ${(Y - r).toFixed(2)} ${cx.toFixed(2)} ${(Y - r).toFixed(2)} c ${(cx + k).toFixed(2)} ${(Y - r).toFixed(2)} ${(cx + r).toFixed(2)} ${(Y - k).toFixed(2)} ${(cx + r).toFixed(2)} ${Y.toFixed(2)} c h`; }
  function cube(x, yy, size) { const sc = size / 100, s = 20, rr = 13.2 * sc, c = Math.cos(Math.PI / 6), p = []; for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) for (let k = 0; k < 3; k++) p.push([i, j, k]);
    p.sort((a, b) => a[0] + a[1] + a[2] - (b[0] + b[1] + b[2]));
    for (const q of p) { const cx = x + (50 + (q[0] - q[1]) * c * s) * sc, cy = yy + (58 + (q[0] + q[1] - 2) * 0.5 * s - (q[2] - 1) * s - 2) * sc; ops.push(`1 1 1 rg ${rgb(C.cube)} RG ${(2.6 * sc).toFixed(2)} w ${circle(cx, cy, rr)} B`); } }
  function newPage() { ops = []; pages.push(ops); const first = pages.length === 1;
    cube(M, 40, first ? 26 : 19); T(M + (first ? 32 : 25), first ? 58 : 54, first ? 10 : 9, 'LIBERTY GUARD', C.ink, first ? 2.2 : 1.9);
    const r1 = first ? 'DIGITAL FORENSIC INTELLIGENCE PORTAL' : R.reportNo + ' · VERSION ' + R.version, r2 = first ? 'CONFIDENTIAL · LAW ENFORCEMENT USE' : 'CASE ' + R.caseNumber;
    T(PW - M - width(r1, 7.5, 0.7), 52, 7.5, r1, C.grey, 0.7); T(PW - M - width(r2, 7.5, 0.7), 62, 7.5, r2, C.grey, 0.7);
    L(M, 72, PW - M, 72, C.lav, 1.4); y = 92; }
  const bottom = PH - 70;
  function ensure(h) { if (y + h > bottom) newPage(); }
  function para(s, size, col, indent, gap) { const lines = wrap(s, size, CW - (indent || 0)); for (const l of lines) { ensure(size * 1.45); T(M + (indent || 0), y + size, size, l, col || C.body); y += size * 1.45; } y += gap == null ? 4 : gap; }
  function h2(no, title) { ensure(40); y += 8; T(M, y + 10, 10, no, C.num, 1.2); T(M + 22, y + 10, 10, title.toUpperCase(), C.ink, 1.2); y += 16; L(M, y, PW - M, y, C.soft, 0.5); y += 8; }

  newPage();
  T(M, y + 15, 15, 'Comprehensive Digital Forensic Intelligence Report', C.ink); y += 26;
  const sub = R.reportNo + ' · Version ' + R.version; T(M, y + 10, 10, sub, '#4a4a57');
  const st = R.status === 'issued' ? 'ISSUED' : 'DRAFT', sx = M + width(sub, 10) + 8, sw = width(st, 7.5, 1.2) + 12, scol = R.status === 'issued' ? C.green : C.lavD;
  Rect(sx, y + 1, sw, 12, null, scol); T(sx + 6, y + 10, 7.5, st, scol, 1.2); y += 24;
  for (const [k, v] of R.meta) { const lines = wrap(v, 9.5, CW - 175); ensure(lines.length * 13 + 8); T(M + 4, y + 11, 7.5, k.toUpperCase(), C.grey, 1); lines.forEach((l, i) => T(M + 175, y + 11 + i * 13, 9.5, l, C.ink)); y += lines.length * 13 + 6; L(M, y, PW - M, y, C.soft, 0.5); y += 2; }
  y += 10; { const lines = wrap(R.aiNotice, 9.5, CW - 20); const h = lines.length * 13.5 + 14; ensure(h); Rect(M, y, CW, h, C.lavBg, C.lavBd); lines.forEach((l, i) => T(M + 10, y + 16 + i * 13.5, 9.5, l, '#2a2840')); y += h + 8; }

  for (const s of R.sections) {
    h2(s.no, s.title);
    if (s.notIncluded) { para(s.notIncluded, 9, C.grey); continue; }
    for (const p of s.paragraphs || []) para(p, 9.5);
    if (s.findings && s.findings.length) {
      const c1 = 64, c3 = 104, c2 = CW - c1 - c3; ensure(30);
      T(M + 4, y + 9, 7.5, 'TIME', C.grey, 1); T(M + c1 + 4, y + 9, 7.5, 'FINDING AND EVIDENCE', C.grey, 1); T(M + c1 + c2 + 4, y + 9, 7.5, 'STATUS', C.grey, 1); y += 13; L(M, y, PW - M, y, '#cfcfda', 0.5); y += 3;
      for (const f of s.findings) {
        const tt = wrap(f.t || '—', 9, c1 - 8), tl = wrap(f.text, 9.5, c2 - 8), sl = f.sub ? wrap(f.sub, 8.3, c2 - 8) : [], ll = wrap(f.label, 7, c3 - 8, 0.8);
        const nl = (f.notes || []).map((n) => ({ n, lines: wrap(n.text, 8.6, c2 - 22) }));
        const h = Math.max(tl.length * 12.5 + sl.length * 11 + nl.reduce((a, x) => a + x.lines.length * 11 + 16, 0), ll.length * 10, tt.length * 11.5) + 10;
        ensure(h); let yy = y + 11;
        tt.forEach((l, i) => T(M + 4, yy + i * 11.5, 9, l, C.ink)); tl.forEach((l) => { T(M + c1 + 4, yy, 9.5, l, C.body); yy += 12.5; }); sl.forEach((l) => { T(M + c1 + 4, yy - 1, 8.3, l, C.grey); yy += 11; });
        for (const x of nl) { const nh = x.lines.length * 11 + 13, col = x.n.kind === 'challenge' ? C.lavD : C.green; Rect(M + c1 + 4, yy - 6, c2 - 8, nh, x.n.kind === 'challenge' ? C.lavBg : C.greenBg); L(M + c1 + 4, yy - 6, M + c1 + 4, yy - 6 + nh, col, 1.6);
          T(M + c1 + 11, yy + 3, 7, (x.n.kind === 'challenge' ? 'CHALLENGED · ' : 'INVESTIGATOR NOTE · ') + String(x.n.by || '').toUpperCase(), col, 0.8); x.lines.forEach((l, i) => T(M + c1 + 11, yy + 14 + i * 11, 8.6, l, x.n.kind === 'challenge' ? '#2a2840' : C.greenInk)); yy += nh + 3; }
        const lc = /VERIFIED/.test(f.label) ? C.green : /AI FINDING|NEEDS REVIEW|ESTIMATE|CHALLENGED/.test(f.label) ? C.lavD : '#5c5c6b';
        ll.forEach((l, i) => T(M + c1 + c2 + 4, y + 11 + i * 10, 7, l, lc, 0.8));
        y += h; L(M, y - 2, PW - M, y - 2, '#ececf2', 0.5);
      }
      y += 6;
    }
  }
  // footer on every page (needs the page count)
  pages.forEach((o, i) => { ops = o; L(M, PH - 58, PW - M, PH - 58, C.soft, 0.5);
    const fpl = wrap('Report fingerprint (SHA-256): ' + (R.fingerprint || 'created when the report is issued'), 7.2, CW - 80); fpl.forEach((l, k) => T(M, PH - 46 + k * 9, 7.2, l, '#7a7a88'));
    T(M, PH - 46 + fpl.length * 9, 7.2, R.exportLine, '#7a7a88'); const pg = `Page ${i + 1} of ${pages.length}`; T(PW - M - width(pg, 7.5), PH - 46, 7.5, pg, '#7a7a88'); });
  // assemble
  const objs = []; const add = (s) => { objs.push(s); return objs.length; };
  const font = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const pagesId = objs.length + pages.length * 2 + 1; const kids = [];
  for (const o of pages) { const content = Buffer.from(o.join('\n'), 'latin1'); const cid = add(`<< /Length ${content.length} >>\nstream\n${content.toString('latin1')}\nendstream`);
    kids.push(add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PW} ${PH}] /Resources << /Font << /F1 ${font} 0 R >> >> /Contents ${cid} 0 R >>`)); }
  const pid = add(`<< /Type /Pages /Kids [${kids.map((k) => k + ' 0 R').join(' ')}] /Count ${kids.length} >>`); if (pid !== pagesId) throw new Error('pdf layout');
  const info = add(`<< /Title (${esc(enc(R.reportNo + ' v' + R.version))}) /Producer (Liberty Guard DFIP) /CreationDate (D:${new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z) >>`);
  const cat = add(`<< /Type /Catalog /Pages ${pid} 0 R >>`);
  let body = '%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'; const offs = [];
  objs.forEach((o, i) => { offs.push(Buffer.byteLength(body, 'latin1')); body += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = Buffer.byteLength(body, 'latin1'); body += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('');
  body += `trailer\n<< /Size ${objs.length + 1} /Root ${cat} 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(body, 'latin1');
}
module.exports = { renderCDFIR, wrap, width };
