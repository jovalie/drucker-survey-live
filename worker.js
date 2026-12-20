/**
 * Digital Drucker live evaluation dashboard — aggregated, password-gated, no PII.
 * Routes:
 *   GET  /drucker            login form or dashboard (cookie auth)
 *   POST /drucker/login      password login (TEAM_PASS secret)
 *   GET  /drucker/logout     clear cookie
 *   GET  /drucker/data       JSON metrics (cookie auth)
 *   POST /drucker/refresh    pull fresh Qualtrics export now (cookie auth)
 *   cron (every 5 minutes)     same as refresh, if QUALTRICS_TOKEN set
 * Data policy: raw responses are sanitized to ~40 numeric/bucketed fields plus
 * the free-text answers (`fr`, verbatim, shown to the team in the page/export);
 * IP, geolocation, Response IDs, completion codes, names and timestamps are one-way hashed or dropped before storage.
 */
const COOKIE = "drucker_team";
// Survey IDs and the cookie salt are Worker secrets (QUALTRICS_SURVEY_IDS, COOKIE_SALT),
// not source code: the main survey id is the first comma-separated entry.
const surveyIds = env => (env.QUALTRICS_SURVEY_IDS || "").split(",").map(x => x.trim()).filter(Boolean);
const API = "https://cgu.co1.qualtrics.com/API/v3";

// ---------- auth ----------
async function sha256hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function expectedCookie(env) { return sha256hex((env.COOKIE_SALT || "") + (env.TEAM_PASS || "")); }
async function authed(req, env) {
  const m = (req.headers.get("Cookie") || "").match(new RegExp(COOKIE + "=([a-f0-9]{64})"));
  return m && m[1] === (await expectedCookie(env));
}
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...headers } });

// ---------- csv + sanitize ----------
function csvParse(text) {
  const rows = []; let row = [], field = "", inQ = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQ) {
      if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else inQ = false; }
      else field += c;
    } else if (c === '"') inQ = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || (c === "\r" && text[i + 1] === "\n")) {
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = []; if (c === "\r") i++;
    } else field += c;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}
const numLead = v => { // "3 = Neither" | "-2" | "1 = Very uninterested" -> number | null
  if (v == null) return null;
  const t = String(v).trim();
  if (/unable/i.test(t)) return null;
  const m = t.match(/^(-?\d+(?:\.\d+)?)/);
  return m ? parseFloat(m[1]) : null;
};
const yesNo = v => { // "Yes…" / "No…" -> 1 / 0 | null
  const t = String(v || "").trim().toLowerCase();
  if (t.startsWith("yes")) return 1;
  if (t.startsWith("no")) return 0;
  return null;
};
const ROLE_OK = "an ai-generated guide discussing peter drucker";
const roleCorrect = v => {
  const t = String(v || "").trim().toLowerCase();
  return t ? (t.includes(ROLE_OK) ? 1 : 0) : null;
};
async function sanitizeRecord(r, src = "main") { // r is a raw CSV row array (identical layout in both survey copies)
  const n = i => numLead(r[i]);
  const nums = (a, b) => Array.from({ length: b - a + 1 }, (_, k) => n(a + k));
  const id = await sha256hex(String(r[8] || "")); // Response ID -> one-way, dedup only
  return {
    v: 1, id,
    date: String(r[0] || "").slice(0, 10),
    finished: /^true/i.test(String(r[6])) ? 1 : 0,
    dur: numLead(r[5]),
    age: String(r[19] || "").trim(),
    aias: nums(20, 23), fam: n(24), intPre: n(25), watch: yesNo(r[26]),
    und: n(27), sv: [n(30), n(31)], rel: [n(32), n(33)], intPost: n(34),
    intent: [n(35), n(36)], attr1: n(37),
    eerie: nums(38, 46), like: nums(48, 52),
    exp: nums(54, 59), integ: nums(60, 63), ben: nums(64, 67), glob: n(68),
    eng: nums(70, 72), enjoy: nums(73, 76),
    vNat: n(77), vClear: n(78), pace: n(79), uzz: n(80),
    role: roleCorrect(r[82]), pass: yesNo(r[83]), willing: n(84),
    fr: [r[28], r[29], r[47], r[53], r[69], r[81], r[85]].map(x => String(x || "").trim().slice(0, 2000)),
    src,
  };
}
// CSV from Qualtrics export: [importIds(meta json)-lines?] rows[0]=question, rows[1]=item, rows[2]+=data OR data may start directly.
function csvRowsToRecords(text) {
  const rows = csvParse(text);
  const data = [];
  for (const row of rows) {
    if (!row.length || !row[0]) continue;
    const first = String(row[0]).trim();
    if (first.startsWith("{")) continue; // importId metadata line
    if (row.length < 86) continue;
    if (!String(row[8] || "").trim()) continue; // Response ID required (also used for one-way dedup)
    if (String(row[2]).trim().toLowerCase() === "survey preview") continue; // drop preview/test submissions (2026-12-09)
    if (String(row[15] || "").trim().toLowerCase() === "preview") continue;
    if (!/^\s*\d{4}-\d{2}-\d{2}/.test(String(row[0] || ""))) continue; // data rows start with a StartDate (age buckets changed; header rows don't match)
    data.push(row);
  }
  return data;
}
// ---------- metrics ----------
const sum = xs => xs.reduce((a, b) => a + b, 0);
const defined = xs => xs.filter(x => x != null);
const mean = xs => { const d = defined(xs); return d.length ? sum(d) / d.length : null; };
function corrOf(cols) { // complete-case correlation matrix
  const k = cols.length, n = cols[0].length, means = cols.map(mean), sds = cols.map(sd);
  const C = Array.from({ length: k }, () => Array(k).fill(1));
  for (let i = 0; i < k; i++) for (let j = i + 1; j < k; j++) {
    if (sds[i] === 0 || sds[j] === 0) { C[i][j] = C[j][i] = 0; continue; }
    let s = 0; for (let t = 0; t < n; t++) s += (cols[i][t] - means[i]) * (cols[j][t] - means[j]);
    C[i][j] = C[j][i] = s / ((n - 1) * sds[i] * sds[j]);
  }
  return C;
}
function omegaPCA(itemRows, minN) { // McDonald's omega-total, approx: loadings = first PC of the correlation matrix
  const used = itemRows.filter(r => r.every(x => x != null));
  if (used.length < (minN || 10) || used[0].length < 2) return null;
  const k = used[0].length;
  const cols = []; for (let j = 0; j < k; j++) cols.push(used.map(r => r[j]));
  const C = corrOf(cols);
  let v = cols.map((_, j) => 0.6 + j / k);
  for (let it = 0; it < 500; it++) {
    const w = C.map(row => row.reduce((a, x, j) => a + x * v[j], 0));
    const nrm = Math.hypot(...w) || 1;
    v = w.map(x => x / nrm);
  }
  const w = C.map(row => row.reduce((a, x, j) => a + x * v[j], 0));
  let lam = 0; for (let i = 0; i < k; i++) lam += v[i] * w[i];
  const sql = Math.sqrt(Math.max(lam, 0));
  let sumL = 0, sumUn = 0;
  for (let j = 0; j < k; j++) { const ld = v[j] * sql; sumL += ld; sumUn += Math.max(0, 1 - ld * ld); }
  const t = sumL * sumL;
  if (t === 0) return null;
  return t / (t + sumUn);
}
const sd = xs => { const d = defined(xs); if (d.length < 2) return null; const m = sum(d) / d.length; return Math.sqrt(sum(d.map(x => (x - m) ** 2)) / (d.length - 1)); };
const rowMeans = rows => rows.map(r => { const d = defined(r); return d.length === r.length ? sum(r) / r.length : (d.length ? sum(d) / d.length : null); });
function alpha(items, minN) { // items: array of item-arrays; minN lowers the gate for exploratory display only
  if (!items.length || !items[0]) return null;
  const k = items[0].length;
  const used = items.filter(it => it.every(x => x != null));
  if (used.length < (minN || 10)) return null; // publication gate: alpha meaningless below n=10
  const vars = used[0].map((_, j) => { const d = used.map(it => it[j]); const m = sum(d) / d.length; return sum(d.map(x => (x - m) ** 2)) / (d.length - 1); });
  const rowSums = used.map(it => sum(it));
  const mT = sum(rowSums) / rowSums.length;
  const varT = sum(rowSums.map(x => (x - mT) ** 2)) / (rowSums.length - 1);
  if (varT === 0) return null;
  return (k / (k - 1)) * (1 - sum(vars) / varT);
}
function dist(records, key, buckets) {
  const out = buckets.map(b => [b, 0]);
  for (const r of records) { const i = buckets.indexOf(String(r[key])); if (i >= 0) out[i][1]++; }
  return out;
}
function ageDist(records) {
  const order = ["18 - 24", "25 - 34", "35 - 44", "45 or older"];
  const counts = new Map();
  const label = a => /prefer not to share/i.test(a) ? "Prefer not to say (18+)" : (a || "(missing)");
  for (const r of records) { const a = label(String((r.age || "")).trim()); counts.set(a, (counts.get(a) || 0) + 1); }
  const out = order.filter(b => counts.has(b)).map(b => [b, counts.get(b)]);
  for (const [k, v] of counts) if (!order.includes(k)) out.push([k, v]);
  return out;
}
function computeMetrics(records) {
  const n = records.length;
  const aiasRow = rowMeans(records.map(r => r.aias));
  const eerieRow = rowMeans(records.map(r => r.eerie));
  const eerie4 = rowMeans(records.map(r => r.eerie.slice(0, 4)));
  const spine5 = rowMeans(records.map(r => r.eerie.slice(4)));
  const likeRow = rowMeans(records.map(r => r.like));
  const expRow = rowMeans(records.map(r => r.exp));
  const integRow = rowMeans(records.map(r => r.integ));
  const benRow = rowMeans(records.map(r => r.ben));
  const engRow = rowMeans(records.map(r => r.eng));
  const enjoyRev = records.map(r => r.enjoy.map((x, i) => (i < 2 && x != null ? -x : x))); // items 1-2 reverse
  const enjoyRow = rowMeans(enjoyRev);
  const deltas = records.map(r => (r.intPre != null && r.intPost != null ? r.intPost - r.intPre : null)).filter(x => x != null);
  const pct = xs => defined(xs).length ? 100 * mean(defined(xs)) : null;
  const boxOf = (label, description, vals, lo, hi) => {
    const u = defined(vals); if (!u.length) return null;
    const s = [...u].sort((a, b) => a - b);
    const q = p => { if (s.length === 1) return s[0]; const h = (s.length - 1) * p, i = Math.floor(h), fr = h - i; return s[i] + fr * (s[i + 1] - s[i]); };
    return { label, description, n: s.length, lo, hi, min: s[0], q1: q(0.25), med: q(0.5), q3: q(0.75), max: s[s.length - 1] };
  };
  const FQ = [
    { label: 'Content — Main Idea (Required)', q: 'In one or two sentences, explain the main idea of the video in your own words. If you are unsure, please say so.' },
    { label: 'Content — Transfer (Required)', q: 'Describe a real or hypothetical situation in your life, work, or studies where one idea from the video could apply. Explain how the idea applies. If you cannot identify an example, please say so.' },
    { label: 'Perception — Follow-Up (Optional)', q: 'What features or moments most influenced these impressions? (Optional)' },
    { label: 'Perception — Help/Hinder (Optional)', q: 'What aspects of the instructor made the video more or less comfortable or enjoyable to watch? Please mention a specific moment if possible. (Optional)' },
    { label: 'Trust — Follow-Up (Optional)', q: 'What in the video most influenced your confidence, or lack of confidence, in the information presented? (Optional)' },
    { label: 'Voice — Follow-Up (Optional)', q: 'Did anything about the voice make the explanation easier or harder to follow? (Optional)' },
    { label: 'Closing — Catch-All (Optional)', q: 'Is there anything else you would like us to know about the explanation, the instructor, or your experience completing the survey? (Optional)' }
  ];
  const free = FQ.map((def, qi) => ({ ...def, answers: records.map(r => ({ ref: r.id.slice(0, 6), date: r.date, age: r.age, text: ((r.fr || [])[qi] || '').trim() })).filter(a => a.text) }));
  const boxes = [
    boxOf('AIAS-4 Attitudes', 'Per-respondent AIAS-4 mean, 5-point (Grassini 2023).', aiasRow, 1, 5),
    boxOf('Eeriness Index', 'Per-respondent eeriness index, −3..+3.', eerieRow, -3, 3),
    boxOf('Likeability (Godspeed III)', 'Per-respondent likeability mean, −3..+3.', likeRow, -3, 3),
    boxOf('METI Expertise', 'Per-respondent expertise mean, −3..+3.', expRow, -3, 3),
    boxOf('METI Integrity', 'Per-respondent integrity mean, −3..+3.', integRow, -3, 3),
    boxOf('METI Benevolence (Excl. Glob)', 'Per-respondent benevolence mean (global item excluded), −3..+3.', benRow, -3, 3),
    boxOf('ASAQ Engagement', 'Per-respondent ASAQ engagement mean, −3..+3.', engRow, -3, 3),
    boxOf('ASAQ Enjoyment', 'Per-respondent ASAQ enjoyment mean (items 1–2 reversed), −3..+3.', enjoyRow, -3, 3),
    boxOf('Interest Before', 'Pre-video single item, 1 = very uninterested … 5 = very interested.', records.map(r => r.intPre), 1, 5),
    boxOf('Interest After', 'Post-video single item, 1..5.', records.map(r => r.intPost), 1, 5),
    boxOf('Interest Δ (Post − Pre)', 'Change score per respondent.', deltas, -4, 4),
    boxOf('Voice Naturalness', '−3 = very unnatural … +3 = very natural.', records.map(r => r.vNat), -3, 3),
    boxOf('Voice Clarity', '−3 = very distorted … +3 = very clear.', records.map(r => r.vClear), -3, 3),
    boxOf('Pace', '0 = about right; negative = too slow, positive = too fast.', records.map(r => r.pace), -3, 3),
    boxOf('Ease of Understanding', '0 = very difficult … 3 = very easy.', records.map(r => r.uzz), 0, 3),
    boxOf('Understanding (und_1)', 'Single item, −3..+3.', records.map(r => r.und), -3, 3),
    boxOf('Willing to Interact Live', 'Single item, 1 = very unlikely … 5 = very likely.', records.map(r => r.willing), 1, 5),
    boxOf('SIS Value (sv Mean)', 'Mean of the 2 attainment-value items, −3..+3.', records.map(r => mean(r.sv)), -3, 3),
    boxOf('SIS Relevance Mean', 'Mean of the 2 relevance items (Linnenbrink-Garcia 2010), −3..+3.', records.map(r => mean(r.rel)), -3, 3),
    boxOf('Intention to Watch Another', 'Single item, −3..+3.', records.map(r => r.intent[0]), -3, 3)
  ].filter(Boolean);
  const dayMap = {};
  for (const r of records) { if (r.date) dayMap[r.date] = (dayMap[r.date] || 0) + 1; }
  let acc = 0;
  const cum = Object.keys(dayMap).sort().map(k => { acc += dayMap[k]; return { d: k, n: dayMap[k], c: acc }; });
  return {
    n, generated: new Date().toISOString(), free, boxes, cum,
    finished: sum(records.map(r => r.finished)),
    avgDurMin: mean(records.map(r => r.dur)) != null ? mean(records.map(r => r.dur)) / 60 : null,
    age: ageDist(records).filter(([, c]) => c > 0),
    aias: { mean: mean(aiasRow), sd: sd(aiasRow), alpha: alpha(records.map(r => r["aias"])), omega: omegaPCA(records.map(r => r["aias"])) },
    familiarity: dist(records, "fam", ["1", "2", "3", "4", "5"]).filter(([, c]) => c > 0),
    intPre: { mean: mean(records.map(r => r.intPre)), sd: sd(records.map(r => r.intPre)) },
    intPost: { mean: mean(records.map(r => r.intPost)), sd: sd(records.map(r => r.intPost)) },
    intDelta: { mean: mean(deltas), sd: sd(deltas), n: deltas.length, up: deltas.filter(d => d > 0).length, same: deltas.filter(d => d === 0).length, down: deltas.filter(d => d < 0).length, upMean: mean(deltas.filter(d => d > 0)) },
    und: { mean: mean(records.map(r => r.und)), sd: sd(records.map(r => r.und)) },
    sv: { item1: mean(records.map(r => r.sv[0])), item2: mean(records.map(r => r.sv[1])) },
    rel: { item1: mean(records.map(r => r.rel[0])), item2: mean(records.map(r => r.rel[1])), mean: mean(records.flatMap(r => r.rel)), alpha: alpha(records.map(r => r["rel"])), omega: omegaPCA(records.map(r => r["rel"])) },
    intent: { watchAgain: mean(records.map(r => r.intent[0])), readDrucker: mean(records.map(r => r.intent[1])), attr: mean(records.map(r => r.attr1)) },
    eerie: { index: mean(eerieRow), sd: sd(eerieRow), eerie4: mean(eerie4), spine5: mean(spine5), alpha: alpha(records.map(r => r["eerie"])), omega: omegaPCA(records.map(r => r["eerie"])),
      eerie4Alpha: alpha(records.map(r => r.eerie.slice(0, 4))), eerie4Omega: omegaPCA(records.map(r => r.eerie.slice(0, 4))),
      spineAlpha: alpha(records.map(r => r.eerie.slice(4))), spineOmega: omegaPCA(records.map(r => r.eerie.slice(4))) },
    like: { mean: mean(likeRow), sd: sd(likeRow), alpha: alpha(records.map(r => r["like"])), omega: omegaPCA(records.map(r => r["like"])) },
    meti: {
      expertise: { mean: mean(expRow), sd: sd(expRow), alpha: alpha(records.map(r => r["exp"])), omega: omegaPCA(records.map(r => r["exp"])) },
      integrity: { mean: mean(integRow), sd: sd(integRow), alpha: alpha(records.map(r => r["integ"])), omega: omegaPCA(records.map(r => r["integ"])), lowAlpha: alpha(records.map(r => r["integ"]), 3), lowOmega: omegaPCA(records.map(r => r["integ"]), 3), lowN: records.map(r => r["integ"]).filter(it => it.every(x => x != null)).length },
      benevolence: { mean: mean(benRow), sd: sd(benRow), alpha: alpha(records.map(r => r["ben"])), omega: omegaPCA(records.map(r => r["ben"])), lowAlpha: alpha(records.map(r => r["ben"]), 3), lowOmega: omegaPCA(records.map(r => r["ben"]), 3), lowN: records.map(r => r["ben"]).filter(it => it.every(x => x != null)).length, glob: mean(records.map(r => r.glob)) },
    },
    asaq: { engagement: { mean: mean(engRow), sd: sd(engRow), alpha: alpha(records.map(r => r["eng"])), omega: omegaPCA(records.map(r => r["eng"])) }, enjoyment: { mean: mean(enjoyRow), sd: sd(enjoyRow), alpha: alpha(enjoyRev), omega: omegaPCA(enjoyRev) } },
    attentionPct: pct(records.map(r => r.watch)),
    rolecheckPct: pct(records.map(r => r.role)),
    passagesYesPct: pct(records.map(r => r.pass)),
    willing: { mean: mean(records.map(r => r.willing)), sd: sd(records.map(r => r.willing)) },
    voice: { natural: mean(records.map(r => r.vNat)), clear: mean(records.map(r => r.vClear)), understand: mean(records.map(r => r.uzz)), paceMean: mean(records.map(r => r.pace)) },
  };
}
// ---------- qualtrics export pull ----------
async function pullExport(env, surveyId) {
  const token = env.QUALTRICS_TOKEN; if (!token) return { ok: false, error: "QUALTRICS_TOKEN not set" };
  const hdr = { headers: { "Content-Type": "application/json", "X-API-TOKEN": token } };
  const start = await fetch(API + "/responseexports", { method: "POST", ...hdr, body: JSON.stringify({ format: "csv", surveyId }) });
  const startJ = await start.json();
  const exportId = startJ?.result?.id; if (!exportId) return { ok: false, error: "export start failed", detail: startJ };
  for (let i = 0; i < 30; i++) {
    await new Promise(r => setTimeout(r, 2000));
    const st = await fetch(API + "/responseexports/" + exportId, { headers: { "X-API-TOKEN": token } });
    const stJ = await st.json();
    const p = stJ?.result?.percentComplete;
    if (p === 100) {
      const file = await fetch(API + "/responseexports/" + exportId + "/file", { headers: { "X-API-TOKEN": token } });
      const buf = await file.arrayBuffer();
      return { ok: true, csvText: atob(String.fromCharCode(...new Uint8Array(buf))) };
    }
  }
  return { ok: false, error: "export timed out" };
}
async function refresh(env) {
  const recs = [];
  const sids = surveyIds(env);
  for (const sid of sids) {
    const p = await pullExport(env, sid);
    if (!p.ok) return p;
    for (const r of csvRowsToRecords(p.csvText)) recs.push(await sanitizeRecord(r, sid === sids[0] ? "main" : "nc"));
  }
  // merge by id
  const kv = env.DRUCKER;
  const existing = JSON.parse((await kv.get("records")) || "[]");
  const byId = new Map(existing.map(r => [r.id, r]));
  for (const r of recs) byId.set(r.id, r);
  const merged = [...byId.values()];
  await kv.put("records", JSON.stringify(merged));
  await kv.put("meta", JSON.stringify({ lastRefresh: new Date().toISOString(), count: merged.length }));
  return { ok: true, total: merged.length };
}
// ---------- html ----------
const STYLE = `body{font-family:Georgia,serif;background:#f7f5f0;color:#222;margin:0}
header{background:#1f2a44;color:#f7f5f0;padding:1.2rem 2rem}h1{margin:0;font-size:1.4rem}
.sub{opacity:.8;font-size:.85rem;margin-top:.3rem}
main{max-width:1100px;margin:0 auto;padding:1.5rem 2rem}
.note{font-size:.8rem;color:#555;border-left:3px solid #b9a76b;padding:.5rem .8rem;background:#fffdf5;margin:1rem 0;line-height:1.5}.note summary{cursor:pointer;font-weight:600;color:#3a4a6b}.note[open] summary{margin-bottom:.35rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:.75rem;margin:1rem 0}
.card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:.7rem .8rem}
.card .k{font-size:.72rem;color:#666;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:1.5rem;font-weight:bold}.card .s{font-size:.75rem;color:#777}
.desc{display:block;font-size:.72rem;color:#666;font-weight:normal;margin-top:.25rem;line-height:1.4}
.litgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:.5rem;margin:.6rem 0 .2rem}
.lit{display:block;background:#fff;border:1px solid #cfc9b4;border-left:3px solid #1f2a44;border-radius:6px;padding:.5rem .7rem;text-decoration:none;color:#1f2a44;font-size:.78rem;line-height:1.45}
.lit small{display:block;color:#667;font-size:.7rem;margin-top:.15rem}
h2{border-bottom:2px solid #1f2a44;padding-bottom:.2rem;font-size:1.05rem;margin-top:1.6rem}
table{border-collapse:collapse;width:100%;font-size:.85rem;background:#fff;margin:.5rem 0}
th,td{border:1px solid #e3e0d8;padding:.4rem .5rem;text-align:left;vertical-align:top}th{background:#efeee9}
th a.rel{color:inherit;text-decoration:underline dotted;text-underline-offset:2px}th a.rel:hover{background:#e8e4d8}
tr:nth-child(even)td{background:#faf9f6}
.bar{background:#1f2a44;height:10px;border-radius:5px;display:inline-block;vertical-align:middle}
.dim{opacity:.38;cursor:help}.boxes{display:flex;flex-direction:column;gap:.15rem;background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:.6rem 1rem;margin-bottom:.5rem}.boxrow{display:grid;grid-template-columns:minmax(180px,260px) 200px 1fr;gap:.6rem;align-items:center;font-size:.82rem;border-top:1px solid #eee;padding:.28rem 0}.free-wrap{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:.8rem 1rem;margin-bottom:.5rem}.fq{border-top:1px solid #eee;padding:.6rem 0 .2rem}.fq:first-child{border-top:none;padding-top:0}.fq-q{color:#444;font-style:italic;font-size:.8rem;margin:.15rem 0 .35rem}.fq .ans{background:#f7f7f9;border:1px solid #e7e7ec;border-radius:6px;padding:.5rem .7rem;margin:.3rem 0;font-size:.85rem;white-space:pre-wrap}.fq .ans small{color:#888;font-size:.7rem}
.boxrow:first-child{border-top:none}.boxcap{color:#555;font-size:.72rem}svg .bx{fill:#d8e0ef;stroke:#1f2a44;stroke-width:1.4}
.chartbox{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:.7rem .9rem .5rem;margin:0 0 .7rem}.chartk{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:.15rem}.kicker{font-size:.68rem;letter-spacing:.12em;text-transform:uppercase;color:#1f2a44;font-weight:700}.goal{font-size:.74rem;color:#666}.chartcap{display:flex;justify-content:space-between;color:#777;font-size:.7rem;margin-top:.15rem}.chartline{fill:none;stroke:#1f2a44;stroke-width:2.25;stroke-linejoin:round;stroke-linecap:round}.chartarea{fill:rgba(31,42,68,.07)}.chartdot{fill:#fff;stroke:#1f2a44;stroke-width:1.4}.chartlbl{font-size:11px;fill:#1f2a44;font-weight:700}.chartaxis{stroke:#d8d5cc;stroke-width:1}
@media(max-width:820px){.boxrow{grid-template-columns:1fr}}
button{background:#1f2a44;color:#fff;border:0;border-radius:6px;padding:.45rem 1rem;cursor:pointer;font-size:.8rem}
form.inline{display:inline}
.err{color:#a33;font-size:.85rem}`;
const LOGIN = err => `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Drucker Survey — Team</title><style>${STYLE}</style>
<form class=login method=post action="/drucker/login" style="max-width:340px;margin:6rem auto;background:#fff;padding:2rem;border-radius:10px;border:1px solid #ddd"><h2>Digital Drucker — Evaluation Dashboard</h2>
<input type=password name=pass placeholder="Team password" autofocus required style="width:100%;padding:.6rem;margin:.6rem 0;box-sizing:border-box"><br>
<button type=submit>Enter</button>${err ? `<p class=err>${err}</p>` : ""}</form>`;
const PAGE = `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Digital Drucker — Live Results</title><style>${STYLE}</style>
<header><h1>Digital Drucker — Live Evaluation Results</h1><div class=sub id=hdr>Loading…</div>
<div style="margin-top:.4rem"><a href=/drucker/export.jsonl download style="color:#fff;border:1px solid rgba(255,255,255,.45);border-radius:6px;padding:.45rem .8rem;font-size:.8rem;text-decoration:none;opacity:.92;margin-right:.4rem">Export JSONL</a><button id=refreshBtn style="font-size:.8rem">Refresh</button> <button id=qualityBtn style="font-size:.8rem;background:#3a4a6b">Quality filter</button></div></header><main>
<div class=chartbox><div class=chartk><span class=kicker>Responses to Date</span><span class=goal id=chart-goal></span></div><svg id=chart-svg viewBox="0 0 720 168" style="width:100%;height:auto;display:block" role="img" aria-label="Cumulative responses by date"></svg><div class=chartcap><span id=chart-first></span><span id=chart-last></span></div></div>
<details class=note><summary>About this view</summary>Aggregate-only team view. No names, IPs or completion codes are stored; the free-text answers are shown and included in the JSONL export. It includes responses from both copies of the evaluation (main and the “(no completion code)” copy); the quality filter excludes <span id=note-excl>4</span> low-quality responses flagged in team review (near-zero-effort answers, and one answered after an 18-hour tab-left-open). Treat the no-code copies as pilot data, not as a validated sample. “Refresh” pulls the latest Qualtrics export (5-minute auto-sync when the API token is configured). Box plots show the five-number summary per metric (team view). “Export JSONL” downloads the sanitized record-level fields (no IPs, geo or completion codes); it includes the free-text answers shown below — treat the file as team-only. This is not yet a validated sample (n target ≥ 40).</details>
<div class=grid id=kpis></div>
<h2>Interest in Drucker, Before → After the Video</h2><table id=tbl-interest></table>
<h2>Scale Scores (Mean ± SD; Publication Gate α ≥ .70, Reported Only at n ≥ 10)</h2><table id=tbl-scales></table>
<h2>Present-Moment Engagement (ASAQ, Viewer Wording)</h2><table id=tbl-asaq></table>
<h2>Distributions</h2><table id=tbl-dist></table>
<h2>Spread (Five-Number Summary, n = <span id=spread-n></span>)</h2><div id=tbl-boxes class=boxes></div>
<h2>Publication-Ready Metric Set (Computed Live; Formulas and Gates)</h2>
<table><thead><tr><th>Metric</th><th>Instrument / Formula</th><th>Publication Gate</th><th>Live Value</th></tr></thead><tbody id=tbl-pub></tbody></table>
<h2>Free Response (Verbatim; Team View Only)</h2><div id=tbl-free class=free-wrap></div>
<h2>Method Notes</h2><ul>
<li>Eeriness pairs: Ho &amp; MacDorman (2017), reproduced with the published duplicate “Predictable” anchors; −3…+3 is a relabel of the published 7-point metric. Index = mean of 9; subfactors eerie (items 1–4) and spine-tingling (items 5–9).</li>
<li>Likeability pairs: Godspeed III (Bartneck et al. 2009), published 5-point → −3…+3 relabel; disclose in methods.</li>
<li>METI: expertise / integrity / benevolence (Hendriks, Kienhues &amp; Bromme 2015; α .91 / .82 / .90); “unable to judge” coded missing; global trust item excluded from scoring.</li>
<li>ASAQ engagement/enjoyment: Fitrianie et al. 2025, viewer-wording adaptation; enjoyment items 1–2 reverse-coded before averaging.</li>
<li>AIAS-4 (Grassini 2023): 10→5-point relabel; report mean ± SD; RQ5 skeptic test = split at median/thirds.</li>
<li>Interest change = post − pre (single items, Hidi &amp; Renninger 2006); report as single-item change, not a latent construct.</li>
<li>SIS value items reworded class → video; the two value items are reported individually (single items, no α/ω); the 2-item relevance mean carries α and ω in the Scale Scores table.</li>
<li>Eeriness subfactors (Ee_1–4, Ee_5–9) carry their own α/ω in the Scale Scores table; their sum of items, not the subfactor means, is what the index averages.</li>
<li>Reliability = Cronbach’s α and McDonald’s ω (total), ω estimated from the first principal component (PCA-1) of the correlation matrix on complete cases — a planning-stage estimate, not a factor-based ω from a full EFA. Both gated at n &lt; 10 (shown pale, hover for the note). METI integrity and benevolence have too few complete cases, so they are shown with their n and marked “below gate” rather than blanked; do not describe them as passing α ≥ .70.</li>
<li>Box plots render the five-number summary (min, Q1, median, Q3, max; quartiles via type-7 linear interpolation) of each continuous metric. At n = 4 the whiskers are individual respondents; descriptive only, team view.</li>
<li>n &lt; 10 ⇒ α and ω shown as “— n&lt;10” (not estimable); n &lt; 40 ⇒ descriptive only, no inferential claims.</li>
<li>“Responses to Date” chart counts sanitized responses per day (cumulative); nothing is added or imputed, main and “(no completion code)” copies included — same population as “N” above.</li>
<li>Published norms/cut-offs from validation studies do <u>not</u> transfer across these adaptations; compare to the midpoint (0) or before/after only.</li></ul>
<h2>Literature Review</h2>
<div class=litgrid>
<a class=lit href="https://www.sciencedirect.com/science/article/abs/pii/S0747563210001536" target="_blank" rel="noopener">Ho, C.-C. &amp; MacDorman, K. F. — Revisiting the uncanny valley theory: Developing and validating an alternative to the Godspeed indices<small>Computers in Human Behavior, 2011 | Eeriness Index | cited on this page as “Ho &amp; MacDorman”</small></a>
<a class=lit href="https://doi.org/10.1007/s12369-008-0001-3" target="_blank" rel="noopener">Bartneck, C., Kulić, D., Croft, E. &amp; Zoghbi, S. — Measuring the anthropomorphism, animacy, likeability, perceived intelligence and perceived safety of robots<small>International Journal of Social Robotics, 2009 | Godspeed III (Likeability)</small></a>
<a class=lit href="https://doi.org/10.1371/journal.pone.0139309" target="_blank" rel="noopener">Hendriks, F., Kienhues, D. &amp; Bromme, R. — Measuring laypeople’s trust in experts in a digital age: The Münster Epistemic Trustworthiness Inventory (METI)<small>PLOS ONE, 2015 | Expertise / Integrity / Benevolence</small></a>
<a class=lit href="https://www.sciencedirect.com/science/article/pii/S1071581925000394" target="_blank" rel="noopener">Fitrianie, S., Bruijnes, M., Abdulrahman, A. &amp; Brinkman, W.-P. — The Artificial Social Agent Questionnaire (ASAQ)<small>International Journal of Human-Computer Studies, 2025 | Engagement / Enjoyment</small></a>
<a class=lit href="https://www.frontiersin.org/journals/psychology/articles/10.3389/fpsyg.2023.1191628/full" target="_blank" rel="noopener">Grassini, S. — Development and validation of the AI Attitude Scale (AIAS-4)<small>Frontiers in Psychology, 2023 | AI attitudes</small></a>
<a class=lit href="https://doi.org/10.1207/s15326985ep4102_4" target="_blank" rel="noopener">Hidi, S. &amp; Renninger, K. A. — The four-phase model of interest development<small>Educational Psychologist, 2006 | Interest (pre/post)</small></a>
<a class=lit href="https://doi.org/10.1016/j.cedpsych.2010.07.001" target="_blank" rel="noopener">Linnenbrink-Garcia, L., Durik, A. M., Conley, A. M., Barron, K. E., Tauer, J. M., Karabenick, S. A. &amp; Harackiewicz, J. M. — Measuring situational interest in academic domains<small>Contemporary Educational Psychology, 2010 | SIS value/relevance items</small></a>
<a class=lit href="https://doi.org/10.1186/s41239-020-00190-6" target="_blank" rel="noopener">Lange, C. &amp; Costley, J. — Improving online video lectures: learning challenges created by media presentation<small>International Journal of Educational Technology in Higher Education, 2020 | Voice / pace / understandability</small></a>
<a class=lit href="https://doi.org/10.1111/j.1467-9280.2009.02403.x" target="_blank" rel="noopener">Kang, M. J., Hsu, M., Krajbich, I. M., Loewenstein, G., McClure, S. M., Wang, J. T., &amp; Camerer, C. F. — The wick in the candle of learning: epistemic curiosity activates reward circuitry and enhances memory<small>Psychological Science, 2009 | curiosity framework (willingness to interact)</small></a>
<a class=lit href="https://artificialintelligenceact.eu/article/50/" target="_blank" rel="noopener">EU AI Act, Article 50 — Transparency obligations<small>Disclosure of AI-generated content (attention / role check rationale)</small></a>
</div>
</main><script>
const $ = id => document.getElementById(id);
const D = t => '<span class=desc>'+t+'</span>';
const storedQuality = localStorage.getItem('qualityFilter');
let clean = storedQuality === null ? true : storedQuality === '1'; // excluded by default; click to include all
let excludedCount = 4;
function qualityLabel(){ const b=$('qualityBtn'); if(b) b.textContent = clean ? 'Excluding ' + excludedCount + ' low-quality — click to include all' : 'Including all — click to exclude ' + excludedCount + ' low-quality'; }
async function load(){
  const d = await (await fetch('/drucker/data' + (clean ? '?quality=clean' : ''))).json();
  (function(){
    const svg = $('chart-svg');
    if (!svg) return;
    const series = (d.cum || []);
    const NS = 'http://www.w3.org/2000/svg';
    const mk = (t, attrs) => { const el = document.createElementNS(NS, t); for (const k in attrs) el.setAttribute(k, attrs[k]); return el; };
    const fmt = iso => { const p = iso.split('-'); return ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][+p[1]-1] + ' ' + (+p[2]); };
    const W = 720, H = 168, padL = 26, padR = 10, padT = 14, padB = 20;
    if (!series.length) { svg.innerHTML = '<text x=' + (W/2) + ' y=' + (H/2) + ' text-anchor="middle" class=chartlbl>No responses yet</text>'; return; }
    const n = series.length, maxC = Math.max(series[n-1].c, 5);
    const X = i => series.length === 1 ? (W/2) : padL + (W - padL - padR) * i / (n - 1);
    const Y = v => padT + (H - padT - padB) * (1 - v / maxC);
    svg.innerHTML = ''; // clear previous draw: load() reruns every poll and on every filter toggle
    const pts = series.map((s, i) => [X(i), Y(s.c)]);
    const area = mk('path', { class: 'chartarea', d: 'M' + pts.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' L') + ' L' + padL + ',' + Y(0).toFixed(1) + ' L' + padL + ',' + Y(0).toFixed(1) + ' Z' });
    // build area to baseline
    area.setAttribute('d', 'M' + pts.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' L') + ' L' + X(n-1).toFixed(1) + ',' + Y(0).toFixed(1) + ' L' + X(0).toFixed(1) + ',' + Y(0).toFixed(1) + ' Z');
    svg.appendChild(area);
    const line = mk('polyline', { class: 'chartline', points: pts.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' ') });
    svg.appendChild(line);
    svg.appendChild(mk('line', { class: 'chartaxis', x1: padL, y1: Y(0), x2: W - padR, y2: Y(0) }));
    for (const [i, p] of pts.entries()) { const c = mk('circle', { class: 'chartdot', cx: p[0], cy: p[1], r: 3.2 }); svg.appendChild(c); }
    const endY = pts[n-1][1];
    const end = mk('text', { class: 'chartlbl', x: pts[n-1][0] - 4, y: (endY < padT + 18 ? endY + 15 : endY - 9), 'text-anchor': n > 1 && pts[n-1][0] > W * 0.75 ? 'end' : 'middle', style: 'paint-order:stroke;stroke:#fff;stroke-width:4px;stroke-linejoin:round' });
    end.textContent = String(series[n-1].c) + ' responses';
    svg.appendChild(end);
    const maxLbl = mk('text', { class: 'chartlbl', x: padL - 4, y: padT + 4, 'text-anchor': 'end', style: 'font-weight:400;fill:#777;font-size:9px' });
    maxLbl.textContent = String(maxC);
    svg.appendChild(maxLbl);
    const zeroLbl = mk('text', { class: 'chartlbl', x: padL - 4, y: Y(0) + 3, 'text-anchor': 'end', style: 'font-weight:400;fill:#777;font-size:9px' });
    zeroLbl.textContent = '0';
    svg.appendChild(zeroLbl);
    $('chart-first').textContent = fmt(series[0].d);
    $('chart-last').textContent = fmt(series[n-1].d) + ' (today)';
    const goal = Math.max(40 - series[n-1].c, 0);
    $('chart-goal').textContent = goal === 0 ? 'n ≥ 40 reached — thank you!' : goal + ' more to reach n = 40';
  })();
  const hdr = $('hdr');
  if(!d.n){hdr.textContent='No data yet (press Refresh)';return}
  hdr.textContent = d.n + ' Responses' + (d.excluded ? ' (excluding ' + d.excluded + ' low-quality)' : '') + ' | Last Updated ' + new Date(d.generated).toLocaleString();
  if (d.excluded != null) { excludedCount = d.excluded; const ne = $('note-excl'); if (ne) ne.textContent = excludedCount; }
  qualityLabel();
  const f=(x,d=2)=>x==null?'—':(+x).toFixed(d);
  const esc=s=>String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  $('kpis').innerHTML = [
    ['n', d.n, 'Responses included: both copies of the evaluation (main + “no completion code” pilot copy). Toggle the quality filter in the header to exclude the ' + excludedCount + ' low-quality responses flagged in team review.'],
    ['Completes', d.finished + '/' + d.n, 'Responses marked Finished in Qualtrics.'],
    ['Avg Time', f(d.avgDurMin,1)+' min', 'Mean time to complete, in minutes (Qualtrics Duration).'],
    ['Interest Δ', f(d.intDelta.mean), 'Post − pre single-item interest. Scale: 1 = very uninterested, 5 = very interested. Positive = interest rose after the video.'],
    ['% Increased', d.intDelta.up + '/' + (d.intDelta.up+d.intDelta.same+d.intDelta.down), 'Respondents whose post-video interest was higher than pre-video.'],
    ['Interest Δ (Increased)', f(d.intDelta.upMean), 'Mean post − pre interest change among the ' + d.intDelta.up + ' respondents whose interest rose. Positive by definition of the subset.'],
    ['Attention Pass', f(d.attentionPct,0)+'%', 'Share who answered Yes — watched the full video and could hear the conversation.'],
    ['Role Check', f(d.rolecheckPct,0)+'%', 'Share who correctly identified the instructor as the AI-generated Drucker guide (disclosure comprehension, Q10).'],
    ['Willing Live', f(d.willing.mean), 'Single item: willingness to interact with the live avatar with your own question. Scale: 1 = very unlikely, 5 = very likely.']
  ].map(([k,v,t])=>'<div class=card><div class=k>'+k+'</div><div class=v>'+v+'</div>'+D(t)+'</div>').join('');
  $('tbl-interest').innerHTML = '<tr><th>Measure</th><th>Mean</th><th>SD</th></tr>' +
    [['Interest Before',d.intPre,'Q4, pre-video single item. Scale: 1 = very uninterested, 5 = very interested.'],['Interest After',d.intPost,'Q5, post-video, identical item and scale. The change is descriptive, not a validated score.'],['Δ (Post − Pre)',d.intDelta,'Single-item change score (Hidi & Renninger 2006). Report direction and distribution, not significance, at this n.']].map(([k,v,t])=>'<tr><td><b>'+k+'</b>'+D(t)+'</td><td>'+f(v.mean)+'</td><td>'+f(v.sd)+'</td></tr>').join('');
  const INSUF='Sample size insufficient (n < 10): reliability is not estimable at this N — treat as unreported, not as a failed check';
  const gated=x=>x==null?'<span class=dim title="'+INSUF+'">— n<10</span>':f(x,2);
  const scaleRow=(k,s,t)=>'<tr><td><b>'+k+'</b>'+D(t)+'</td><td>'+f(s.mean)+(s.sd!=null?' ± '+f(s.sd):'')+'</td><td>'+(s.single?'n/a':gated(s.alpha===undefined?null:s.alpha))+'</td><td>'+(s.single?'n/a':gated(s.omega===undefined?null:s.omega))+(s.sub?' <small class=dim title="below the n ≥ 10 gate: too few complete cases to count as a passing check">'+s.sub+'</small>':'')+'</td></tr>';
  const REL_ALPHA='<a class=rel href="https://en.wikipedia.org/wiki/Cronbach%27s_alpha" target=_blank rel="noopener noreferrer" title="Cronbach’s alpha — internal-consistency reliability of a scale (opens Wikipedia)">α</a>';
  const REL_OMEGA='<a class=rel href="https://en.wikipedia.org/wiki/Internal_consistency" target=_blank rel="noopener noreferrer" title="McDonald’s omega — internal-consistency reliability, robust without tau-equivalence (opens Wikipedia: ‘Internal consistency’)">ω</a>';
  $('tbl-scales').innerHTML = '<tr><th>Scale</th><th>Mean ± SD</th><th>'+REL_ALPHA+'</th><th>'+REL_OMEGA+'</th></tr>' +
    scaleRow('Eeriness Index (9)', {mean: d.eerie.index, sd: d.eerie.sd, alpha: d.eerie.alpha, omega: d.eerie.omega}, 'Ho & MacDorman 2017 uncanny-valley pairs, 9 items, −3..+3. Index = mean of all nine (positive = eerier). α reported only at n ≥ 10.') +
    scaleRow('Eerie 4-Item (Eeriness Subfactor)', {mean:d.eerie.eerie4, alpha:d.eerie.eerie4Alpha, omega:d.eerie.eerie4Omega}, 'Subfactor Ee_1..Ee_4 (dull–freaky, predictable–eerie, plain–weird, ordinary–supernatural). −3..+3.') +
    scaleRow('Spine-Tingling 5-Item (Eeriness Subfactor)', {mean:d.eerie.spine5, alpha:d.eerie.spineAlpha, omega:d.eerie.spineOmega}, 'Subfactor Ee_5..Ee_9 (boring–shocking, uninspiring–spine-tingling, predictable–thrilling, bland–uncanny, unemotional–hair-rising). −3..+3.') +
    scaleRow('Likeability (5)', d.like, 'Godspeed III likeability (Bartneck 2009), 5 semantic pairs, −3..+3 relabel (disclose). Positive = more likeable.') +
    scaleRow('AIAS-4 Attitudes (4)', d.aias, 'Grassini 2023 AI Attitude Scale, 10→5-point relabel, 4 items. Positive = more positive attitude toward AI.') +
    scaleRow('METI Expertise (6)', d.meti.expertise, 'Hendriks et al. 2015, 6 items, −3..+3. “Unable to judge” treated as missing. Published α .91. Positive = more expert.') +
    scaleRow('METI Integrity (4)', {mean: d.meti.integrity.mean, sd: d.meti.integrity.sd, alpha: d.meti.integrity.lowAlpha, omega: d.meti.integrity.lowOmega, sub: 'n=' + d.meti.integrity.lowN + ', below gate'}, 'Hendriks 2015, 4 items, −3..+3. Published α .82. Positive = more integrity.') +
    scaleRow('METI Benevolence (4, Excl. Glob)', {mean: d.meti.benevolence.mean, sd: d.meti.benevolence.sd, alpha: d.meti.benevolence.lowAlpha, omega: d.meti.benevolence.lowOmega, sub: 'n=' + d.meti.benevolence.lowN + ', below gate'}, 'Hendriks 2015, 4 items, −3..+3; global trust item excluded from scoring. Published α .90. Positive = more benevolent.') +
    scaleRow('SIS Relevance (2)', {mean: d.rel.mean, alpha: d.rel.alpha, omega: d.rel.omega}, 'Linnenbrink-Garcia 2010 relevance, 2 items, −3..+3. Two-item scale: α is a lower bound of the true reliability and unstable at small n — read it as indicative, not as a gate.') +
    scaleRow('Understanding (und_1)', {mean: d.und.mean, sd: d.und.sd, single: true}, 'Single item: “I understood the ideas explained in the video.” −3..+3 bipolar.') +
    '<tr><td><b>METI Glob (Trust, Info Only)</b>'+D('Global trust / source-overall item — reported for information only, excluded from benevolence scoring. −3..+3.')+'</td><td>'+f(d.meti.benevolence.glob)+'</td><td>n/a</td><td>n/a</td></tr>';
  $('tbl-asaq').innerHTML = '<tr><th>ASAQ Subscale</th><th>Mean ± SD</th><th>'+REL_ALPHA+'</th><th>'+REL_OMEGA+'</th></tr>' +
    scaleRow('Engagement (3)', d.asaq.engagement, 'ASAQ engagement, viewer wording (Fitrianie 2025), 3 items −3..+3. α gate n ≥ 10.') +
    scaleRow('Enjoyment (4, R1–2 Reversed)', d.asaq.enjoyment, 'ASAQ enjoyment, viewer wording; items 1–2 reverse-coded before averaging. 4 items −3..+3.');
  const row=(k,v,t)=>'<tr><th><b>'+k+'</b>'+D(t)+'</th><td>'+v+'</td></tr>';
  $('tbl-dist').innerHTML =
    row('Age', d.age.map(([b,c])=>esc(b)+': <b>'+c+'</b>').join(' | '), 'Self-reported age band; used to describe the sample only.') +
    row('Familiarity (1–5)', d.familiarity.map(([b,c])=>b+': <b>'+c+'</b>').join(' | '), 'Familiarity with Peter Drucker’s work. Scale: 1 = not at all familiar, 5 = very familiar.') +
    row('Voice Naturalness (−3..+3)', f(d.voice.natural), 'Voice subscale (Lange & Costley 2020). −3 = very unnatural, +3 = very natural.') +
    row('Voice Clarity (−3..+3)', f(d.voice.clear), 'Voice subscale (Lange & Costley 2020). −3 = very distorted, +3 = very clear.') +
    row('Pace (0 = About Right)', f(d.voice.paceMean), 'How fast the avatar spoke. −3 = much too slow, 0 = about right, +3 = much too fast.') +
    row('Ease of Understanding (0–3)', f(d.voice.understand), 'How easy the spoken words were to understand. 0 = very difficult, 3 = very easy.') +
    row('Intent to Watch Another', f(d.intent.watchAgain), 'Single item (intention to adopt). −3..+3.') +
    row('Intent to Read Drucker', f(d.intent.readDrucker), 'Single item (intention to adopt). −3..+3.') +
    row('Can Distinguish Drucker vs. AI Parts', f(d.intent.attr), 'The video made clear which parts were AI-generated vs. Drucker. −3..+3.') +
    row('Value: Idea Worth Learning (sv_1)', f(d.sv.item1), 'Single item (SIS attainment value, class → video reword). −3..+3.') +
    row('Value: Relates to Present Day (sv_2)', f(d.sv.item2), 'Single item (SIS attainment value). −3..+3.') +
    row('Relevance Mean (2 Items)', f(d.rel.mean), 'Mean of 2 relevance items (SI relevance, Linnenbrink-Garcia 2010). −3..+3.') +
    row('Passages Requested', f(d.passagesYesPct,0)+'%', 'Share who said they would read passages from Drucker after the video.');
  const spread = $('spread-n'); if (spread) spread.textContent = d.n;
  const svg = b => { const lo = b.lo != null ? b.lo : b.min, hi = b.hi != null ? b.hi : b.max, rng = Math.max(hi - lo, 1e-9);
    const x = v => 16 + (v - lo) * (178 - 16) / rng;
    const mid = (lo + hi) / 2, yl = 17;
    const pad = n => (n < 0 ? '−' + Math.abs(n) : String(n));
    return '<line x1=' + x(lo).toFixed(1) + ' y1=' + yl + ' x2=' + x(hi).toFixed(1) + ' y2=' + yl + ' stroke="#c9cdd6" stroke-width="1.6"/>' +
      '<line x1=' + x(b.min).toFixed(1) + ' y1=' + yl + ' x2=' + x(b.max).toFixed(1) + ' y2=' + yl + ' stroke="#1f2a44" stroke-width="2"/>' +
      '<line x1=' + x(mid).toFixed(1) + ' y1=10 x2=' + x(mid).toFixed(1) + ' y2=24 stroke="#c9cdd6" stroke-width="1.2" stroke-dasharray="2,2"/>' +
      '<line x1=' + x(b.min).toFixed(1) + ' y1=10 x2=' + x(b.min).toFixed(1) + ' y2=24 stroke="#1f2a44" stroke-width="1.4"/>' +
      '<line x1=' + x(b.max).toFixed(1) + ' y1=10 x2=' + x(b.max).toFixed(1) + ' y2=24 stroke="#1f2a44" stroke-width="1.4"/>' +
      (lo < 0 && hi > 0 ? '<text x=' + x(0).toFixed(1) + ' y=8 font-size=6 fill="#98a0ab" text-anchor=middle>0</text>' : '') +
      '<rect class=bx x=' + x(b.q1).toFixed(1) + ' y=9 width=' + Math.max(x(b.q3) - x(b.q1), 1.5).toFixed(1) + ' height=16></rect>' +
      '<line x1=' + x(b.med).toFixed(1) + ' y1=9 x2=' + x(b.med).toFixed(1) + ' y2=25 stroke="#1f2a44" stroke-width="3"/>' +
      '<text x=2 y=' + yl + ' font-size=7 fill="#667" text-anchor=start>' + pad(lo) + '</text>' +
      '<text x=188 y=' + yl + ' font-size=7 fill="#667" text-anchor=end>' + pad(hi) + '</text>'; };
  $('tbl-free').innerHTML = (d.free||[]).map(g => '<div class=fq><div><b>' + esc(g.label) + '</b> <span style="color:#888;font-size:.75rem">' + g.answers.length + ' answered</span></div><div class=fq-q>“' + esc(g.q) + '”</div>' +
    (g.answers.length ? g.answers.map(a => '<div class=ans><small>resp ' + esc(a.ref) + ' · ' + esc(a.date) + ' · age ' + esc(a.age||'?') + '</small><br>' + esc(a.text) + '</div>').join('') : '<div class=boxcap>— no answers yet</div>') + '</div>').join('');
  $('tbl-boxes').innerHTML = (d.boxes||[]).map(b =>
    '<div class=boxrow><div><b>' + b.label + '</b>' + D(b.description + ' Five-number summary.') + '</div>' +
    '<svg width="190" height="32" viewBox="0 0 190 32" role=img aria-label="box plot of ' + b.label + '">' + svg(b) + '</svg>' +
    '<div class=boxcap>min ' + f(b.min) + ' | q1 ' + f(b.q1) + ' | med ' + f(b.med) + ' | q3 ' + f(b.q3) + ' | max ' + f(b.max) + '</div></div>'
  ).join('');
  const pub = [
    ['AIAS-4 attitudes (Mean ± SD, 1–5)', 'Grassini 2023; adapt. 10→5pt', 'Report α and ω at n ≥ 10', 'Mean '+f(d.aias.mean)+' ± '+f(d.aias.sd)+(d.aias.alpha==null?' (α — n<10)':', α='+f(d.aias.alpha,2))+(d.aias.omega==null?'':', ω='+f(d.aias.omega,2))],
    ['Interest change (post − pre)', 'Hidi & Renninger 2006; single items', 'n ≥ 40 before inferential stats', f(d.intDelta.mean)+' (up '+d.intDelta.up+', same '+d.intDelta.same+', down '+d.intDelta.down+')'],
    ['Eeriness Index + 2 subfactors', 'Ho & MacDorman 2017; −3..+3 relabel', 'α ≥ .70 before averaging', f(d.eerie.index)+' ± '+f(d.eerie.sd)],
    ['Likeability (Godspeed III)', 'Bartneck 2009; 5-pt → −3..+3 relabel', 'α ≥ .70', f(d.like.mean)+' ± '+f(d.like.sd)],
    ['METI expertise / integrity / benevolence', 'Hendriks 2015; α .91 / .82 / .90', 'α ≥ .70; exclude glob; exclude “unable”', f(d.meti.expertise.mean)+' / '+f(d.meti.integrity.mean)+' / '+f(d.meti.benevolence.mean)],
    ['ASAQ engagement + enjoyment', 'Fitrianie 2025; viewer wording; R-coding', 'α ≥ .70', f(d.asaq.engagement.mean)+' / '+f(d.asaq.enjoyment.mean)],
    ['SIS value items (sv_1, sv_2) + relevance (2)', 'Linnenbrink-Garcia 2010; class → video reword', 'Report as singles; α gate for the relevance mean', f(d.sv.item1)+' / '+f(d.sv.item2)+' / '+f(d.rel.mean)],
    ['Understanding (und_1) + open-ended rubric', 'Face-valid; compare vs. open-ended score', 'Report singles', f(d.und.mean)+' ± '+f(d.und.sd)],
    ['Attention watch + role-identification check', 'EU AI Act Art. 50 disclosure; Kang 2009', 'Exclusion rule, pre-registered', f(d.attentionPct,0)+'% / '+f(d.rolecheckPct,0)+'%'],
    ['Willingness to interact with live avatar', 'Self-made; Kang curiosity framework', 'Report as single item', f(d.willing.mean)+' ± '+f(d.willing.sd)],
  ];
  $('tbl-pub').innerHTML = pub.map(([a,b,c,e])=>'<tr><td>'+a+'</td><td>'+b+'</td><td>'+c+'</td><td><b>'+e+'</b></td></tr>').join('');
}
document.getElementById('refreshBtn').addEventListener('click', async () => {
  const b = document.getElementById('refreshBtn');
  b.textContent = 'Refreshing…'; b.disabled = true;
  try { await fetch('/drucker/refresh', { method: 'POST' }); } catch (e) {}
  await load();
  b.textContent = 'Refresh'; b.disabled = false;
});
$('qualityBtn').addEventListener('click', () => { clean = !clean; localStorage.setItem('qualityFilter', clean ? '1' : '0'); load(); });
qualityLabel();
load(); setInterval(load, 15000);
</script>`;
// ---------- worker ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (path === "/drucker/login" && req.method === "POST") {
      const form = await req.formData();
      if ((form.get("pass") || "") === (env.TEAM_PASS || "")) {
        const h = await sha256hex((env.COOKIE_SALT || "") + env.TEAM_PASS);
        return new Response(null, { status: 303, headers: { Location: "/drucker", "Set-Cookie": `${COOKIE}=${h}; HttpOnly; Secure; SameSite=Strict; Path=/drucker; Max-Age=604800` } });
      }
      return new Response(LOGIN("wrong password"), { status: 200, headers: { "Content-Type": "text/html" } });
    }
    if (path === "/drucker/logout") return new Response(null, { status: 303, headers: { Location: "/drucker", "Set-Cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/drucker; Max-Age=0` } });
    if (path === "/drucker/ingest" && req.method === "POST") { /* reserved for Qualtrics webhook (key-gated) */ 
      const key = url.searchParams.get("key");
      if (!env.INGEST_KEY || key !== env.INGEST_KEY) return json({ ok: false }, 403);
      const body = await req.json().catch(() => null);
      if (!body) return json({ ok: false, error: "bad json" }, 400);
      return json({ ok: true, note: "webhook accepted (schema still being tuned); use refresh for authoritative state" });
    }
    if (!(await authed(req, env))) {
      if (path.startsWith("/drucker")) return new Response(LOGIN(null), { status: 200, headers: { "Content-Type": "text/html" } });
      return new Response("Not found", { status: 404 });
    }
    if (path === "/drucker") return new Response(PAGE, { headers: { "Content-Type": "text/html" } });
    if (path === "/drucker/data") {
      const all = JSON.parse((await env.DRUCKER.get("records")) || "[]");
      const cleanMode = url.searchParams.get("quality") === "clean";
      // low-quality per practicum team review: 18h tab-left-open response, two near-zero-effort pilot answers,
      // and a Dec 10 response with one-word free text ("Unsure"/"N/a") and no attention-check answer
      const EXCLUDE = new Set([
        "9098036d227b881d05b80efa28e19152ffee36e4606c00e71158ba1dc0012b61",
        "c3f0853bcef85165f146ed7976dbe3b379d2f3f4e42a307bf2f6f0b57f2feaec",
        "547de5408c6592f10613b95f3e5f7dd198ff83ed55337594dff7cb78672d5d41",
        "808231b4351e25af8c57334a3dbbb010c1c0e46a3f85786a9536ddb7a9854b5d",
      ]);
      const recs = cleanMode ? all.filter(r => !EXCLUDE.has(r.id)) : all;
      const out = computeMetrics(recs);
      out.excluded = all.length - recs.length;
      return json(out);
    }
    if (path === "/drucker/export.jsonl") {
      const recs = JSON.parse((await env.DRUCKER.get("records")) || "[]");
      const body = recs.map(r => JSON.stringify(r)).join("\n") + (recs.length ? "\n" : "");
      return new Response(body, { headers: { "Content-Type": "application/x-ndjson", "Content-Disposition": 'attachment; filename="drucker-records.jsonl"' } });
    }
    if (path === "/drucker/refresh" && req.method === "POST") return json(await refresh(env));
    return new Response("Not found", { status: 404 });
  },
  async scheduled(event, env, ctx) { ctx.waitUntil(refresh(env)); },
};
