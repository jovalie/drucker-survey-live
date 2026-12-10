#!/usr/bin/env python3
"""Backfill/refresh the dashboard KV store from a Qualtrics CSV export.
Usage: python3 backfill.py <export.csv|export.zip> [more files...] > records.json
Sanitizes identically to worker.js (drops IP/geo/codes). Main (SV_1MntMkJ5hCooHSC) + "(no completion code)" copy layouts are identical, so the same sanitizer applies; records carry src: 'main'|'nc'. No exclude/filter logic: all rows are included.
"""
import csv, json, re, sys, hashlib, zipfile

def num_lead(v):
    if v is None: return None
    t = str(v).strip()
    if re.search(r"unable", t, re.I): return None
    m = re.match(r"^(-?\d+(?:\.\d+)?)", t)
    return float(m.group(1)) if m else None

def yes_no(v):
    t = str(v or "").strip().lower()
    return 1.0 if t.startswith("yes") else (0.0 if t.startswith("no") else None)

ROLE_OK = "an ai-generated guide discussing peter drucker"
def role_correct(v):
    t = str(v or "").strip().lower()
    return (1.0 if ROLE_OK in t else 0.0) if t else None

def sanitize(row, src="main"):
    assert len(row) >= 86, f"unexpected layout ({len(row)} cols)"
    g = lambda i: num_lead(row[i])
    rec = {
        "v": 1,
        "id": hashlib.sha256((row[8] or "").encode()).hexdigest(),
        "date": (row[0] or "")[:10],
        "finished": 1 if str(row[6]).strip().lower() == "true" else 0,
        "dur": g(5),
        "age": str(row[19] or "").strip(),
        "aias": [g(i) for i in range(20, 24)],
        "fam": g(24), "intPre": g(25), "watch": yes_no(row[26]),
        "und": g(27), "sv": [g(30), g(31)], "rel": [g(32), g(33)],
        "intPost": g(34), "intent": [g(35), g(36)], "attr1": g(37),
        "eerie": [g(i) for i in range(38, 47)],
        "like": [g(i) for i in range(48, 53)],
        "exp": [g(i) for i in range(54, 60)],
        "integ": [g(i) for i in range(60, 64)],
        "ben": [g(i) for i in range(64, 68)], "glob": g(68),
        "eng": [g(i) for i in range(70, 73)],
        "enjoy": [g(i) for i in range(73, 77)],
        "vNat": g(77), "vClear": g(78), "pace": g(79), "uzz": g(80),
        "role": role_correct(row[82]), "pass": yes_no(row[83]), "willing": g(84),
        "fr": [(row[i] or "").strip()[:2000] for i in (28, 29, 47, 53, 69, 81, 85)],
        "src": src,
    }
    return rec

def iter_rows(path):
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            name = next(n for n in z.namelist() if n.endswith(".csv"))
            with z.open(name) as f:
                text = f.read().decode("utf-8-sig")
    else:
        text = open(path, encoding="utf-8-sig").read()
    import io
    for row in csv.reader(io.StringIO(text)):
        if not row: continue
        first = row[0].strip()
        if first.startswith("{") or not first: continue
        if len(row) < 86: continue
        if not str(row[8] if len(row) > 8 else "").strip(): continue  # Response ID required (one-way dedup)
        if not re.match(r"^\s*\d{4}-\d{2}-\d{2}", row[0] or ""): continue  # data rows start with a StartDate (age buckets changed; header rows don't match)
        if str(row[2]).strip().lower() == "survey preview": continue  # drop preview/test submissions (2026-12-09)
        if len(row) > 15 and str(row[15]).strip().lower() == "preview": continue
        yield row

all_recs = {}
for path in sys.argv[1:]:
    import os; norm = os.path.basename(path).lower().replace("+", " "); src = "nc" if "no completion code" in norm else "main"
    for row in iter_rows(path):
        rec = sanitize(row, src)
        all_recs[rec["id"]] = rec  # dedup by one-way id
print(json.dumps(list(all_recs.values())))
