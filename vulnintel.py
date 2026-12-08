#!/usr/bin/env python3
"""vulnintel — vulnerability intelligence for Sentinel (stdlib only).

Sources (public, no key needed):
  NVD CVE API 2.0   https://services.nvd.nist.gov/rest/json/cves/2.0
  CVE.org (MITRE)   https://cveawg.mitre.org/api/cve/<id>      (fallback / CNA data)
  CISA KEV          https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  FIRST EPSS        https://api.first.org/data/v1/epss (+exploit-reference enrichment, local EPSS history with jump detection)
  OSV.dev           https://api.osv.dev/v1/query            (dependency audits: requirements.txt / package-lock.json)

Commands:
  cve     CVE-ID...            NVD details: description, CVSS (v4/v3.1/v2), CWE, refs
  kev     CVE-ID...            Is it in CISA KEV? (date added, due date, ransomware use)
  kev-recent [--days N]        KEV entries added in the last N days (default 7)
  epss    CVE-ID...            EPSS probability + percentile
  triage  CVE-ID...            CVSS + KEV + EPSS + exploit-refs combined with a priority verdict
  epss-track                   Show stored EPSS history jumps for tracked CVEs
  deps    FILE [--limit N]     OSV.dev audit of requirements.txt / package-lock.json
  cvss    VECTOR               Compute a CVSS v3.0/v3.1 base score locally
  search  KEYWORD [--limit N]  NVD keyword search (newest first)
  pqc     HOST[:PORT]          Post-quantum TLS check (ML-KEM hybrid key exchange)

Add --json to any command for machine-readable output.
Optional: export NVD_API_KEY=... for higher NVD rate limits.
"""
import argparse
import datetime as dt
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

UA = "vulnintel/1.0 (OpenClaw sentinel)"
CACHE = os.path.expanduser("~/.openclaw/workspace-sentinel/.cache/vulnintel")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEORG = "https://cveawg.mitre.org/api/cve/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


# ---------------------------------------------------------------- http/cache
def fetch_json(url, cache_name=None, max_age=0, retries=3):
    if cache_name and max_age:
        path = os.path.join(CACHE, cache_name)
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if "nvd.nist.gov" in url and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.load(r)
            if cache_name:
                os.makedirs(CACHE, exist_ok=True)
                with open(os.path.join(CACHE, cache_name), "w", encoding="utf-8") as f:
                    json.dump(data, f)
            return data
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429, 503):  # NVD rate limit: back off
                time.sleep(6 * (attempt + 1))
                continue
            if e.code == 404:
                return None
            raise
        except Exception as e:  # network hiccup
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"fetch failed: {url}: {last}")


def norm_ids(ids):
    out = []
    for i in ids:
        i = i.strip().upper()
        if not CVE_RE.match(i):
            sys.exit(f"not a CVE id: {i}")
        out.append(i)
    return out


# ---------------------------------------------------------------- NVD
def nvd_cve(cve_id):
    d = fetch_json(f"{NVD}?cveId={cve_id}", f"nvd-{cve_id}.json", max_age=6 * 3600)
    vulns = (d or {}).get("vulnerabilities") or []
    if not vulns:
        return None
    c = vulns[0]["cve"]
    desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "").replace("\r", "")
    metrics = c.get("metrics", {})
    cvss = []
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for m in metrics.get(key, []):
            cd = m.get("cvssData", {})
            cvss.append({
                "version": ver, "source": m.get("source"), "type": m.get("type"),
                "score": cd.get("baseScore"),
                "severity": cd.get("baseSeverity") or m.get("baseSeverity"),
                "vector": cd.get("vectorString"),
            })
    cwes = sorted({x["value"] for w in c.get("weaknesses", []) for x in w.get("description", [])
                   if x.get("value", "").startswith("CWE-")})
    cpes, ranges = [], []
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    rng = " ".join(f"{k}={m[k]}" for k in (
                        "versionStartIncluding", "versionStartExcluding",
                        "versionEndIncluding", "versionEndExcluding") if k in m)
                    cpes.append((m.get("criteria", "") + (" " + rng if rng else "")).strip())
                    parts = m.get("criteria", "").split(":")
                    ranges.append({
                        "vendor": parts[3] if len(parts) > 4 else "", "product": parts[4] if len(parts) > 4 else "",
                        "version": parts[5] if len(parts) > 5 else "*",
                        "start_incl": m.get("versionStartIncluding"), "start_excl": m.get("versionStartExcluding"),
                        "end_incl": m.get("versionEndIncluding"), "end_excl": m.get("versionEndExcluding"),
                    })
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in c.get("references", [])]
    return {
        "id": c["id"], "status": c.get("vulnStatus"),
        "published": c.get("published", "")[:10], "modified": c.get("lastModified", "")[:10],
        "description": desc, "cvss": cvss, "cwe": cwes, "cpe": cpes[:25], "ranges": ranges,
        "references": [r["url"] for r in refs][:15], "ref_tags": refs,
        "cisa_kev_nvd": bool(c.get("cisaExploitAdd")),
    }


def cveorg_cve(cve_id):
    d = fetch_json(CVEORG + cve_id, f"cveorg-{cve_id}.json", max_age=6 * 3600)
    if not d:
        return None
    cna = d.get("containers", {}).get("cna", {})
    desc = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "")
    cvss = []
    for m in cna.get("metrics", []):
        for k, v in m.items():
            if k.startswith("cvssV"):
                cvss.append({"version": v.get("version"), "source": "CNA", "type": "Secondary",
                             "score": v.get("baseScore"), "severity": v.get("baseSeverity"),
                             "vector": v.get("vectorString")})
    return {"id": cve_id, "status": d.get("cveMetadata", {}).get("state"),
            "published": d.get("cveMetadata", {}).get("datePublished", "")[:10],
            "modified": d.get("cveMetadata", {}).get("dateUpdated", "")[:10],
            "description": desc, "cvss": cvss, "cwe": [], "cpe": [],
            "references": [r.get("url") for r in cna.get("references", [])][:15],
            "cisa_kev_nvd": False, "note": "from CVE.org (NVD has no record yet)"}


def get_cve(cve_id):
    try:
        r = nvd_cve(cve_id)
    except Exception as e:
        r, err = None, e
    else:
        err = None
    if r is None:
        r = cveorg_cve(cve_id)
        if r is None and err:
            raise err
    return r


def best_cvss(rec):
    if not rec or not rec["cvss"]:
        return None
    order = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
    prim = sorted(rec["cvss"], key=lambda m: (order.get(m["version"], 9), m.get("type") != "Primary"))
    return prim[0]


# ---------------------------------------------------------------- KEV / EPSS
def kev_catalog():
    return fetch_json(KEV_URL, "kev.json", max_age=6 * 3600)


def kev_lookup(ids):
    cat = {v["cveID"]: v for v in kev_catalog()["vulnerabilities"]}
    return {i: cat.get(i) for i in ids}


def epss_lookup(ids):
    out = {}
    for chunk in [ids[i:i + 100] for i in range(0, len(ids), 100)]:
        d = fetch_json(f"{EPSS}?cve={','.join(chunk)}")
        for row in d.get("data", []):
            out[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                               "date": row.get("date")}
    return {i: out.get(i) for i in ids}


# ---------------------------------------------------------------- CVSS v3.x calculator
W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vector):
    m = dict(p.split(":", 1) for p in vector.strip().split("/") if ":" in p)
    if not m.get("CVSS", "").startswith("3"):
        raise ValueError("only CVSS v3.0/v3.1 vectors can be computed locally "
                         "(v4.0 scores come from NVD/CNA via `cve`)")
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError(f"vector missing {k}")
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = roundup(min(1.08 * (impact + expl), 10))
    else:
        score = roundup(min(impact + expl, 10))
    return {"vector": vector, "score": score, "severity": severity(score),
            "impact": round(impact, 1), "exploitability": round(expl, 1)}


def severity(s):
    if s is None:
        return "UNKNOWN"
    return "NONE" if s == 0 else "LOW" if s < 4 else "MEDIUM" if s < 7 else "HIGH" if s < 9 else "CRITICAL"


# ---------------------------------------------------------------- exploit refs / EPSS history
HIST = os.path.expanduser("~/.openclaw/workspace-sentinel/epss-history.json")


def exploit_signals(rec, kev_entry):
    """Exploit-availability signals, all source-sourced: NVD/CVE.org references tagged
    'Exploit' plus URLs listed in the CISA KEV entry's notes field."""
    urls = sorted({r["url"] for r in (rec or {}).get("ref_tags", [])
                   if "Exploit" in (r.get("tags") or [])})
    urls += sorted({u.rstrip(".,)") for u in re.findall(
        r"https?://[^\s;,]+", (kev_entry or {}).get("notes", "") or "")})
    return sorted(set(urls))


def epss_track(ids, eps):
    """Store today's EPSS per CVE in a rolling ~90-day history; return per-CVE
    previous sample (date + score) vs today for jump detection."""
    today = dt.date.today().isoformat()
    try:
        with open(HIST, encoding="utf-8") as f:
            hist = json.load(f)
    except Exception:
        hist = {}
    if not isinstance(hist, dict):
        hist = {}
    days = {k: v for k, v in hist.items() if k != today and isinstance(v, dict)}
    out = {}
    for i in ids:
        pd = max([k for k, s in days.items() if i in s], default=None)
        prev = days[pd][i] if pd else None
        v = (eps.get(i) or {}).get("epss")
        out[i] = {"prev_date": pd, "prev": prev,
                  "jump": (v - prev) if (v is not None and prev is not None) else None}
    days[today] = {**days.get(today, {}), **{i: eps[i]["epss"] for i in ids if eps.get(i)}}
    hist = {k: days[k] for k in sorted(days)[-90:]}
    os.makedirs(os.path.dirname(HIST), exist_ok=True)
    with open(HIST, "w", encoding="utf-8") as f:
        json.dump(hist, f)
    return out


# ---------------------------------------------------------------- triage
def verdict(score, kev, epss):
    """Patch priority: KEV first (known exploitation), then EPSS likelihood, then CVSS impact."""
    p = (epss or {}).get("epss") or 0.0
    s = score or 0.0
    if kev:
        return "P1 — PATCH NOW (actively exploited, CISA KEV)"
    if p >= 0.10 or (p >= 0.01 and s >= 9.0):
        return "P2 — patch urgently (high exploitation likelihood)"
    if s >= 7.0:
        return "P3 — patch in normal cycle (high impact, low exploitation signal)"
    return "P4 — monitor / batch with routine updates"


def triage(ids):
    kev = kev_lookup(ids)
    eps = epss_lookup(ids)
    hist = epss_track(ids, eps)
    rows = []
    for i in ids:
        rec = get_cve(i)
        b = best_cvss(rec)
        xurls = exploit_signals(rec, kev[i])
        rows.append({
            "id": i,
            "cvss": b["score"] if b else None, "cvss_version": b["version"] if b else None,
            "severity": (b or {}).get("severity") or severity(b["score"] if b else None),
            "vector": b["vector"] if b else None,
            "kev": bool(kev[i]), "kev_added": (kev[i] or {}).get("dateAdded"),
            "kev_ransomware": (kev[i] or {}).get("knownRansomwareCampaignUse"),
            "epss": (eps[i] or {}).get("epss"), "epss_pct": (eps[i] or {}).get("percentile"),
            "epss_prev": hist[i]["prev"], "epss_prev_date": hist[i]["prev_date"],
            "epss_jump": hist[i]["jump"], "exploit_urls": xurls, "exploit_n": len(xurls),
            "cwe": (rec or {}).get("cwe", []),
            "summary": ((rec or {}).get("description") or "no record")[:160],
            "priority": verdict(b["score"] if b else None, kev[i], eps[i]),
        })
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    rows.sort(key=lambda r: (order[r["priority"][:2]], -(r["epss"] or 0), -(r["cvss"] or 0)))
    return rows


# ---------------------------------------------------------------- OSV.dev dependency audit
OSV = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
MAX_DEPS = 500
MAX_DETAIL = 100  # per-advisory GETs per run (batch entries lack aliases; details are cached 24h)


def parse_deps(path):
    """Extract (name, ecosystem, version) from a requirements.txt or package-lock.json.
    requirements.txt: `==` is exact; range specs (~=/>=) are flagged and later resolved to
    the actually-installed version when a .venv/bin/python can be found near the file."""
    base = os.path.basename(path).lower()
    deps, seen = [], set()
    if base.endswith(".txt") or "requirements" in base:
        eco = "PyPI"
        with open(path, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if not ln or ln.startswith("#") or ln.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(===|==|~=|>=)\s*([^\s;,#]+).*$", ln)
                if m:
                    deps.append({"name": m.group(1), "ecosystem": eco, "version": m.group(3),
                                 "op": m.group(2)})
    elif base.endswith(".json"):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        pkgs = d.get("packages") if isinstance(d, dict) else None
        if not isinstance(pkgs, dict) and isinstance(pkgs, list):
            pkgs = {p.get("name", ""): p for p in pkgs if isinstance(p, dict)}
        for key, meta in (pkgs or {}).items():
            if key == "":
                continue
            nm = (meta.get("name") or key.split("node_modules/")[-1]).strip("/")
            ver = meta.get("version") or ""
            if nm and not nm.startswith("node_modules") and ver and not key.startswith("link:"):
                deps.append({"name": nm, "ecosystem": "npm", "version": ver})
    else:
        sys.exit("deps: unsupported file (want requirements.txt or package-lock.json)")
    out = []
    for d in deps:
        k = (d["name"], d["ecosystem"], d["version"])
        if k not in seen:
            seen.add(k)
            out.append(d)
        if len(out) >= MAX_DEPS:
            break
    return out


def resolve_installed(dep, requirements_path):
    """Return the version actually installed in the nearest .venv around the requirements file."""
    d = os.path.dirname(os.path.abspath(requirements_path))
    for _ in range(4):
        py = os.path.join(d, ".venv", "bin", "python")
        if os.path.exists(py):
            try:
                r = subprocess.run([py, "-c", "import importlib.metadata as m; print(m.version('" + dep["name"] + "'))"],
                                   capture_output=True, text=True, timeout=30)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout.strip()
            except Exception:
                pass
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return None


def osv_post(payload):
    req = urllib.request.Request(OSV, data=json.dumps(payload).encode(),
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def dep_audit(path, as_json, limit=30):
    deps = parse_deps(path)
    if not deps:
        sys.exit("deps: no pinned dependencies found in " + path)
    resolved = []
    for d in deps:
        if d.get("op") and d["op"] != "==":
            v = resolve_installed(d, path)
            if v:
                d["original_spec"], d["version"], d["installed"] = d["op"] + d["version"], v, True
                resolved.append(d)
    res = osv_post({"queries": [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]},
                                 "version": d["version"]} for d in deps]})
    hits, cves, budget = [], [], MAX_DETAIL
    for d, r in zip(deps, (res or {}).get("results", [])):
        vulns = (r or {}).get("vulns", [])
        found = []
        for v in vulns:
            vid = v.get("id", "")
            if CVE_RE.match(vid):
                found.append(vid)
            elif budget > 0:
                det = fetch_json(OSV_VULN + vid, f"osv-{vid}.json", max_age=24 * 3600)
                budget -= 1
                found += [a for a in ((det or {}).get("aliases") or []) if CVE_RE.match(a)]
        if found:
            found = sorted(set(found))
            cves += found
            hits.append({**d, "cves": found, "adv": sorted({x.get("id", "") for x in vulns})[:5]})
    cves = list(dict.fromkeys(cves))[:limit]

    def show(hs):
        print(f"{len(deps)} deps checked on OSV.dev — {len(hs)} affected:")
        for h in hs[:20]:
            print(f"  {h['name']}@{h['version']}{' (installed)' if h.get('installed') else ''}  {h['ecosystem']}  "
                  f"CVEs: {', '.join(h['cves'][:6])}"
                  + (f"  advisories: {', '.join(h['adv'])}" if h["adv"] else ""))
        for d in resolved:
            print(f"  range pin resolved: {d['name']} {d['original_spec']} → auditing installed {d['version']}")
        if cves:
            print(f"next: vulnintel.py triage {' '.join(cves)}")
    out(hits, as_json, show)
    rows = triage(cves) if cves else []

    def t(rs):
        for r0 in rs:
            e = f"{r0['epss']:.4f} (p{r0['epss_pct']*100:.0f})" if r0["epss"] is not None else "n/a"
            k = f"YES {r0['kev_added']}" if r0["kev"] else "no"
            print(f"{r0['id']:<16} {r0['priority']}")
            print(f"   CVSS {r0['cvss_version']} {r0['cvss']} {r0['severity']} | KEV {k} | EPSS {e} "
                  f"| exploit refs {r0['exploit_n']} | {', '.join(r0['cwe'])}")
            x = r0["exploit_urls"]
            if x:
                print(f"   exploit refs: " + " · ".join(x[:4]))
    if rows:
        out(rows, as_json, t)
    return hits, rows


# ---------------------------------------------------------------- PQC
PQC_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"]


def find_pqc_openssl():
    """Return an OpenSSL binary that supports ML-KEM (macOS /usr/bin/openssl is LibreSSL: no PQC)."""
    candidates = [os.environ.get("VULNINTEL_OPENSSL"), "/opt/homebrew/opt/openssl@4/bin/openssl",
                  "/opt/homebrew/opt/openssl/bin/openssl", "/opt/homebrew/bin/openssl",
                  "/usr/local/opt/openssl/bin/openssl", shutil.which("openssl")]
    for c in candidates:
        if not c or not os.path.exists(c):
            continue
        try:
            kems = subprocess.run([c, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=10).stdout
        except Exception:
            continue
        if "ML-KEM" in kems or "MLKEM" in kems:
            return c
    return None


def pqc_check(target):
    host, _, port = target.partition(":")
    port = port or "443"
    ossl = find_pqc_openssl()
    if not ossl:
        sys.exit("PQC CHECK FAILED: no ML-KEM-capable OpenSSL found (need OpenSSL >= 3.5; "
                 "set VULNINTEL_OPENSSL=/path/to/openssl). No result — do not report PQC status.")
    # classical baseline first: if we cannot connect at all, there is no PQC verdict
    try:
        p = subprocess.run([ossl, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-brief"],
                           input="", capture_output=True, text=True, timeout=20)
        base = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        base = ""
    if "Protocol version" not in base:
        err = (base.strip().splitlines() or ["timeout"])[-1][:200]
        sys.exit(f"PQC CHECK FAILED: could not complete a TLS handshake with {host}:{port} ({err}). "
                 "No result — do not report PQC status.")
    results = []
    for g in PQC_GROUPS:
        try:
            p = subprocess.run([ossl, "s_client", "-connect", f"{host}:{port}", "-servername", host,
                                "-groups", g, "-brief"], input="", capture_output=True,
                               text=True, timeout=20)
            out = p.stdout + p.stderr
            m = re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key|group):\s*([^\s,]+)", out)
            ok = p.returncode == 0 and "Protocol version" in out
            results.append({"group": g, "supported": bool(ok),
                            "negotiated": m.group(1) if (ok and m) else None})
        except subprocess.TimeoutExpired:
            results.append({"group": g, "supported": False, "negotiated": "timeout"})
    sig = re.search(r"(?:Peer )?[Ss]ignature type:\s*(\S+)", base)
    proto = re.search(r"Protocol version:\s*(\S+)", base)
    any_pqc = any(r["supported"] for r in results)
    return {
        "target": f"{host}:{port}", "tls": proto.group(1) if proto else None,
        "default_handshake": (re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key):\s*([^\n]+)", base) or [None, None])[1],
        "cert_signature": sig.group(1) if sig else None,
        "pqc_key_exchange": any_pqc, "groups": results,
        "assessment": ("PQC hybrid key exchange supported (harvest-now-decrypt-later mitigated for "
                       "key exchange). Certificate signatures are still classical unless ML-DSA/SLH-DSA shown."
                       if any_pqc else
                       "NO post-quantum key exchange — traffic exposed to harvest-now-decrypt-later. "
                       "Enable X25519MLKEM768 (FIPS 203 ML-KEM) on the TLS terminator."),
    }


# ---------------------------------------------------------------- final report
REPORT_DIR = os.path.expanduser("~/.openclaw/workspace-sentinel/reports")


def fixed_versions(rec):
    """Per affected product, the fixed/vulnerable version boundaries exactly as NVD's CPE ranges state."""
    by_prod = {}
    for r in (rec or {}).get("ranges", []):
        key = f"{r['vendor']} {r['product']}".strip()
        if r["end_excl"]:
            start = r["start_incl"] or r["start_excl"]
            line = (f"{start}–<{r['end_excl']}" if start else f"<{r['end_excl']}") + f" → fixed in **{r['end_excl']}**"
        elif r["end_incl"]:
            start = r["start_incl"] or r["start_excl"]
            line = (f"{start}–{r['end_incl']}" if start else f"≤{r['end_incl']}") + " vulnerable → upgrade past " + r["end_incl"]
        elif r["version"] not in ("*", "-", ""):
            line = f"{r['version']} vulnerable"
        else:
            continue
        by_prod.setdefault(key, [])
        if line not in by_prod[key]:
            by_prod[key].append(line)
    return by_prod


def advisories(rec, limit=4):
    picks = [r["url"] for r in (rec or {}).get("ref_tags", [])
             if {"Patch", "Vendor Advisory", "Mitigation", "Release Notes"} & set(r["tags"])]
    if not picks:
        picks = (rec or {}).get("references", [])
    return picks[:limit]


def build_report(cves, pqc_hosts, kev_days, kev_since, keyword, limit):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    L = [f"# Sentinel vulnerability report — {now}", ""]
    notes = []
    rows_for_summary, pqc_summary, kev_rows, kev_cut = [], [], [], None

    if keyword:
        q = urllib.parse.quote(keyword)
        d = fetch_json(f"{NVD}?keywordSearch={q}&resultsPerPage=2000")
        vs = sorted(d.get("vulnerabilities", []), key=lambda v: v["cve"].get("published", ""), reverse=True)[:limit]
        found = [v["cve"]["id"] for v in vs]
        notes.append(f"Keyword “{keyword}”: {d.get('totalResults')} NVD matches; newest {len(found)} triaged below.")
        cves = list(dict.fromkeys(list(cves) + found))

    if cves:
        rows = triage(cves)
        rows_for_summary = rows
        L += ["## 1. Patch priority (CVSS + CISA KEV + FIRST EPSS)", "",
              "| # | CVE | Priority | CVSS | KEV | EPSS (30-day) |", "|---|---|---|---|---|---|"]
        for n, r in enumerate(rows, 1):
            kev = f"YES (added {r['kev_added']})" if r["kev"] else "no"
            ep = f"{r['epss']*100:.1f}% (percentile {r['epss_pct']*100:.1f})" if r["epss"] is not None else "n/a"
            cv = f"{r['cvss']} {r['severity']} (v{r['cvss_version']})" if r["cvss"] is not None else "n/a"
            L.append(f"| {n} | {r['id']} | {r['priority'].split(' (')[0]} | {cv} | {kev} | {ep} |")
        L.append("")
        kev_map = kev_lookup(cves)
        for r in rows:
            rec = get_cve(r["id"])
            k = kev_map.get(r["id"])
            L += [f"### {r['id']} — {r['priority']}", "",
                  f"- **What:** {(rec or {}).get('description', 'no record')[:400].strip()}",
                  f"- **Weakness:** {', '.join(r['cwe']) or 'n/a'} · **Vector:** `{r['vector']}`"]
            if k:
                L.append(f"- **CISA KEV:** added {k['dateAdded']}, federal due date {k['dueDate']}, "
                         f"ransomware use: {k['knownRansomwareCampaignUse']}. Required action: {k.get('requiredAction', '')[:200]}")
            if r["exploit_n"]:
                L.append(f"- **Exploit refs ({r['exploit_n']}, NVD-tagged/KEV-notes):** " + " · ".join(r["exploit_urls"][:4]))
            j = r.get("epss_jump")
            if j is not None and (abs(j) >= 0.05 or ((r["epss_prev"] or 0) < 0.10 <= (r["epss"] or 0))):
                L.append(f"- **EPSS jump:** {r['epss']*100:.1f}% vs {(r['epss_prev'] or 0)*100:.1f}% "
                         f"({r['epss_prev_date']}) — Δ {j*100:+.1f}pp")
            fx = fixed_versions(rec)
            if fx:
                L.append("- **Affected → fixed versions (NVD, this CVE only):**")
                desc_l = (rec or {}).get("description", "").lower()
                def rank(kv):
                    vendor, _, product = kv[0].lower().partition(" ")
                    prod_hit = product.replace("_", " ") in desc_l or product in desc_l
                    return (not prod_hit, vendor not in desc_l, -len(kv[1]))
                ordered = sorted(fx.items(), key=rank)
                hidden = max(0, len(ordered) - 4)
                for prod, lines in ordered[:4]:
                    L.append(f"  - {prod}: " + "; ".join(lines[:6]))
                if hidden:
                    L.append(f"  - …and {hidden} more affected products (full list: `vulnintel.py cve {r['id']}`)")
                L.append("  - Note: these boundaries fix *this* CVE. Later CVEs in the same product may need a newer "
                         "version — check the vendor advisory below before choosing a target version.")
            else:
                L.append("- **Fixed versions:** NVD lists no version ranges — use the vendor advisory below.")
            adv = advisories(rec)
            if adv:
                L.append("- **Advisories / patches:** " + " · ".join(adv))
            L.append("")
        ep_date = next((v.get("date") for v in epss_lookup(cves[:1]).values() if v), "n/a")
        notes.append(f"EPSS scores dated {ep_date}. CVSS shown is NVD primary where available (v4.0 > v3.1 > v2).")

    if pqc_hosts:
        L += ["## 2. Post-quantum TLS readiness (ML-KEM, FIPS 203)", "",
              "| Host | PQC key exchange | Default group | Certificate signature |", "|---|---|---|---|"]
        for h in pqc_hosts:
            try:
                r = pqc_check(h)
                pqc_summary.append((r["target"], "**YES** (ML-KEM hybrid)" if r["pqc_key_exchange"]
                                    else "**NO** — exposed to harvest-now-decrypt-later"))
                L.append(f"| {r['target']} | {'**YES**' if r['pqc_key_exchange'] else '**NO**'} | "
                         f"{r['default_handshake']} | {r['cert_signature']} (classical) |")
            except SystemExit as e:
                pqc_summary.append((h, "**CHECK FAILED** — no result"))
                L.append(f"| {h} | **CHECK FAILED** | — | {str(e)[:90]} |")
        L += ["", "- **YES:** hybrid ML-KEM key exchange — recorded traffic is protected against future quantum decryption.",
              "- **NO:** exposed to harvest-now-decrypt-later. Fix: enable `X25519MLKEM768` on the TLS terminator.",
              "- Certificates are still classical everywhere above; signature migration (ML-DSA, FIPS 204) comes later.", ""]

    if kev_days or kev_since:
        cat = kev_catalog()
        cut = kev_since or (dt.date.today() - dt.timedelta(days=kev_days)).isoformat()
        rows = sorted([v for v in cat["vulnerabilities"] if v["dateAdded"] >= cut],
                      key=lambda v: v["dateAdded"], reverse=True)
        kev_rows, kev_cut = rows, cut
        span = f"{rows[-1]['dateAdded']} to {rows[0]['dateAdded']}" if rows else "none"
        L += [f"## 3. CISA KEV — newly exploited since {cut}", "",
              f"{len(rows)} added (catalog {cat.get('catalogVersion')}; entries dated {span}).", ""]
        if rows:
            L += ["| Added | CVE | Vendor / product | Issue | Due | Ransomware |", "|---|---|---|---|---|---|"]
            for v in rows[:25]:
                L.append(f"| {v['dateAdded']} | {v['cveID']} | {v['vendorProject']} {v['product']} | "
                         f"{v['vulnerabilityName'][:70]} | {v['dueDate']} | {v['knownRansomwareCampaignUse']} |")
        L.append("")

    # deterministic summary (code-generated from the data above — no model involved)
    S = ["## Summary", ""]
    act = []
    if cves:
        for r in rows_for_summary:
            kev = "**actively exploited (CISA KEV)**" if r["kev"] else "not in KEV"
            ep = f"EPSS {r['epss']*100:.1f}%" if r["epss"] is not None else "EPSS n/a"
            S.append(f"- **{r['id']}** — {r['priority'].split(' (')[0]} · CVSS {r['cvss']} · {kev} · {ep}")
            if r["priority"].startswith(("P1", "P2")):
                act.append(r["id"])
    if pqc_hosts:
        for h, res in pqc_summary:
            S.append(f"- **{h}** — post-quantum TLS: {res}")
    if kev_days or kev_since:
        S.append(f"- **CISA KEV since {kev_cut}:** {len(kev_rows)} new" +
                 (": " + ", ".join(f"{v['cveID']} ({v['vendorProject']} {v['product']}, due {v['dueDate']})"
                                   for v in kev_rows[:5]) if kev_rows else ""))
    if act:
        S.append(f"- **Action:** patch {', '.join(act)} first (P1 before P2); see fixed versions per CVE below.")
    S.append("")
    L[2:2] = S

    L += ["## Notes", ""] + [f"- {n}" for n in notes] + [
        "- Priority rule: P1 = in CISA KEV · P2 = EPSS ≥ 10% (or ≥ 1% with CVSS ≥ 9) · P3 = CVSS ≥ 7 · P4 = monitor.",
        "- Sources: NVD CVE API 2.0, CVE.org, CISA KEV, FIRST EPSS (+exploit reference tags, EPSS history), local OpenSSL ML-KEM handshake tests.",
        "- Generated by vulnintel.py — every fact above comes from these sources; nothing is model-written."]
    text = "\n".join(L)
    os.makedirs(REPORT_DIR, exist_ok=True)
    path = os.path.join(REPORT_DIR, f"report-{dt.datetime.now():%Y%m%d-%H%M%S}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return text, path


# ---------------------------------------------------------------- output
def out(obj, as_json, text_fn):
    if as_json:
        print(json.dumps(obj, indent=2, default=str))
    else:
        text_fn(obj)


def print_cve(recs):
    for r in recs:
        if not r:
            continue
        print(f"== {r['id']}  [{r['status']}]  published {r['published']}  modified {r['modified']}")
        if r.get("note"):
            print(f"   ({r['note']})")
        print("   " + r["description"][:600])
        for m in r["cvss"]:
            print(f"   CVSS {m['version']} {m['score']} {m['severity']}  {m['vector']}  ({m['type']}: {m['source']})")
        if r["cwe"]:
            print("   CWE: " + ", ".join(r["cwe"]))
        for c in r["cpe"][:8]:
            print("   affects: " + c)
        for u in r["references"][:6]:
            print("   ref: " + u)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("cve", "epss", "triage"):
        s = sub.add_parser(name)
        s.add_argument("ids", nargs="+")
    # forgiving KEV interface: `kev CVE...`, `kev --days N`, `kev-recent --days N|--since DATE`
    for name in ("kev", "kev-recent"):
        s = sub.add_parser(name)
        s.add_argument("ids", nargs="*")
        s.add_argument("--days", type=int)
        s.add_argument("--since", help="YYYY-MM-DD")
    ap.error = lambda msg: sys.exit(
        f"vulnintel error: {msg}\nCorrect usage examples:\n"
        "  vulnintel.py triage CVE-2021-44228 CVE-2024-3094\n"
        "  vulnintel.py cve CVE-2024-3094 | kev CVE-2024-3094 | epss CVE-2024-3094\n"
        "  vulnintel.py kev-recent --days 7      (or --since 2026-12-01)\n"
        "  vulnintel.py search openssh --limit 10\n"
        "  vulnintel.py cvss \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"\n"
        "  vulnintel.py deps <requirements.txt|package-lock.json> [--limit N]\n"
        "  vulnintel.py epss-track\n"
        "  vulnintel.py pqc example.com          (one host per call; run again for each host)")
    s = sub.add_parser("cvss"); s.add_argument("vector")
    s = sub.add_parser("search"); s.add_argument("keyword", nargs="+"); s.add_argument("--limit", type=int, default=10)
    s = sub.add_parser("deps", help="OSV.dev dependency audit"); s.add_argument("file"); s.add_argument("--limit", type=int, default=30)
    sub.add_parser("epss-track", help="show stored EPSS history jumps")
    s = sub.add_parser("pqc"); s.add_argument("targets", nargs="+")
    s = sub.add_parser("report", help="finished report: relay verbatim")
    s.add_argument("ids", nargs="*", help="CVE IDs")
    s.add_argument("--pqc", nargs="+", default=[], metavar="HOST")
    s.add_argument("--kev-days", "--days", dest="kev_days", type=int)
    s.add_argument("--kev-since", "--since", dest="kev_since")
    s.add_argument("--search", "--keyword", dest="keyword")
    s.add_argument("--limit", type=int, default=5)
    a = ap.parse_args()

    if a.cmd == "report":
        ids = [i for i in a.ids if CVE_RE.match(i.strip().upper())]
        hosts = list(a.pqc) + [i for i in a.ids if not CVE_RE.match(i.strip().upper()) and "." in i]
        if not (ids or hosts or a.kev_days or a.kev_since or a.keyword):
            ap.error("report needs CVE IDs, --pqc HOST..., --kev-days N, or --search KEYWORD")
        text, path = build_report(norm_ids(ids), hosts, a.kev_days, a.kev_since, a.keyword, a.limit)
        print(text)
        print(f"\n_Saved: {path}_")
        return
    if a.cmd == "cve":
        recs = [get_cve(i) for i in norm_ids(a.ids)]
        out(recs, a.json, print_cve)
    elif a.cmd == "kev" and a.ids and not (a.days or a.since):
        res = kev_lookup(norm_ids(a.ids))
        out(res, a.json, lambda r: [print(f"{k}: " + (
            f"IN KEV — added {v['dateAdded']}, due {v['dueDate']}, ransomware={v['knownRansomwareCampaignUse']}, "
            f"{v['vendorProject']} {v['product']}: {v['vulnerabilityName']}" if v else "not in KEV"))
            for k, v in r.items()])
    elif a.cmd in ("kev", "kev-recent"):
        cat = kev_catalog()
        cut = a.since or (dt.date.today() - dt.timedelta(days=a.days or 7)).isoformat()
        rows = sorted([v for v in cat["vulnerabilities"] if v["dateAdded"] >= cut],
                      key=lambda v: v["dateAdded"], reverse=True)
        out(rows, a.json, lambda r: (print(f"KEV catalog {cat.get('catalogVersion')}: {len(r)} added since {cut}"),
            [print(f"{v['dateAdded']}  {v['cveID']:<16} {v['vendorProject']} {v['product']} — "
                   f"{v['vulnerabilityName']} (due {v['dueDate']}, ransomware={v['knownRansomwareCampaignUse']})")
             for v in r]))
    elif a.cmd == "epss":
        res = epss_lookup(norm_ids(a.ids))
        out(res, a.json, lambda r: [print(f"{k}: " + (
            f"EPSS {v['epss']:.4f} ({v['epss']*100:.2f}% chance of exploitation in 30 days), "
            f"percentile {v['percentile']*100:.1f}  [{v['date']}]" if v else "no EPSS score"))
            for k, v in r.items()])
    elif a.cmd == "triage":
        rows = triage(norm_ids(a.ids))
        def t(rs):
            for r in rs:
                e = f"{r['epss']:.4f} (p{r['epss_pct']*100:.0f})" if r["epss"] is not None else "n/a"
                k = f"YES {r['kev_added']} ransomware={r['kev_ransomware']}" if r["kev"] else "no"
                print(f"{r['id']:<16} {r['priority']}")
                print(f"   CVSS {r['cvss_version']} {r['cvss']} {r['severity']} | KEV {k} | EPSS {e} | {', '.join(r['cwe'])}")
                print(f"   {r['summary']}")
        out(rows, a.json, t)
    elif a.cmd == "deps":
        dep_audit(a.file, a.json, a.limit)
    elif a.cmd == "epss-track":
        try:
            with open(HIST, encoding="utf-8") as f:
                hist = json.load(f)
        except Exception:
            hist = {}
        out(hist, a.json, lambda h: ([print(f"{d}:") for d in sorted(h)], print("(stored in epss-history.json; run triage/report to record today's scores)")))
    elif a.cmd == "cvss":
        out(cvss3(a.vector), a.json, lambda r: print(
            f"CVSS {r['score']} {r['severity']}  (impact {r['impact']}, exploitability {r['exploitability']})  {r['vector']}"))
    elif a.cmd == "search":
        q = urllib.parse.quote(" ".join(a.keyword))
        d = fetch_json(f"{NVD}?keywordSearch={q}&resultsPerPage=2000")
        vs = sorted(d.get("vulnerabilities", []), key=lambda v: v["cve"].get("published", ""), reverse=True)[:a.limit]
        ids = [v["cve"]["id"] for v in vs]
        rows = [{"id": v["cve"]["id"], "published": v["cve"].get("published", "")[:10],
                 "description": next((x["value"] for x in v["cve"].get("descriptions", []) if x["lang"] == "en"), "")[:150]}
                for v in vs]
        out(rows, a.json, lambda r: (print(f"{d.get('totalResults')} matches; newest {len(r)}:"),
            [print(f"{x['published']}  {x['id']:<16} {x['description']}") for x in r],
            print("next: vulnintel.py triage " + " ".join(ids)) if ids else None))
    elif a.cmd == "pqc":
        results = []
        for t in a.targets:
            try:
                results.append(pqc_check(t))
            except SystemExit as e:  # per-host failure must not hide the other hosts
                results.append({"target": t, "error": str(e)})

        def show(rs):
            for r in rs:
                if "error" in r:
                    print(r["error"])
                    continue
                print(f"{r['target']}  TLS {r['tls']}  default group: {r['default_handshake']}  cert sig: {r['cert_signature']}")
                for g in r["groups"]:
                    print(f"   {g['group']:<20} {'SUPPORTED' if g['supported'] else 'no'}")
                print("   => " + r["assessment"])
        out(results, a.json, show)


if __name__ == "__main__":
    main()
