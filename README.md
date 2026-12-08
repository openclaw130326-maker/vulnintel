# vulnintel — vulnerability intelligence (stdlib-only Python)

Source-sourced CVE triage: **nothing is model-written** — every fact is pulled from the sources below.

Sources (public, no key needed):

| Source | Endpoint |
|---|---|
| NVD CVE API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| CVE.org (MITRE) | `https://cveawg.mitre.org/api/cve/<id>` (fallback / CNA data) |
| CISA KEV | known_exploited_vulnerabilities.json feed |
| FIRST EPSS | `https://api.first.org/data/v1/epss` + exploit-reference enrichment + local EPSS history with jump detection |
| OSV.dev | `https://api.osv.dev/v1/querybatch` (dependency audits) |
| Local OpenSSL | ML-KEM (FIPS 203) post-quantum TLS handshake check |

## Commands

```
cve CVE-ID...            NVD details: description, CVSS (v4/v3.1/v2), CWE, refs
kev CVE-ID...            CISA KEV lookup (date added, due date, ransomware use)
kev-recent [--days N]    KEV entries added in the last N days (default 7)
epss CVE-ID...           FIRST EPSS probability + percentile
triage CVE-ID...         CVSS + KEV + EPSS + exploit-refs combined with a priority verdict
epss-track               Show stored EPSS history jumps
cvss VECTOR              Compute a CVSS v3.0/v3.1 base score locally
search KEYWORD           NVD keyword search (newest first)
deps FILE [--limit N]    OSV.dev audit of requirements.txt / package-lock.json
pqc HOST[:PORT]          Post-quantum TLS check (ML-KEM hybrid key exchange)
report ...               Finished markdown vulnerability report
Add --json to any command for machine-readable output.
```

Priority rule: **P1** = in CISA KEV · **P2** = EPSS ≥ 10% (or ≥ 1% with CVSS ≥ 9) ·
**P3** = CVSS ≥ 7 · **P4** = monitor.

Optional: `NVD_API_KEY` env for higher NVD rate limits; `VULNINTEL_OPENSSL` for a
non-default OpenSSL ≥ 3.5 (ML-KEM capable) on the `pqc` command.

## Examples

```bash
./vulnintel.py triage CVE-2021-44228 CVE-2024-3094
./vulnintel.py deps package-lock.json --limit 20
./vulnintel.py kev-recent --days 7
./vulnintel.py pqc example.com
```

Requirements: Python 3.8+ standard library only.
