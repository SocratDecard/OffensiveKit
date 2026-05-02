# APIStrike — API Threat Model & Analyst Guide

> Version 1.0.0 · May 2026 · OffensiveKit Project

---

## 1. Scope

APIStrike targets the **OWASP API Security Top 10 (2023)**. Each module maps
to one OWASP category and produces structured findings with CVSS score, CWE
reference, and remediation guidance.

---

## 2. Threat Coverage Matrix

| Module | OWASP ID | CWE | CVSS Range | Description |
|--------|----------|-----|------------|-------------|
| `bola` | API1:2023 | CWE-639 | 7.5–9.1 | Broken Object Level Authorization (IDOR) |
| `auth` | API2:2023 | CWE-287 | 7.0–9.8 | Broken Authentication (weak creds, JWT alg:none) |
| `bopla` | API3:2023 | CWE-915 | 5.0–9.0 | Broken Object Property Level Authorization |
| `ratelimit` | API4:2023 | CWE-770 | 2.6–5.3 | Unrestricted Resource Consumption |
| `bfla` | API5:2023 | CWE-285 | 8.8–9.6 | Broken Function Level Authorization |
| `ssrf` | API7:2023 | CWE-918 | 7.4–9.3 | Server-Side Request Forgery |
| `misconfig` | API8:2023 | CWE-16 | 3.1–8.2 | Security Misconfiguration |

---

## 3. Module Details

### API1:2023 — BOLA / IDOR (`bola.py`)

**Attack pattern:** Substitute object IDs in URL paths with adjacent numeric
values (`/users/1` → `/users/2`, `/users/3`).

**Detection logic:**
1. Extract path segments matching `/\d+/` or ending in a digit
2. Request 3 adjacent IDs (original ± 1, ± 2)
3. Flag if ≥ 2 return HTTP 200 with body > 100 bytes

**False positive mitigation:** Requires 2+ successful ID variations to fire.
Single-endpoint 200 responses are not flagged.

**CVSS factors:** Attack vector: Network, Auth: None, Confidentiality: High.

---

### API2:2023 — Broken Authentication (`auth.py`)

Three sub-checks:

1. **Weak credentials** — POST to common login paths with 10 credential pairs
   (`admin/admin`, `admin/password`, …). Finding fires on HTTP 200 + token in
   response body.

2. **No-auth bypass** — GET on endpoints marked `auth_required=True` in the
   OpenAPI spec without any Authorization header. Finding fires on HTTP 200 +
   body > 100 bytes.

3. **JWT alg:none** — Send a JWT with `alg: none` and no signature. Finding
   fires if server returns HTTP 200 (i.e., accepts unsigned token).

---

### API3:2023 — BOPLA (`bopla.py`)

Two sub-checks:

1. **Mass assignment** — PATCH/PUT requests injecting `role`, `isAdmin`,
   `balance`, `is_superuser` fields. Finding fires if response echoes injected
   field with elevated value.

2. **Excessive data exposure** — GET responses scanned for fields: `password`,
   `passwordHash`, `ssn`, `creditCard`, `privateKey`, `apiKey`, `secret`.

---

### API4:2023 — Rate Limiting (`ratelimit.py`)

**Burst test:** 30 GET requests to a candidate endpoint within 5 seconds.
If 0 × HTTP 429 and ≥ 24 × HTTP 200 → MEDIUM finding.

**Header check:** Verifies presence of at least one of:
`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `RateLimit-Limit`,
`Retry-After`, `X-Rate-Limit`.

---

### API5:2023 — BFLA (`bfla.py`)

1. **Admin path enumeration** — 16 common admin paths probed with GET.
   HTTP 200 + body > 50 bytes → CRITICAL.

2. **Privileged methods** — DELETE/PUT on paths with numeric ID segments
   without auth token. HTTP 200/204 → HIGH.

---

### API7:2023 — SSRF (`ssrf.py`)

**Trigger conditions:** Any query/body parameter named
`url`, `redirect`, `next`, `return`, `callback`, `path`, `uri`, `src`,
`resource`, `webhook`, `endpoint`, `target`, `fetch`, `load`, `proxy`.

Also triggers on path segments containing `proxy`, `fetch`, `webhook`,
`redirect`, `forward`.

**Payloads (prioritised):**
1. AWS IMDS v1 `169.254.169.254`
2. GCP metadata `metadata.google.internal`
3. Localhost variants (`127.0.0.1`, `[::1]`, `0.0.0.0`)
4. `file:///etc/passwd`
5. `dict://localhost:11211/stat` (Memcached)

**Confirmation:** Response body scanned for IMDS signatures
(`ami-id`, `instance-id`, `serviceAccounts`, `root:x:`).

---

### API8:2023 — Misconfig (`misconfig.py`)

Three sub-checks:

1. **Exposed paths** — 16 paths probed including `.env`, `swagger.json`,
   `actuator/env`, `.git/config`, `phpinfo.php`.

2. **Security headers** — 5 mandatory headers checked on `GET /`:
   HSTS, X-Content-Type-Options, X-Frame-Options, CSP,
   Permissions-Policy.

3. **CORS** — `GET /api/v1/users` with `Origin: https://evil.attacker.com`.
   If reflected in `Access-Control-Allow-Origin` + credentials → HIGH.
   If reflected without credentials → MEDIUM.

---

## 4. Output Formats

### JSON (`--format json`)
Full structured output. Fields per finding:
`finding_id`, `timestamp`, `severity`, `owasp_id`, `owasp_name`,
`endpoint`, `method`, `description`, `evidence`, `cwe`,
`owasp_url`, `remediation`, `cvss_score`.

### Markdown (`--format markdown`)
Human-readable report with executive summary table, per-finding
sections with evidence, and remediation text.

### SARIF 2.1.0 (`--format sarif`)
Machine-readable. Compatible with GitHub Advanced Security,
Semgrep, and most SIEM/SOAR platforms that accept SARIF input.

---

## 5. Usage

```bash
# Scan with OpenAPI spec
python -m apistrike scan \
  --target https://api.example.com \
  --spec openapi.yaml \
  --format all \
  --output report.json

# Scan without spec (common path discovery)
python -m apistrike scan \
  --target https://api.example.com \
  --format markdown \
  --output report.md

# Selective modules
python -m apistrike scan \
  --target https://staging.api.example.com \
  --modules bola,auth,ssrf \
  --format json
```

---

## 6. False Positive Guidance

| Module | Common FP scenario | Mitigation |
|--------|-------------------|------------|
| BOLA | Public resource endpoints (e.g. `/products/1`) | Filter by `auth_required=True` in spec |
| Auth weak creds | Dev environment with intentionally open auth | Exclude from scope or use `--modules` flag |
| Rate limit | Endpoints behind separate gateway rate limiter | Inspect gateway logs; confirm no 429 in prod |
| SSRF | Intentional webhook proxy service | Add to scope exclusion list |
| Misconfig | `/health` exposed by design (K8s probes) | Add to path exclusion list |

---

## 7. Legal Notice

> APIStrike is designed for **authorised security testing only**.
> Do not run against systems you do not own or have explicit written
> permission to test. Unauthorised use may violate computer fraud laws.
