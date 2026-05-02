# OsintKit — Passive Reconnaissance Guide

> Version 1.0.0 · May 2026 · OffensiveKit Project

---

## 1. Philosophy

OsintKit performs **100% passive reconnaissance** — it never touches the
target system directly (except the `headers` module which makes a single
HTTP GET, clearly flagged). All data comes from public APIs and services:

| Source | Data type | Requires key |
|--------|-----------|-------------|
| crt.sh | Subdomains from CT logs | No |
| HackerTarget | Subdomain lookup | No |
| ipinfo.io | ASN, BGP, geolocation | No (rate limited) |
| Shodan InternetDB | Open ports, CVEs, CPEs | No |
| Hunter.io | Email addresses | Optional (API key) |
| dnspython | DNS records, zone transfer | No |
| python-whois | WHOIS data | No |

---

## 2. Module Reference

### DNS (`dns.py`)

Records collected: `A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CNAME`.

**SPF analysis:**
- Exactly one SPF record is valid per RFC 7208
- Multiple SPF records cause lookup failures (reported as `spf_valid: false`)

**DMARC:**
- Queried at `_dmarc.<domain>`
- `p=none` is a weak policy (monitoring only) — flag in report

**DKIM:**
- 17 common selectors probed: `default`, `google`, `mail`, `dkim`,
  `selector1`, `selector2`, `mandrill`, `mailgun`, `sendgrid`, `amazonses`, …

**Zone transfer:**
- AXFR attempted against each NS record
- Expected to fail on hardened servers
- If successful: CRITICAL finding, full zone names returned

---

### WHOIS (`whois.py`)

Fields: `registrar`, `creation_date`, `expiration_date`, `name_servers`,
`status`, `emails`, `org`, `country`.

**Analysis tips:**
- Recent registration (< 6 months) combined with DGA-like name → phishing indicator
- Privacy-protected registrant → use registrar abuse contact instead
- Expiring domain → possible domain hijack risk

---

### Subdomains (`subdomains.py`)

Two passive sources combined and deduplicated:

1. **crt.sh** — Certificate Transparency log search for `%.target.com`
2. **HackerTarget** — Free host search API

**Post-processing:**
- Wildcard entries (`*.example.com`) stripped and root extracted
- Root domain excluded from results
- Results sorted alphabetically

---

### HTTP Headers (`headers.py`)

Makes a single HTTP GET to the target (HTTPS preferred, HTTP fallback).

**Security headers graded (9 total):**

| Header | Risk if missing |
|--------|----------------|
| `Strict-Transport-Security` | Downgrade attacks, MITM |
| `Content-Security-Policy` | XSS, injection |
| `X-Content-Type-Options` | MIME sniffing |
| `X-Frame-Options` | Clickjacking |
| `Permissions-Policy` | Browser feature abuse |
| `X-XSS-Protection` | Reflected XSS (legacy) |
| `Referrer-Policy` | Information leakage |
| `Cross-Origin-Opener-Policy` | Spectre, XS-Leaks |
| `Cross-Origin-Resource-Policy` | Cross-origin data leakage |

**Info-leaking headers detected:**
`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`,
`X-Generator`, `X-Drupal-Cache`, `X-WP-Total`, `Via`, `X-Cache`.

---

### Emails (`emails.py`)

Two sources:

1. **Pattern generation** — 15 templates × common names = ~60 candidate addresses.
   Always include generic mailboxes: `info@`, `admin@`, `support@`, `security@`,
   `abuse@`, `contact@`, `noreply@`.

2. **Hunter.io** — Free tier returns up to 10 emails without API key.
   Pass `--hunter-key <key>` to unlock full results.

> ⚠️ Generated emails are **candidate patterns**, not verified. Use
> `verify-email` or SMTP VRFY to confirm deliverability.

---

### ASN (`asn.py`)

Queries `https://ipinfo.io/<ip>/json` — free, no key required for ~50k requests/month.

Fields returned: `ip`, `asn`, `org`, `city`, `region`, `country`,
`hostname`, `bgp_prefix`, `timezone`, `abuse_contact`.

If target is a domain, resolves to first A record before querying.

---

### Shodan InternetDB (`shodan_passive.py`)

Uses `https://internetdb.shodan.io/<ip>` — **no API key required**, completely
passive (reads Shodan's pre-crawled database snapshot).

Fields: `ports`, `vulns` (CVE IDs), `cpes` (software fingerprints),
`tags`, `hostnames`.

**CVE triage:** Cross-reference `vulns` list with NVD/EPSS for exploitability.
CVEs with EPSS > 0.5 should be escalated immediately.

---

## 3. Usage

```bash
# Full recon, all modules
python -m osintkit recon --target example.com --format all --output report.json

# Domain with specific modules
python -m osintkit recon \
  --target api.example.com \
  --modules dns,subdomains,headers,shodan \
  --format markdown \
  --output recon.md

# IP address
python -m osintkit recon --target 93.184.216.34 --modules asn,shodan,headers

# Timeout for slow DNS
python -m osintkit recon --target example.com --timeout 30
```

---

## 4. Interpreting Results — Priority Order

```
1. Zone Transfer success       → CRITICAL (immediate remediation)
2. CVEs in Shodan vulns        → Cross-ref EPSS; HIGH if EPSS > 0.3
3. Admin/secret emails exposed → HIGH (spear-phishing surface)
4. DMARC p=none or missing     → MEDIUM (email spoofing)
5. SPF invalid (>1 record)     → MEDIUM
6. Missing HSTS                → MEDIUM
7. Server/X-Powered-By leak    → LOW (tech fingerprint)
8. Subdomains with dev/staging → Informational (attack surface)
```

---

## 5. OPSEC Notes

- All requests use `User-Agent: OsintKit/1.0 (Passive Recon)` — identifiable
- crt.sh and HackerTarget log queries — acceptable for authorised assessments
- ipinfo.io and Shodan InternetDB are read-only public mirrors — no active probe
- The `headers` module makes a **single active HTTP request** — note in ROE

---

## 6. Legal Notice

> OsintKit is designed for **authorised security assessments** and
> **defensive threat intelligence** only. All sources used are public APIs.
> Do not use findings to harass, threaten, or unlawfully access individuals
> or organisations. Comply with applicable laws in your jurisdiction.
