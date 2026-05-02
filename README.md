# OffensiveKit

Offensive security tooling suite — **APIStrike** (API Security Testing)
and **OsintKit** (Passive Reconnaissance).

> ⚠️ For authorised security testing and defensive research only.

---

## Structure

```
OffensiveKit/
├── apistrike/          # API Security Scanner (OWASP API Top 10)
│   ├── engine.py
│   ├── __main__.py
│   ├── parsers/        # OpenAPI 3.x + Swagger 2.0
│   ├── modules/        # bola, auth, bopla, ratelimit, bfla, ssrf, misconfig
│   └── reporters/      # JSON, Markdown, SARIF 2.1.0
├── osintkit/           # Passive Recon Framework
│   ├── engine.py
│   ├── __main__.py
│   ├── modules/        # dns, whois, subdomains, headers, emails, asn, shodan
│   └── reporters/      # JSON, Markdown
├── rules/
│   ├── api_payloads.yaml
│   └── osint_patterns.yaml
├── tests/
│   ├── test_apistrike.py   # 32 tests
│   └── test_osintkit.py    # 19 tests
└── docs/
    ├── api_threat_model.md
    └── osint_guide.md
```

---

## Quick Start

```bash
pip install requests click pyyaml dnspython python-whois

# API Security Scan
python -m apistrike scan \
  --target https://api.example.com \
  --spec openapi.yaml \
  --format all

# Passive Recon
python -m osintkit recon \
  --target example.com \
  --format all \
  --output recon.json

# Run tests
pytest tests/ -v
```

---

## OWASP Coverage (APIStrike)

| ID | Name | Module |
|----|------|--------|
| API1:2023 | Broken Object Level Authorization | `bola` |
| API2:2023 | Broken Authentication | `auth` |
| API3:2023 | Broken Object Property Level Auth | `bopla` |
| API4:2023 | Unrestricted Resource Consumption | `ratelimit` |
| API5:2023 | Broken Function Level Authorization | `bfla` |
| API7:2023 | Server Side Request Forgery | `ssrf` |
| API8:2023 | Security Misconfiguration | `misconfig` |

---

## OsintKit Sources (all passive)

crt.sh · HackerTarget · ipinfo.io · Shodan InternetDB · Hunter.io · dnspython · python-whois
