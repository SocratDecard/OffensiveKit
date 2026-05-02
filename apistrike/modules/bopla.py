"""BOPLA — Broken Object Property Level Auth (API3:2023)."""
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.bopla")

MASS_ASSIGN_PROBES = [
    {"role": "admin"},
    {"isAdmin": True},
    {"admin": True},
    {"privilege": "superuser"},
    {"permissions": ["admin", "write", "delete"]},
    {"verified": True},
    {"balance": 999999},
    {"credits": 999999},
]

SENSITIVE_FIELDS = ["password", "passwordHash", "secret", "apiKey",
                    "creditCard", "ssn", "privateKey", "token"]


class BOPLAModule(BaseModule):
    OWASP_ID   = "API3:2023"
    OWASP_NAME = "Broken Object Property Level Authorization"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"
    CWE        = "CWE-915"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        findings += self._test_mass_assignment(endpoints)
        findings += self._test_excessive_data_exposure(endpoints)
        return findings

    def _test_mass_assignment(self, endpoints: list) -> List[Finding]:
        findings = []
        write_eps = [ep for ep in endpoints
                     if ep.method in ("POST", "PUT", "PATCH")]
        for ep in write_eps[:8]:
            for probe in MASS_ASSIGN_PROBES:
                resp = self._post(ep.path, json_body=probe)
                if resp is None:
                    continue
                if resp.status_code in (200, 201):
                    # Check if the dangerous field is reflected back
                    for key in probe:
                        if key.lower() in resp.text.lower():
                            findings.append(self._make_finding(
                                severity="HIGH",
                                endpoint=ep.path, method=ep.method,
                                description=(
                                    f"Mass assignment suspected on {ep.path}: "
                                    f"probe field '{key}'='{probe[key]}' "
                                    "was reflected in the response, suggesting "
                                    "the server accepted and stored the injected property."
                                ),
                                evidence={"probe": probe, "status": resp.status_code,
                                           "reflected_key": key,
                                           "response_snippet": resp.text[:300]},
                                remediation=(
                                    "Use an explicit allowlist (DTO/schema) for accepted fields. "
                                    "Never bind raw request body directly to model objects. "
                                    "Deny unlisted properties at the serialization layer."
                                ),
                                cvss=8.1,
                            ))
                            log.warning("[HIGH] API3:2023 Mass assignment on %s key=%s",
                                        ep.path, key)
                            break
        return findings

    def _test_excessive_data_exposure(self, endpoints: list) -> List[Finding]:
        findings = []
        get_eps = [ep for ep in endpoints if ep.method == "GET"]
        for ep in get_eps[:10]:
            resp = self._get(ep.path)
            if resp is None or resp.status_code != 200:
                continue
            body = resp.text.lower()
            exposed = [f for f in SENSITIVE_FIELDS if f.lower() in body]
            if exposed:
                findings.append(self._make_finding(
                    severity="MEDIUM",
                    endpoint=ep.path, method="GET",
                    description=(
                        f"Excessive data exposure on {ep.path}: "
                        f"response contains potentially sensitive fields: "
                        f"{', '.join(exposed)}"
                    ),
                    evidence={"sensitive_fields_found": exposed,
                               "status": resp.status_code,
                               "response_snippet": resp.text[:400]},
                    remediation=(
                        "Return only fields the client actually needs. "
                        "Use response schemas/DTOs to filter output. "
                        "Never return credential hashes, keys, or PII in list endpoints."
                    ),
                    cvss=5.3,
                ))
        return findings
