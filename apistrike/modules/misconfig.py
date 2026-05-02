"""Security Misconfiguration — API8:2023."""
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.misconfig")

EXPOSED_PATHS = [
    ("/swagger.json",   "Swagger UI spec exposed"),
    ("/openapi.json",   "OpenAPI spec exposed"),
    ("/openapi.yaml",   "OpenAPI YAML spec exposed"),
    ("/.env",           ".env file exposed"),
    ("/config.json",    "Config JSON exposed"),
    ("/api/docs",       "API docs UI exposed"),
    ("/api/swagger",    "Swagger UI exposed"),
    ("/actuator",       "Spring Boot Actuator exposed"),
    ("/actuator/env",   "Spring Actuator /env endpoint"),
    ("/actuator/health","Spring Actuator /health"),
    ("/metrics",        "Prometheus /metrics exposed"),
    ("/debug",          "Debug endpoint exposed"),
    ("/phpinfo.php",    "PHP info exposed"),
    ("/.git/config",    "Git config exposed"),
    ("/server-status",  "Apache server-status exposed"),
    ("/trace",          "HTTP TRACE method / trace endpoint"),
]

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS not set",
    "x-content-type-options":    "X-Content-Type-Options missing",
    "x-frame-options":            "X-Frame-Options missing",
    "content-security-policy":    "Content-Security-Policy missing",
    "permissions-policy":         "Permissions-Policy missing",
}

CORS_REFLECT_ORIGIN = "https://evil.attacker.com"


class MisconfigModule(BaseModule):
    OWASP_ID   = "API8:2023"
    OWASP_NAME = "Security Misconfiguration"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"
    CWE        = "CWE-16"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        findings += self._test_exposed_paths()
        findings += self._test_security_headers()
        findings += self._test_cors()
        return findings

    def _test_exposed_paths(self) -> List[Finding]:
        findings = []
        for path, label in EXPOSED_PATHS:
            resp = self._get(path)
            if resp and resp.status_code == 200 and len(resp.content) > 30:
                sev = "HIGH" if any(x in path for x in (".env","git","actuator/env")) else "MEDIUM"
                findings.append(self._make_finding(
                    severity=sev,
                    endpoint=path, method="GET",
                    description=f"{label} at {path}: HTTP 200, {len(resp.content)} bytes.",
                    evidence={"status": resp.status_code,
                               "response_length": len(resp.content),
                               "snippet": resp.text[:300]},
                    remediation=(
                        f"Restrict access to {path} via firewall rules or reverse proxy ACLs. "
                        "Do not expose spec files, config, or debug endpoints in production."
                    ),
                    cvss=6.5 if sev == "MEDIUM" else 8.2,
                ))
                log.warning("[%s] API8:2023 Exposed path: %s", sev, path)
        return findings

    def _test_security_headers(self) -> List[Finding]:
        resp = self._get("/")
        if not resp:
            return []
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        missing = {h: label for h, label in SECURITY_HEADERS.items()
                   if h not in headers_lower}
        if missing:
            return [self._make_finding(
                severity="LOW",
                endpoint="/", method="GET",
                description=(
                    f"Missing security headers: {', '.join(missing.values())}"
                ),
                evidence={"missing": list(missing.keys()),
                           "present": [k for k in SECURITY_HEADERS if k in headers_lower]},
                remediation=(
                    "Add HSTS, X-Content-Type-Options, X-Frame-Options, CSP, "
                    "and Permissions-Policy headers to all API responses."
                ),
                cvss=3.1,
            )]
        return []

    def _test_cors(self) -> List[Finding]:
        resp = self._get("/api/v1/users",
                         headers={"Origin": CORS_REFLECT_ORIGIN})
        if not resp:
            return []
        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")
        if acao == CORS_REFLECT_ORIGIN or acao == "*":
            sev = "HIGH" if acac.lower() == "true" else "MEDIUM"
            return [self._make_finding(
                severity=sev,
                endpoint="/api/v1/users", method="GET",
                description=(
                    f"Permissive CORS: Origin '{CORS_REFLECT_ORIGIN}' is reflected in "
                    f"Access-Control-Allow-Origin. "
                    + ("Credentials allowed — cross-origin authenticated requests possible."
                       if acac.lower() == "true" else "")
                ),
                evidence={"acao_header": acao, "acac_header": acac,
                           "test_origin": CORS_REFLECT_ORIGIN},
                remediation=(
                    "Maintain an explicit allowlist of permitted origins. "
                    "Never use wildcard (*) with credentials. "
                    "Do not reflect arbitrary Origin header values."
                ),
                cvss=8.0 if sev == "HIGH" else 5.4,
            )]
        return []
