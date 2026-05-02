"""Broken Authentication — API2:2023."""
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.auth")

WEAK_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
    ("test", "test"), ("user", "user"), ("root", "root"),
    ("guest", "guest"), ("api", "api123"),
]
AUTH_PATHS = ["/login", "/auth/login", "/api/login", "/api/v1/auth/login",
              "/api/v1/login", "/auth/token", "/token", "/oauth/token"]
JWT_NONE_HEADER = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"  # {"alg":"none","typ":"JWT"}


class AuthModule(BaseModule):
    OWASP_ID   = "API2:2023"
    OWASP_NAME = "Broken Authentication"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"
    CWE        = "CWE-287"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        findings += self._test_weak_creds()
        findings += self._test_no_auth(endpoints)
        findings += self._test_jwt_none()
        return findings

    def _test_weak_creds(self) -> List[Finding]:
        for path in AUTH_PATHS:
            for username, password in WEAK_CREDS:
                resp = self._post(path, json_body={"username": username, "password": password})
                if resp is None:
                    continue
                if resp.status_code in (200, 201) and (
                    "token" in resp.text.lower() or "access" in resp.text.lower()
                ):
                    return [self._make_finding(
                        severity="CRITICAL",
                        endpoint=path, method="POST",
                        description=(
                            f"Weak credential accepted on {path}: "
                            f"username='{username}' password='{password}' "
                            f"returned HTTP {resp.status_code} with apparent token response."
                        ),
                        evidence={"username": username, "password": password,
                                  "status": resp.status_code,
                                  "response_snippet": resp.text[:300]},
                        remediation=(
                            "Enforce strong password policy; implement account lockout "
                            "after 5 failed attempts; add MFA for all privileged accounts."
                        ),
                        cvss=9.8,
                    )]
        return []

    def _test_no_auth(self, endpoints: list) -> List[Finding]:
        findings = []
        auth_endpoints = [ep for ep in endpoints if ep.auth_required]
        for ep in auth_endpoints[:10]:  # limit to first 10 to avoid DoS
            resp = self._get(ep.path)
            if resp and resp.status_code == 200 and len(resp.content) > 100:
                findings.append(self._make_finding(
                    severity="HIGH",
                    endpoint=ep.path, method="GET",
                    description=(
                        f"Endpoint {ep.path} marked as auth-required in spec "
                        f"but returned HTTP 200 without credentials. "
                        "Authentication may not be enforced."
                    ),
                    evidence={"status": resp.status_code,
                               "response_length": len(resp.content),
                               "spec_auth_required": True},
                    remediation=(
                        "Verify authentication middleware is applied to all protected routes. "
                        "Use a centralised auth gateway rather than per-route checks."
                    ),
                    cvss=7.5,
                ))
                log.warning("[HIGH] API2:2023 No-auth bypass on %s", ep.path)
        return findings

    def _test_jwt_none(self) -> List[Finding]:
        """Test if server accepts JWT with alg:none."""
        import base64
        payload = base64.urlsafe_b64encode(b'{"sub":"1","role":"admin"}').rstrip(b"=").decode()
        fake_jwt = f"{JWT_NONE_HEADER}.{payload}."
        for path in ["/api/v1/users", "/api/v1/admin/users", "/users"]:
            resp = self._get(path, headers={"Authorization": f"Bearer {fake_jwt}"})
            if resp and resp.status_code == 200 and len(resp.content) > 50:
                return [self._make_finding(
                    severity="CRITICAL",
                    endpoint=path, method="GET",
                    description=(
                        f"JWT 'alg:none' attack succeeded on {path}. "
                        "Server accepted an unsigned JWT token, bypassing signature validation."
                    ),
                    evidence={"token_used": fake_jwt[:60] + "...",
                               "status": resp.status_code},
                    remediation=(
                        "Reject JWTs with alg:none. Whitelist allowed algorithms "
                        "(RS256, ES256). Use a hardened JWT library. "
                        "Never trust the algorithm specified in the token header."
                    ),
                    cvss=9.1,
                )]
        return []
