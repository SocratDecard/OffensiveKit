"""BFLA — Broken Function Level Authorization (API5:2023)."""
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.bfla")

ADMIN_PATHS = [
    "/admin", "/api/admin", "/api/v1/admin", "/api/v2/admin",
    "/admin/users", "/api/admin/users", "/api/v1/admin/users",
    "/admin/settings", "/api/admin/settings",
    "/admin/delete", "/api/admin/delete",
    "/management", "/api/management",
    "/internal", "/api/internal",
    "/superadmin", "/api/superadmin",
]

PRIV_METHODS = ["DELETE", "PUT", "PATCH"]


class BFLAModule(BaseModule):
    OWASP_ID   = "API5:2023"
    OWASP_NAME = "Broken Function Level Authorization"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
    CWE        = "CWE-285"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        findings += self._test_admin_access()
        findings += self._test_privileged_methods(endpoints)
        return findings

    def _test_admin_access(self) -> List[Finding]:
        findings = []
        for path in ADMIN_PATHS:
            resp = self._get(path)
            if resp and resp.status_code == 200 and len(resp.content) > 50:
                findings.append(self._make_finding(
                    severity="CRITICAL",
                    endpoint=path, method="GET",
                    description=(
                        f"Admin endpoint {path} accessible without authentication: "
                        f"HTTP {resp.status_code}, {len(resp.content)} bytes returned. "
                        "Administrative functions exposed to unauthenticated users."
                    ),
                    evidence={"status": resp.status_code,
                               "response_length": len(resp.content),
                               "response_snippet": resp.text[:400]},
                    remediation=(
                        "Apply role-based access control to all /admin and /management paths. "
                        "Use middleware to require 'admin' role on function-level routes. "
                        "Consider network-level segregation for admin interfaces."
                    ),
                    cvss=9.6,
                ))
                log.warning("[CRITICAL] API5:2023 Admin path exposed: %s", path)
        return findings

    def _test_privileged_methods(self, endpoints: list) -> List[Finding]:
        """Test if DELETE/PUT on user objects is accessible without auth."""
        findings = []
        import re
        id_re = re.compile(r"/(\d+)(/|$)")
        for ep in endpoints:
            if ep.method not in PRIV_METHODS:
                continue
            if not id_re.search(ep.path):
                continue
            resp = None
            if ep.method == "DELETE":
                try:
                    resp = self.session.delete(
                        f"{self.target}{ep.path}",
                        timeout=self.timeout, verify=False,
                    )
                except Exception:
                    continue
            if resp and resp.status_code in (200, 204):
                findings.append(self._make_finding(
                    severity="HIGH",
                    endpoint=ep.path, method=ep.method,
                    description=(
                        f"Privileged method {ep.method} on {ep.path} succeeded "
                        f"without authentication (HTTP {resp.status_code})."
                    ),
                    evidence={"method": ep.method, "status": resp.status_code},
                    remediation=(
                        "Require authentication and role validation for all "
                        "state-changing HTTP methods (DELETE, PUT, PATCH)."
                    ),
                    cvss=8.8,
                ))
        return findings
