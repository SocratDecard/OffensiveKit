"""Base class for all APIStrike modules."""
import time
import uuid
import logging
import requests
from typing import List, Optional
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules")

OWASP_BASE = "https://owasp.org/API-Security/editions/2023/en/"


def _ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class BaseModule:
    OWASP_ID: str = ""
    OWASP_NAME: str = ""
    OWASP_URL: str = ""
    CWE: str = ""

    def __init__(self, target: str, timeout: int = 10):
        self.target = target.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "APIStrike/1.0 (Security Scanner)",
            "Accept": "application/json",
        })

    def run(self, endpoints: list) -> List[Finding]:
        raise NotImplementedError

    def _get(self, path: str, headers: dict = None, params: dict = None,
             allow_redirects: bool = True) -> Optional[requests.Response]:
        try:
            return self.session.get(
                f"{self.target}{path}", headers=headers, params=params,
                timeout=self.timeout, allow_redirects=allow_redirects, verify=False,
            )
        except requests.RequestException as e:
            log.debug("GET %s failed: %s", path, e)
            return None

    def _post(self, path: str, json_body: dict = None,
              headers: dict = None) -> Optional[requests.Response]:
        try:
            return self.session.post(
                f"{self.target}{path}", json=json_body, headers=headers,
                timeout=self.timeout, verify=False,
            )
        except requests.RequestException as e:
            log.debug("POST %s failed: %s", path, e)
            return None

    def _make_finding(self, severity: str, endpoint: str, method: str,
                      description: str, evidence: dict, remediation: str,
                      cvss: float = 0.0) -> Finding:
        return Finding(
            finding_id=f"as-{uuid.uuid4().hex[:8]}",
            timestamp=_ts(),
            severity=severity,
            owasp_id=self.OWASP_ID,
            owasp_name=self.OWASP_NAME,
            endpoint=endpoint,
            method=method,
            description=description,
            evidence=evidence,
            cwe=self.CWE,
            owasp_url=self.OWASP_URL,
            remediation=remediation,
            cvss_score=cvss,
        )
