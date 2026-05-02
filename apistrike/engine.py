"""APIStrike — scan orchestrator."""
import time
import uuid
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from apistrike.parsers.openapi import OpenAPIParser
from apistrike.modules.bola import BOLAModule
from apistrike.modules.auth import AuthModule
from apistrike.modules.bopla import BOPLAModule
from apistrike.modules.ratelimit import RateLimitModule
from apistrike.modules.bfla import BFLAModule
from apistrike.modules.ssrf import SSRFModule
from apistrike.modules.misconfig import MisconfigModule

log = logging.getLogger("apistrike.engine")

ALL_MODULES = [
    BOLAModule, AuthModule, BOPLAModule,
    RateLimitModule, BFLAModule, SSRFModule, MisconfigModule,
]

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    finding_id: str
    timestamp: str
    severity: str           # CRITICAL | HIGH | MEDIUM | LOW | INFO
    owasp_id: str           # API1:2023 … API10:2023
    owasp_name: str
    endpoint: str
    method: str
    description: str
    evidence: dict          # request/response snippets
    cwe: str
    owasp_url: str
    remediation: str
    cvss_score: float = 0.0


@dataclass
class ScanResult:
    scan_id: str
    target: str
    spec_path: Optional[str]
    started_at: str
    finished_at: str
    endpoints_tested: int
    findings: List[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class APIStrikeEngine:
    def __init__(self, target: str, spec_path: Optional[str] = None,
                 modules: Optional[List[str]] = None, timeout: int = 10):
        self.target = target.rstrip("/")
        self.spec_path = spec_path
        self.timeout = timeout
        self.scan_id = f"as-{uuid.uuid4().hex[:8]}"
        self._spec = None
        self._modules = ALL_MODULES
        if modules:
            names = [m.lower() for m in modules]
            self._modules = [m for m in ALL_MODULES
                             if m.__name__.replace("Module", "").lower() in names]

    def run(self) -> ScanResult:
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        log.info("APIStrike scan [%s] → %s", self.scan_id, self.target)

        endpoints = []
        if self.spec_path:
            parser = OpenAPIParser(self.spec_path)
            endpoints = parser.extract_endpoints(self.target)
            log.info("Parsed %d endpoints from spec", len(endpoints))
        else:
            # Fallback: test common paths
            endpoints = self._common_endpoints()
            log.info("No spec — using %d common endpoints", len(endpoints))

        all_findings: List[Finding] = []
        for ModClass in self._modules:
            mod = ModClass(target=self.target, timeout=self.timeout)
            try:
                findings = mod.run(endpoints)
                all_findings.extend(findings)
                log.info("%s: %d finding(s)", ModClass.__name__, len(findings))
            except Exception as e:
                log.error("%s failed: %s", ModClass.__name__, e)

        all_findings.sort(key=lambda f: SEVERITY_RANK.get(f.severity, 99))
        finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        return ScanResult(
            scan_id=self.scan_id,
            target=self.target,
            spec_path=self.spec_path,
            started_at=started_at,
            finished_at=finished_at,
            endpoints_tested=len(endpoints),
            findings=[asdict(f) for f in all_findings],
            stats={
                "total_findings": len(all_findings),
                "critical": sum(1 for f in all_findings if f.severity == "CRITICAL"),
                "high":     sum(1 for f in all_findings if f.severity == "HIGH"),
                "medium":   sum(1 for f in all_findings if f.severity == "MEDIUM"),
                "low":      sum(1 for f in all_findings if f.severity == "LOW"),
                "owasp_ids_triggered": list({f.owasp_id for f in all_findings}),
            },
        )

    def _common_endpoints(self):
        from apistrike.parsers.openapi import Endpoint
        paths = [
            "/api/v1/users", "/api/v1/users/1", "/api/v1/users/2",
            "/api/v1/orders", "/api/v1/orders/1",
            "/api/v1/admin/users", "/api/v1/admin/settings",
            "/api/v2/users", "/api/users", "/users",
            "/health", "/metrics", "/swagger.json", "/openapi.json",
            "/.env", "/config", "/api/docs",
        ]
        methods = ["GET", "POST", "PUT", "DELETE", "PATCH"]
        endpoints = []
        for p in paths:
            for m in ["GET"]:
                endpoints.append(Endpoint(path=p, method=m, params={}, body=None,
                                          auth_required=True, tags=[]))
        return endpoints
