"""OsintKit — passive recon orchestrator."""
import time
import uuid
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any

from osintkit.modules.dns import DNSModule
from osintkit.modules.whois import WhoisModule
from osintkit.modules.subdomains import SubdomainModule
from osintkit.modules.headers import HeadersModule
from osintkit.modules.emails import EmailModule
from osintkit.modules.asn import ASNModule
from osintkit.modules.shodan_passive import ShodanPassiveModule

log = logging.getLogger("osintkit.engine")

MODULE_REGISTRY = {
    "dns":      DNSModule,
    "whois":    WhoisModule,
    "subdomains": SubdomainModule,
    "headers":  HeadersModule,
    "emails":   EmailModule,
    "asn":      ASNModule,
    "shodan":   ShodanPassiveModule,
}


@dataclass
class ReconResult:
    run_id: str
    target: str
    target_type: str      # domain | ip | email | username
    started_at: str
    finished_at: str
    findings: Dict[str, Any] = field(default_factory=dict)
    summary: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)


class OsintKitEngine:
    def __init__(self, target: str, modules: Optional[List[str]] = None, timeout: int = 15):
        self.target = target.strip()
        self.timeout = timeout
        self.run_id = f"ok-{uuid.uuid4().hex[:8]}"
        self.target_type = self._classify_target()

        if modules and modules != ["all"]:
            self._modules = {k: MODULE_REGISTRY[k] for k in modules
                             if k in MODULE_REGISTRY}
        else:
            self._modules = dict(MODULE_REGISTRY)
        log.info("OsintKit [%s] target=%s type=%s modules=%s",
                 self.run_id, self.target, self.target_type, list(self._modules))

    def _classify_target(self) -> str:
        import re
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", self.target):
            return "ip"
        if "@" in self.target:
            return "email"
        if re.match(r"^[a-zA-Z0-9_\-\.]+\.[a-zA-Z]{2,}$", self.target):
            return "domain"
        return "username"

    def run(self) -> ReconResult:
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        findings: Dict[str, Any] = {}
        errors: list = []

        for name, ModClass in self._modules.items():
            try:
                mod = ModClass(target=self.target,
                               target_type=self.target_type,
                               timeout=self.timeout)
                result = mod.run()
                findings[name] = result
                log.info("Module %s: %d records", name, self._count(result))
            except Exception as e:
                log.error("Module %s failed: %s", name, e)
                errors.append({"module": name, "error": str(e)})
                findings[name] = {}

        finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        summary = self._build_summary(findings)

        return ReconResult(
            run_id=self.run_id,
            target=self.target,
            target_type=self.target_type,
            started_at=started_at,
            finished_at=finished_at,
            findings=findings,
            summary=summary,
            errors=errors,
        )

    @staticmethod
    def _count(result) -> int:
        if isinstance(result, dict):
            return sum(len(v) if isinstance(v, list) else 1
                       for v in result.values() if v)
        if isinstance(result, list):
            return len(result)
        return 1 if result else 0

    def _build_summary(self, findings: dict) -> dict:
        dns = findings.get("dns", {})
        return {
            "ip_addresses": dns.get("A", []),
            "mx_records":   dns.get("MX", []),
            "subdomains_found": len(findings.get("subdomains", {}).get("subdomains", [])),
            "emails_found": len(findings.get("emails", {}).get("emails", [])),
            "open_ports":   findings.get("shodan", {}).get("ports", []),
            "asn":          findings.get("asn", {}).get("asn"),
            "registrar":    findings.get("whois", {}).get("registrar"),
            "spf_valid":    findings.get("dns", {}).get("spf_valid"),
            "dmarc_present": bool(findings.get("dns", {}).get("DMARC")),
            "security_headers_missing": findings.get("headers", {}).get("missing_headers", []),
        }
