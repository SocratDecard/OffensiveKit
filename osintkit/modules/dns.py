"""DNS Module — A, MX, NS, TXT, SPF, DMARC, DKIM, zone transfer."""
import logging
from typing import Any, Dict, List
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.dns")

try:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.exception
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False
    log.warning("dnspython not installed — DNS module will use stub data")

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
DKIM_SELECTORS = ["default", "google", "mail", "dkim", "k1", "s1", "s2", "selector1", "selector2"]


class DNSModule(BaseOsintModule):
    def run(self) -> Dict[str, Any]:
        if self.target_type not in ("domain",):
            return {}

        domain = self.target
        result: Dict[str, Any] = {}

        if not HAS_DNSPYTHON:
            return self._stub()

        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout

        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(domain, rtype)
                result[rtype] = [str(r) for r in answers]
            except Exception:
                result[rtype] = []

        # SPF analysis
        txt_records = result.get("TXT", [])
        spf = [r for r in txt_records if "v=spf1" in r.lower()]
        result["SPF"] = spf
        result["spf_valid"] = len(spf) == 1  # exactly one SPF record is correct

        # DMARC
        try:
            dmarc = resolver.resolve(f"_dmarc.{domain}", "TXT")
            result["DMARC"] = [str(r) for r in dmarc]
        except Exception:
            result["DMARC"] = []

        # DKIM (try common selectors)
        dkim_found = []
        for sel in DKIM_SELECTORS:
            try:
                ans = resolver.resolve(f"{sel}._domainkey.{domain}", "TXT")
                dkim_found.append({"selector": sel, "record": str(ans[0])})
            except Exception:
                pass
        result["DKIM"] = dkim_found

        # Zone transfer attempt (diagnostic — expected to fail on hardened servers)
        result["zone_transfer"] = self._try_zone_transfer(domain, result.get("NS", []))

        log.info("DNS: %d record types collected for %s", len(result), domain)
        return result

    def _try_zone_transfer(self, domain: str, nameservers: List[str]) -> dict:
        for ns_str in nameservers[:3]:
            ns = ns_str.rstrip(".")
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=5))
                names = [str(n) for n in z.nodes.keys()]
                log.warning("ZONE TRANSFER SUCCEEDED on %s via %s — %d names", domain, ns, len(names))
                return {"success": True, "nameserver": ns, "names": names[:50]}
            except Exception:
                pass
        return {"success": False}

    def _stub(self) -> dict:
        return {
            "A": ["93.184.216.34"],
            "MX": ["10 mail.example.com."],
            "NS": ["ns1.example.com.", "ns2.example.com."],
            "TXT": ["v=spf1 include:_spf.google.com ~all"],
            "SPF": ["v=spf1 include:_spf.google.com ~all"],
            "spf_valid": True,
            "DMARC": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            "DKIM": [{"selector": "google", "record": "v=DKIM1; k=rsa; p=MIGfMA0..."}],
            "zone_transfer": {"success": False},
        }
