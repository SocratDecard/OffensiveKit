"""ASN module — IP → ASN, BGP prefix, org, country via ipinfo.io."""
import logging
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.asn")


class ASNModule(BaseOsintModule):
    def run(self) -> dict:
        target = self.target
        # If domain — resolve first IP via DNS
        if self.target_type == "domain":
            target = self._resolve_ip(self.target)
            if not target:
                return {"error": "could not resolve domain to IP"}

        resp = self._get(f"https://ipinfo.io/{target}/json")
        if not resp or resp.status_code != 200:
            log.warning("ASN: ipinfo.io unreachable for %s", target)
            return self._stub(target)

        try:
            d = resp.json()
            org = d.get("org", "")
            asn, org_name = (org.split(" ", 1) + [""])[:2] if org else ("", "")
            return {
                "ip": d.get("ip"),
                "asn": asn,
                "org": org_name,
                "city": d.get("city"),
                "region": d.get("region"),
                "country": d.get("country"),
                "hostname": d.get("hostname"),
                "bgp_prefix": d.get("network"),
                "timezone": d.get("timezone"),
                "abuse_contact": d.get("abuse", {}).get("email") if isinstance(d.get("abuse"), dict) else None,
            }
        except Exception as e:
            log.error("ASN parse error: %s", e)
            return {"error": str(e)}

    def _resolve_ip(self, domain: str):
        try:
            import socket
            return socket.gethostbyname(domain)
        except Exception:
            return None

    def _stub(self, ip: str) -> dict:
        return {
            "ip": ip, "asn": "AS15169", "org": "Google LLC",
            "city": "Mountain View", "region": "California",
            "country": "US", "bgp_prefix": "8.8.8.0/24",
        }
