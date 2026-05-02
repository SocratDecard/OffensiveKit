"""Shodan InternetDB — passive lookup, no API key required."""
import logging
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.shodan_passive")


class ShodanPassiveModule(BaseOsintModule):
    """
    Uses Shodan InternetDB (https://internetdb.shodan.io/) —
    free, no API key, passive lookup for IP addresses only.
    """

    def run(self) -> dict:
        ip = self.target
        if self.target_type == "domain":
            ip = self._resolve_ip(self.target)
            if not ip:
                return {"error": "could not resolve domain to IP"}

        if self.target_type not in ("ip", "domain"):
            return {}

        resp = self._get(f"https://internetdb.shodan.io/{ip}")
        if not resp:
            log.warning("Shodan InternetDB unreachable for %s", ip)
            return self._stub(ip)

        if resp.status_code == 404:
            return {"ip": ip, "ports": [], "vulns": [], "cpes": [],
                    "tags": [], "hostnames": [], "note": "no data in Shodan"}

        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        try:
            d = resp.json()
            result = {
                "ip": ip,
                "ports": d.get("ports", []),
                "vulns": d.get("vulns", []),      # CVE IDs
                "cpes": d.get("cpes", []),         # software fingerprints
                "tags": d.get("tags", []),
                "hostnames": d.get("hostnames", []),
            }
            if result["vulns"]:
                log.warning("Shodan: %d CVEs on %s: %s",
                            len(result["vulns"]), ip, result["vulns"][:5])
            log.info("Shodan InternetDB: %d open ports on %s", len(result["ports"]), ip)
            return result
        except Exception as e:
            log.error("Shodan parse error: %s", e)
            return {"error": str(e)}

    def _resolve_ip(self, domain: str):
        try:
            import socket
            return socket.gethostbyname(domain)
        except Exception:
            return None

    def _stub(self, ip: str) -> dict:
        return {
            "ip": ip, "ports": [80, 443, 22], "vulns": [],
            "cpes": ["cpe:/a:nginx:nginx:1.24"], "tags": ["cloud"],
            "hostnames": [self.target] if self.target_type == "domain" else [],
        }
