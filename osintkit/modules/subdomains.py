"""Subdomain enumeration — crt.sh + HackerTarget (passive only)."""
import logging
import json
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.subdomains")


class SubdomainModule(BaseOsintModule):
    def run(self) -> dict:
        if self.target_type != "domain":
            return {}
        subs = set()
        subs.update(self._crtsh())
        subs.update(self._hackertarget())
        result = {
            "subdomains": sorted(subs),
            "count": len(subs),
            "sources": ["crt.sh", "hackertarget"],
        }
        log.info("Subdomains: %d found for %s", len(subs), self.target)
        return result

    def _crtsh(self) -> list:
        resp = self._get("https://crt.sh/",
                         params={"q": f"%.{self.target}", "output": "json"})
        if not resp or resp.status_code != 200:
            return []
        try:
            data = resp.json()
            names = set()
            for entry in data:
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.")
                    if name.endswith(self.target) and name != self.target:
                        names.add(name)
            return list(names)
        except Exception as e:
            log.debug("crt.sh parse error: %s", e)
            return []

    def _hackertarget(self) -> list:
        resp = self._get("https://api.hackertarget.com/hostsearch/",
                         params={"q": self.target})
        if not resp or resp.status_code != 200:
            return []
        subs = []
        for line in resp.text.splitlines():
            parts = line.split(",")
            if parts:
                host = parts[0].strip()
                if host.endswith(self.target) and host != self.target:
                    subs.append(host)
        return subs
