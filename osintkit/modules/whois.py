"""WHOIS Module — registrar, dates, nameservers, registrant."""
import logging
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.whois")

try:
    import whois as pywhois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


def _str(v):
    if v is None:
        return None
    if isinstance(v, list):
        return [str(x) for x in v]
    return str(v)


class WhoisModule(BaseOsintModule):
    def run(self) -> dict:
        if self.target_type not in ("domain",):
            return {}
        if not HAS_WHOIS:
            log.warning("python-whois not installed — returning stub")
            return self._stub()
        try:
            w = pywhois.whois(self.target)
            result = {
                "domain_name":   _str(w.domain_name),
                "registrar":     _str(w.registrar),
                "creation_date": _str(w.creation_date),
                "expiration_date": _str(w.expiration_date),
                "updated_date":  _str(w.updated_date),
                "name_servers":  _str(w.name_servers),
                "status":        _str(w.status),
                "emails":        _str(w.emails),
                "org":           _str(w.org),
                "country":       _str(w.country),
                "registrant_name": _str(getattr(w, "name", None)),
            }
            log.info("WHOIS: collected for %s", self.target)
            return result
        except Exception as e:
            log.error("WHOIS failed: %s", e)
            return {"error": str(e)}

    def _stub(self) -> dict:
        return {
            "domain_name": self.target,
            "registrar": "Example Registrar LLC",
            "creation_date": "2000-01-01",
            "expiration_date": "2027-01-01",
            "name_servers": ["ns1.example.com", "ns2.example.com"],
            "status": "clientTransferProhibited",
            "emails": ["admin@example.com"],
            "org": "Example Org",
            "country": "US",
        }
