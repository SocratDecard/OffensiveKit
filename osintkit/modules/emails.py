"""Email harvesting — pattern generation + Hunter.io-compatible."""
import re
import logging
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.emails")

PATTERNS = [
    "{first}.{last}@{domain}",
    "{first}{last}@{domain}",
    "{f}{last}@{domain}",
    "{first}_{last}@{domain}",
    "{first}@{domain}",
    "info@{domain}",
    "admin@{domain}",
    "support@{domain}",
    "security@{domain}",
    "abuse@{domain}",
    "noreply@{domain}",
    "contact@{domain}",
    "hello@{domain}",
    "dev@{domain}",
    "api@{domain}",
]

COMMON_NAMES = [
    ("john", "smith"), ("jane", "doe"), ("admin", ""),
    ("info", ""), ("support", ""), ("security", ""),
]


class EmailModule(BaseOsintModule):
    def run(self) -> dict:
        if self.target_type not in ("domain",):
            return {}

        emails = set()
        emails.update(self._generate_patterns())
        emails.update(self._hunter_io())

        return {
            "emails": sorted(emails),
            "count": len(emails),
            "domain": self.target,
            "note": "Pattern-generated + passive sources. Verify before use.",
        }

    def _generate_patterns(self) -> list:
        generated = []
        for first, last in COMMON_NAMES:
            for pat in PATTERNS:
                try:
                    email = pat.format(
                        first=first, last=last,
                        f=first[0] if first else "",
                        domain=self.target,
                    )
                    if "@" in email and not email.startswith("@"):
                        generated.append(email.lower())
                except Exception:
                    pass
        return list(set(generated))

    def _hunter_io(self) -> list:
        """
        Hunter.io free API (no key needed for domain search, limited results).
        Falls back gracefully if unavailable.
        """
        resp = self._get(
            "https://hunter.io/api/v2/domain-search",
            params={"domain": self.target, "limit": 10, "api_key": "none"},
        )
        if not resp or resp.status_code not in (200, 401, 403):
            return []
        try:
            data = resp.json()
            emails = []
            for e in data.get("data", {}).get("emails", []):
                addr = e.get("value")
                if addr:
                    emails.append(addr)
            return emails
        except Exception:
            return []
