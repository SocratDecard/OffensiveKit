"""HTTP Headers fingerprinting and security header analysis."""
import logging
from osintkit.modules._base import BaseOsintModule

log = logging.getLogger("osintkit.modules.headers")

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "content-security-policy": "CSP",
    "permissions-policy": "Permissions-Policy",
    "x-xss-protection": "X-XSS-Protection",
    "referrer-policy": "Referrer-Policy",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-resource-policy": "CORP",
}

INFO_HEADERS = ["server", "x-powered-by", "x-aspnet-version",
                "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
                "x-wp-total", "via", "x-cache"]


class HeadersModule(BaseOsintModule):
    def run(self) -> dict:
        scheme = "https"
        if self.target_type == "ip":
            url = f"http://{self.target}"
        else:
            url = f"https://{self.target}"

        resp = None
        for u in [f"https://{self.target}", f"http://{self.target}"]:
            try:
                import requests
                resp = self.session.get(u, timeout=self.timeout,
                                        allow_redirects=True, verify=False)
                url = u
                break
            except Exception:
                continue

        if not resp:
            log.warning("Headers: could not reach %s", self.target)
            return {"error": "unreachable"}

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        present   = {k: headers_lower[k] for k in SECURITY_HEADERS if k in headers_lower}
        missing   = [SECURITY_HEADERS[k] for k in SECURITY_HEADERS if k not in headers_lower]
        info_leak = {k: headers_lower[k] for k in INFO_HEADERS if k in headers_lower}

        # HSTS analysis
        hsts_ok = False
        hsts_raw = headers_lower.get("strict-transport-security", "")
        if hsts_raw:
            try:
                max_age = int([p.split("=")[1] for p in hsts_raw.split(";")
                               if "max-age" in p.lower()][0])
                hsts_ok = max_age >= 31536000  # >= 1 year
            except Exception:
                pass

        result = {
            "url": url,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "server": headers_lower.get("server"),
            "content_type": headers_lower.get("content-type"),
            "security_headers_present": present,
            "missing_headers": missing,
            "info_leaking_headers": info_leak,
            "hsts_max_age_ok": hsts_ok,
            "https_redirect": resp.url.startswith("https://"),
            "score": f"{len(present)}/{len(SECURITY_HEADERS)}",
        }
        log.info("Headers: %d/%d security headers present for %s",
                 len(present), len(SECURITY_HEADERS), self.target)
        return result
