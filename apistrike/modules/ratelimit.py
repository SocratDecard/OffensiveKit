"""Rate Limit / Unrestricted Resource Consumption — API4:2023."""
import time
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.ratelimit")

BURST_COUNT   = 30    # requests in burst
BURST_WINDOW  = 5.0   # seconds
RATE_LIMIT_HEADERS = ["x-ratelimit-limit", "x-ratelimit-remaining",
                       "ratelimit-limit", "retry-after", "x-rate-limit"]


class RateLimitModule(BaseModule):
    OWASP_ID   = "API4:2023"
    OWASP_NAME = "Unrestricted Resource Consumption"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
    CWE        = "CWE-770"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        # Pick a lightweight GET endpoint to burst
        candidates = [ep for ep in endpoints
                      if ep.method == "GET" and ep.path not in ("/health", "/metrics")]
        if not candidates:
            candidates = endpoints[:1]
        if not candidates:
            return []

        target_ep = candidates[0]
        findings += self._burst_test(target_ep)
        findings += self._check_rate_limit_headers(target_ep)
        return findings

    def _burst_test(self, ep) -> List[Finding]:
        statuses = []
        start = time.time()
        for _ in range(BURST_COUNT):
            resp = self._get(ep.path)
            if resp:
                statuses.append(resp.status_code)
        elapsed = time.time() - start

        too_many = statuses.count(429)
        success  = statuses.count(200)

        if too_many == 0 and success >= BURST_COUNT * 0.8:
            return [self._make_finding(
                severity="MEDIUM",
                endpoint=ep.path, method="GET",
                description=(
                    f"No rate limiting detected on {ep.path}: "
                    f"{BURST_COUNT} requests in {elapsed:.1f}s — all returned HTTP 200. "
                    "Endpoint appears to have no throttling protection."
                ),
                evidence={
                    "burst_count": BURST_COUNT,
                    "elapsed_sec": round(elapsed, 2),
                    "http_200_count": success,
                    "http_429_count": too_many,
                },
                remediation=(
                    "Implement per-IP and per-user rate limiting (e.g. token bucket). "
                    "Return HTTP 429 with Retry-After header when limit exceeded. "
                    "Consider request size limits and query complexity limits for GraphQL."
                ),
                cvss=5.3,
            )]
        return []

    def _check_rate_limit_headers(self, ep) -> List[Finding]:
        resp = self._get(ep.path)
        if not resp:
            return []
        headers_lower = {h.lower(): v for h, v in resp.headers.items()}
        missing = [h for h in RATE_LIMIT_HEADERS if h not in headers_lower]
        if len(missing) == len(RATE_LIMIT_HEADERS):
            return [self._make_finding(
                severity="LOW",
                endpoint=ep.path, method="GET",
                description=(
                    f"No rate-limit response headers on {ep.path}. "
                    "Client cannot determine quota status."
                ),
                evidence={"missing_headers": missing,
                           "present_headers": list(headers_lower.keys())[:20]},
                remediation=(
                    "Add X-RateLimit-Limit, X-RateLimit-Remaining, "
                    "and Retry-After headers to all rate-limited endpoints."
                ),
                cvss=2.6,
            )]
        return []
