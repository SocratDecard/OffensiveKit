"""BOLA — Broken Object Level Authorization (API1:2023)."""
import re
import logging
from typing import List
from apistrike.modules._base import BaseModule
from apistrike.engine import Finding

log = logging.getLogger("apistrike.modules.bola")

ID_PATTERN = re.compile(r"/(\d+)(/|$)")
ID_VARIANTS = [1, 2, 3, 100, 9999, 0, -1]


class BOLAModule(BaseModule):
    OWASP_ID   = "API1:2023"
    OWASP_NAME = "Broken Object Level Authorization"
    OWASP_URL  = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
    CWE        = "CWE-639"

    def run(self, endpoints: list) -> List[Finding]:
        findings = []
        tested = set()

        for ep in endpoints:
            if ep.method != "GET":
                continue
            if not ID_PATTERN.search(ep.path):
                continue

            base_path = ID_PATTERN.sub(r"/{id}", ep.path)
            if base_path in tested:
                continue
            tested.add(base_path)

            responses = {}
            for obj_id in ID_VARIANTS:
                path = ID_PATTERN.sub(f"/{obj_id}\2", ep.path)
                resp = self._get(path)
                if resp is not None:
                    responses[obj_id] = {"status": resp.status_code,
                                         "length": len(resp.content)}

            # BOLA heuristic: multiple IDs return 200 with different bodies
            ok_ids = [oid for oid, r in responses.items() if r["status"] == 200]
            if len(ok_ids) >= 2:
                lengths = [responses[oid]["length"] for oid in ok_ids]
                # If responses vary (not same cached page) it suggests real IDOR
                if len(set(lengths)) >= 2 or all(l > 50 for l in lengths):
                    findings.append(self._make_finding(
                        severity="HIGH",
                        endpoint=ep.path,
                        method="GET",
                        description=(
                            f"BOLA/IDOR suspected on {ep.path}: "
                            f"{len(ok_ids)} different object IDs ({ok_ids[:5]}) "
                            "returned HTTP 200 without apparent authorization check. "
                            "Server may expose cross-user data."
                        ),
                        evidence={
                            "path_template": base_path,
                            "tested_ids": list(responses.keys()),
                            "http_200_ids": ok_ids,
                            "response_sizes": {str(k): v["length"]
                                               for k, v in responses.items()},
                        },
                        remediation=(
                            "Enforce object-level authorization on every endpoint that "
                            "accepts resource IDs. Validate that the authenticated user "
                            "owns or has explicit permission to access the requested object. "
                            "Use indirect object references (UUIDs) instead of sequential integers."
                        ),
                        cvss=8.2,
                    ))
                    log.warning("[HIGH] API1:2023 BOLA on %s", ep.path)

        return findings
