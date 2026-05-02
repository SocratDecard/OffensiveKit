"""APIStrike — JSON, Markdown, SARIF reporter."""
import json
from dataclasses import asdict

SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}
SEVERITY_SARIF = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                  "LOW": "note", "INFO": "none"}


class Reporter:

    @staticmethod
    def to_json(result, path: str):
        data = result if isinstance(result, dict) else asdict(result)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    @staticmethod
    def to_markdown(result, path: str):
        r = result if isinstance(result, dict) else asdict(result)
        s = r.get("stats", {})
        findings = r.get("findings", [])

        lines = [
            "# APIStrike — Security Scan Report",
            "",
            f"**Scan ID:** `{r.get('scan_id')}`  ",
            f"**Target:** `{r.get('target')}`  ",
            f"**Spec:** `{r.get('spec_path') or 'none (common paths)'}`  ",
            f"**Started:** {r.get('started_at')}  ",
            f"**Finished:** {r.get('finished_at')}  ",
            f"**Endpoints tested:** {r.get('endpoints_tested', 0)}",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total findings | {s.get('total_findings', 0)} |",
            f"| 🔴 Critical | {s.get('critical', 0)} |",
            f"| 🟠 High | {s.get('high', 0)} |",
            f"| 🟡 Medium | {s.get('medium', 0)} |",
            f"| 🔵 Low | {s.get('low', 0)} |",
            f"| OWASP IDs triggered | {', '.join(s.get('owasp_ids_triggered', [])) or 'none'} |",
            "",
            "---",
            "",
            "## Findings",
            "",
        ]

        for i, f in enumerate(findings, 1):
            sev = f.get("severity", "INFO")
            emoji = SEVERITY_EMOJI.get(sev, "⚪")
            ioc_md = "
".join(f"  - **{k}:** `{v}`"
                                for k, v in (f.get("evidence") or {}).items())
            lines += [
                f"### {i}. {emoji} [{sev}] {f.get('owasp_id')} — {f.get('owasp_name')}",
                "",
                f"- **Finding ID:** `{f.get('finding_id')}`",
                f"- **Endpoint:** `{f.get('method')} {f.get('endpoint')}`",
                f"- **CWE:** [{f.get('cwe')}](https://cwe.mitre.org/data/definitions/"
                f"{(f.get('cwe') or '').replace('CWE-', '')}.html)",
                f"- **CVSS:** {f.get('cvss_score', 0.0)}",
                f"- **OWASP Ref:** [{f.get('owasp_id')}]({f.get('owasp_url')})",
                "",
                f"**Description:**",
                f"> {f.get('description')}",
                "",
                "**Evidence:**",
                ioc_md,
                "",
                f"**Remediation:** {f.get('remediation')}",
                "",
                "---",
                "",
            ]

        if not findings:
            lines += ["*No findings for this scan.*", ""]

        with open(path, "w", encoding="utf-8") as f:
            f.write("
".join(lines))

    @staticmethod
    def to_sarif(result, path: str):
        r = result if isinstance(result, dict) else asdict(result)
        findings = r.get("findings", [])
        rules = {}
        results = []

        for f in findings:
            rid = f.get("owasp_id", "UNKNOWN").replace(":", "-")
            if rid not in rules:
                rules[rid] = {
                    "id": rid,
                    "name": (f.get("owasp_name") or "").replace(" ", "").replace("—", ""),
                    "shortDescription": {"text": f.get("owasp_name", "")},
                    "fullDescription": {"text": f.get("description", "")},
                    "helpUri": f.get("owasp_url", "https://owasp.org/API-Security/"),
                    "properties": {
                        "tags": ["security", "owasp-api"],
                        "precision": "medium",
                        "problem.severity": f.get("severity", "medium").lower(),
                    },
                }
            results.append({
                "ruleId": rid,
                "level": SEVERITY_SARIF.get(f.get("severity", "INFO"), "note"),
                "message": {"text": f.get("description", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": r.get("target", "unknown") + f.get("endpoint", "")},
                        "region": {"startLine": 1},
                    }
                }],
                "properties": {
                    "finding_id": f.get("finding_id"),
                    "severity": f.get("severity"),
                    "cwe": f.get("cwe"),
                    "cvss_score": f.get("cvss_score"),
                    "remediation": f.get("remediation"),
                },
            })

        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "APIStrike",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/SocratDecard/OffensiveKit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "scan_id": r.get("scan_id"),
                    "target": r.get("target"),
                    "endpoints_tested": r.get("endpoints_tested"),
                },
            }],
        }

        with open(path, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
