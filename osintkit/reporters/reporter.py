"""OsintKit reporters — JSON + Markdown."""
import json
from dataclasses import asdict


class OsintReporter:

    @staticmethod
    def to_json(result, path: str):
        data = result if isinstance(result, dict) else asdict(result)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    @staticmethod
    def to_markdown(result, path: str):
        r = result if isinstance(result, dict) else asdict(result)
        s = r.get("summary", {})
        findings = r.get("findings", {})

        lines = [
            "# OsintKit — Reconnaissance Report",
            "",
            f"**Run ID:** `{r.get('run_id')}`  ",
            f"**Target:** `{r.get('target')}`  ",
            f"**Type:** `{r.get('target_type')}`  ",
            f"**Started:** {r.get('started_at')}  ",
            f"**Finished:** {r.get('finished_at')}",
            "",
            "---",
            "",
            "## Summary",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| IP Addresses | {', '.join(s.get('ip_addresses', [])) or '—'} |",
            f"| Subdomains found | {s.get('subdomains_found', 0)} |",
            f"| Emails found | {s.get('emails_found', 0)} |",
            f"| Open ports | {s.get('open_ports', [])} |",
            f"| ASN | {s.get('asn') or '—'} |",
            f"| Registrar | {s.get('registrar') or '—'} |",
            f"| SPF valid | {s.get('spf_valid')} |",
            f"| DMARC present | {s.get('dmarc_present')} |",
            f"| Missing security headers | {', '.join(s.get('security_headers_missing', [])) or 'none'} |",
            "",
            "---",
        ]

        # DNS section
        dns = findings.get("dns", {})
        if dns:
            lines += ["", "## DNS Records", ""]
            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SPF", "DMARC"]:
                vals = dns.get(rtype, [])
                if vals:
                    lines += [f"**{rtype}:**"]
                    for v in (vals if isinstance(vals, list) else [vals]):
                        lines += [f"- `{v}`"]
                    lines += [""]
            zt = dns.get("zone_transfer", {})
            if zt.get("success"):
                lines += [f"⚠️ **ZONE TRANSFER SUCCEEDED** via {zt.get('nameserver')} "
                          f"— {len(zt.get('names', []))} names leaked", ""]

        # WHOIS section
        wh = findings.get("whois", {})
        if wh and "registrar" in wh:
            lines += ["---", "", "## WHOIS", "",
                      f"- **Registrar:** {wh.get('registrar')}",
                      f"- **Created:** {wh.get('creation_date')}",
                      f"- **Expires:** {wh.get('expiration_date')}",
                      f"- **Org:** {wh.get('org')}",
                      f"- **Country:** {wh.get('country')}",
                      ""]

        # Subdomains
        subs = findings.get("subdomains", {})
        sub_list = subs.get("subdomains", [])
        if sub_list:
            lines += ["---", "", f"## Subdomains ({len(sub_list)} found)", ""]
            for s in sub_list[:50]:
                lines += [f"- `{s}`"]
            if len(sub_list) > 50:
                lines += [f"- *...and {len(sub_list)-50} more*"]
            lines += [""]

        # Headers
        hdr = findings.get("headers", {})
        if hdr and "score" in hdr:
            lines += ["---", "", "## HTTP Security Headers", "",
                      f"**Score:** {hdr.get('score')}  ",
                      f"**Server:** `{hdr.get('server') or 'not disclosed'}`  ",
                      f"**HTTPS redirect:** {hdr.get('https_redirect')}  ",
                      f"**HSTS max-age ok:** {hdr.get('hsts_max_age_ok')}",
                      ""]
            missing = hdr.get("missing_headers", [])
            if missing:
                lines += ["**Missing headers:**"]
                for h in missing:
                    lines += [f"- ❌ {h}"]
                lines += [""]
            leak = hdr.get("info_leaking_headers", {})
            if leak:
                lines += ["**Info-leaking headers:**"]
                for k, v in leak.items():
                    lines += [f"- `{k}: {v}`"]
                lines += [""]

        # Shodan
        sh = findings.get("shodan", {})
        if sh and "ports" in sh:
            lines += ["---", "", "## Shodan InternetDB", "",
                      f"- **Open ports:** {sh.get('ports', [])}",
                      f"- **CPEs:** {sh.get('cpes', [])}",
                      f"- **Tags:** {sh.get('tags', [])}",
                      ""]
            vulns = sh.get("vulns", [])
            if vulns:
                lines += [f"⚠️ **CVEs:** {', '.join(vulns)}", ""]

        # ASN
        asn_data = findings.get("asn", {})
        if asn_data and "asn" in asn_data:
            lines += ["---", "", "## ASN / IP Info", "",
                      f"- **IP:** {asn_data.get('ip')}",
                      f"- **ASN:** {asn_data.get('asn')} {asn_data.get('org')}",
                      f"- **Location:** {asn_data.get('city')}, {asn_data.get('country')}",
                      f"- **BGP Prefix:** {asn_data.get('bgp_prefix')}",
                      ""]

        # Errors
        errors = r.get("errors", [])
        if errors:
            lines += ["---", "", "## Module Errors", ""]
            for e in errors:
                lines += [f"- `{e['module']}`: {e['error']}"]
            lines += [""]

        with open(path, "w", encoding="utf-8") as f:
            f.write("
".join(lines))
