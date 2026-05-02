"""Tests for OsintKit modules."""
import json
import pytest
from unittest.mock import MagicMock, patch
from osintkit.modules.emails import EmailModule
from osintkit.modules.subdomains import SubdomainModule
from osintkit.modules.asn import ASNModule
from osintkit.modules.shodan_passive import ShodanPassiveModule
from osintkit.modules.headers import HeadersModule
from osintkit.engine import OsintKitEngine
from osintkit.reporters.reporter import OsintReporter


def mock_resp(status=200, text="", json_data=None, headers=None):
    r = MagicMock()
    r.status_code = status
    r.text = text
    r.headers = headers or {}
    r.url = "https://test"
    r.json.return_value = json_data or {}
    return r


# ── EmailModule ────────────────────────────────────────────────────────────

class TestEmailModule:
    def test_generates_patterns(self):
        mod = EmailModule(target="example.com", target_type="domain")
        mod._get = lambda url, **kw: mock_resp(401)
        result = mod.run()
        emails = result["emails"]
        assert len(emails) > 5
        assert all("@example.com" in e for e in emails)

    def test_all_emails_valid_format(self):
        import re
        mod = EmailModule(target="company.io", target_type="domain")
        mod._get = lambda url, **kw: mock_resp(401)
        result = mod.run()
        for email in result["emails"]:
            assert re.match(r"^[^@]+@[^@]+\.[^@]+$", email), f"Invalid: {email}"

    def test_skips_non_domain(self):
        mod = EmailModule(target="1.2.3.4", target_type="ip")
        assert mod.run() == {}

    def test_hunter_io_emails_included(self):
        mod = EmailModule(target="example.com", target_type="domain")
        mod._get = lambda url, **kw: mock_resp(
            200, json_data={"data": {"emails": [{"value": "ceo@example.com"}]}})
        result = mod.run()
        assert "ceo@example.com" in result["emails"]


# ── SubdomainModule ────────────────────────────────────────────────────────

class TestSubdomainModule:
    def test_crtsh_parsed(self):
        mod = SubdomainModule(target="example.com", target_type="domain")
        crtsh_data = [
            {"name_value": "mail.example.com"},
            {"name_value": "api.example.com
dev.example.com"},
            {"name_value": "*.example.com"},
        ]
        mod._get = lambda url, **kw: mock_resp(200, json_data=crtsh_data)
        result = mod.run()
        subs = result["subdomains"]
        assert "mail.example.com" in subs
        assert "api.example.com" in subs
        assert "example.com" not in subs      # root domain excluded

    def test_no_duplicates(self):
        mod = SubdomainModule(target="example.com", target_type="domain")
        crtsh_data = [{"name_value": "api.example.com"},
                      {"name_value": "api.example.com"}]
        mod._get = lambda url, **kw: mock_resp(200, json_data=crtsh_data)
        result = mod.run()
        assert len(result["subdomains"]) == len(set(result["subdomains"]))

    def test_skips_non_domain(self):
        mod = SubdomainModule(target="1.2.3.4", target_type="ip")
        assert mod.run() == {}


# ── ASNModule ──────────────────────────────────────────────────────────────

class TestASNModule:
    def test_parses_ipinfo_response(self):
        mod = ASNModule(target="8.8.8.8", target_type="ip")
        mod._get = lambda url, **kw: mock_resp(200, json_data={
            "ip": "8.8.8.8", "org": "AS15169 Google LLC",
            "city": "Mountain View", "country": "US",
            "network": "8.8.8.0/24",
        })
        result = mod.run()
        assert result["asn"] == "AS15169"
        assert result["org"] == "Google LLC"
        assert result["country"] == "US"
        assert result["bgp_prefix"] == "8.8.8.0/24"

    def test_handles_unreachable(self):
        mod = ASNModule(target="1.2.3.4", target_type="ip")
        mod._get = lambda url, **kw: None
        result = mod.run()
        assert "ip" in result   # stub returned


# ── ShodanPassiveModule ────────────────────────────────────────────────────

class TestShodanPassiveModule:
    def test_parses_internetdb(self):
        mod = ShodanPassiveModule(target="1.2.3.4", target_type="ip")
        mod._get = lambda url, **kw: mock_resp(200, json_data={
            "ip": "1.2.3.4",
            "ports": [80, 443, 22],
            "vulns": ["CVE-2021-44228"],
            "cpes": ["cpe:/a:nginx:nginx:1.18"],
            "tags": ["cloud"],
            "hostnames": ["mail.example.com"],
        })
        result = mod.run()
        assert 80 in result["ports"]
        assert "CVE-2021-44228" in result["vulns"]
        assert "cloud" in result["tags"]

    def test_404_returns_empty(self):
        mod = ShodanPassiveModule(target="1.2.3.4", target_type="ip")
        mod._get = lambda url, **kw: mock_resp(404)
        result = mod.run()
        assert result["ports"] == []
        assert result["vulns"] == []

    def test_skips_username(self):
        mod = ShodanPassiveModule(target="johndoe", target_type="username")
        result = mod.run()
        assert result == {}


# ── OsintKitEngine ────────────────────────────────────────────────────────

class TestOsintKitEngine:
    def test_target_classification_domain(self):
        engine = OsintKitEngine(target="example.com", modules=["dns"])
        assert engine.target_type == "domain"

    def test_target_classification_ip(self):
        engine = OsintKitEngine(target="8.8.8.8", modules=["asn"])
        assert engine.target_type == "ip"

    def test_target_classification_email(self):
        engine = OsintKitEngine(target="user@example.com", modules=["emails"])
        assert engine.target_type == "email"

    def test_module_selection(self):
        engine = OsintKitEngine(target="example.com", modules=["dns", "whois"])
        assert set(engine._modules.keys()) == {"dns", "whois"}

    def test_run_id_format(self):
        engine = OsintKitEngine(target="example.com", modules=["emails"])
        assert engine.run_id.startswith("ok-")
        assert len(engine.run_id) == 11


# ── OsintReporter ─────────────────────────────────────────────────────────

SAMPLE_RECON = {
    "run_id": "ok-test001",
    "target": "example.com",
    "target_type": "domain",
    "started_at": "2026-05-01T10:00:00Z",
    "finished_at": "2026-05-01T10:00:15Z",
    "findings": {
        "dns": {"A": ["93.184.216.34"], "MX": ["10 mail.example.com."],
                "SPF": ["v=spf1 ~all"], "spf_valid": True,
                "DMARC": ["v=DMARC1; p=reject"],
                "DKIM": [], "zone_transfer": {"success": False}},
        "whois": {"registrar": "ICANN", "creation_date": "1995-01-01",
                  "expiration_date": "2027-01-01", "org": "Example", "country": "US"},
        "subdomains": {"subdomains": ["api.example.com", "mail.example.com"], "count": 2},
        "shodan": {"ports": [80, 443], "vulns": [], "cpes": [], "tags": [], "hostnames": []},
        "asn": {"ip": "93.184.216.34", "asn": "AS15133", "org": "Edgecast Inc",
                "city": "LA", "country": "US", "bgp_prefix": "93.184.216.0/24"},
        "headers": {"score": "5/9", "server": "ECS", "missing_headers": ["CSP"],
                    "https_redirect": True, "hsts_max_age_ok": True,
                    "info_leaking_headers": {}},
        "emails": {"emails": ["admin@example.com"], "count": 1},
    },
    "summary": {
        "ip_addresses": ["93.184.216.34"],
        "mx_records": ["10 mail.example.com."],
        "subdomains_found": 2,
        "emails_found": 1,
        "open_ports": [80, 443],
        "asn": "AS15133",
        "registrar": "ICANN",
        "spf_valid": True,
        "dmarc_present": True,
        "security_headers_missing": ["CSP"],
    },
    "errors": [],
}


class TestOsintReporter:
    def test_json_output(self, tmp_path):
        out = str(tmp_path / "report.json")
        OsintReporter.to_json(SAMPLE_RECON, out)
        data = json.loads(open(out).read())
        assert data["run_id"] == "ok-test001"
        assert data["summary"]["subdomains_found"] == 2

    def test_markdown_contains_key_sections(self, tmp_path):
        out = str(tmp_path / "report.md")
        OsintReporter.to_markdown(SAMPLE_RECON, out)
        text = open(out).read()
        assert "OsintKit" in text
        assert "93.184.216.34" in text
        assert "api.example.com" in text
        assert "AS15133" in text
        assert "CSP" in text

    def test_markdown_zone_transfer_warning(self, tmp_path):
        import copy
        recon = copy.deepcopy(SAMPLE_RECON)
        recon["findings"]["dns"]["zone_transfer"] = {
            "success": True, "nameserver": "ns1.example.com", "names": ["a", "b"]}
        out = str(tmp_path / "zt.md")
        OsintReporter.to_markdown(recon, out)
        assert "ZONE TRANSFER SUCCEEDED" in open(out).read()
