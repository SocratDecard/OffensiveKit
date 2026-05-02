"""Tests for APIStrike modules and reporter."""
import json
import pytest
from unittest.mock import MagicMock, patch
from apistrike.parsers.openapi import OpenAPIParser, Endpoint
from apistrike.modules.bola import BOLAModule
from apistrike.modules.auth import AuthModule
from apistrike.modules.bopla import BOPLAModule
from apistrike.modules.ratelimit import RateLimitModule
from apistrike.modules.bfla import BFLAModule
from apistrike.modules.ssrf import SSRFModule
from apistrike.modules.misconfig import MisconfigModule
from apistrike.reporters.reporter import Reporter


# ── Helpers ────────────────────────────────────────────────────────────────

def make_endpoint(path="/api/v1/users/1", method="GET",
                  auth=True, params=None) -> Endpoint:
    return Endpoint(path=path, method=method,
                    params=params or {}, body=None,
                    auth_required=auth, tags=[])


def mock_response(status=200, text="", content=b"", headers=None):
    r = MagicMock()
    r.status_code = status
    r.text = text
    r.content = content or text.encode()
    r.headers = headers or {}
    r.url = "http://test"
    return r


def patch_get(module, responses: dict):
    """responses: {path_substr: mock_response}"""
    def side_effect(path, **kwargs):
        for key, resp in responses.items():
            if key in path:
                return resp
        return None
    module._get = side_effect


# ── OpenAPI Parser ─────────────────────────────────────────────────────────

class TestOpenAPIParser:
    SAMPLE_SPEC = {
        "openapi": "3.0.0",
        "info": {"title": "Test", "version": "1"},
        "paths": {
            "/users": {
                "get": {
                    "operationId": "listUsers",
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "page", "in": "query",
                                    "required": False, "schema": {"type": "integer"}}],
                },
                "post": {"operationId": "createUser"},
            },
            "/users/{id}": {
                "get": {"operationId": "getUser",
                        "security": [{"bearerAuth": []}]},
                "delete": {"operationId": "deleteUser",
                           "security": [{"bearerAuth": []}]},
            },
        },
        "servers": [{"url": "https://api.example.com"}],
    }

    def test_extracts_endpoints(self, tmp_path):
        import yaml
        spec_file = tmp_path / "openapi.yaml"
        spec_file.write_text(yaml.dump(self.SAMPLE_SPEC))
        parser = OpenAPIParser(str(spec_file))
        eps = parser.extract_endpoints("https://api.example.com")
        assert len(eps) == 4
        methods = {e.method for e in eps}
        assert "GET" in methods
        assert "DELETE" in methods

    def test_auth_required_detection(self, tmp_path):
        import yaml
        spec_file = tmp_path / "openapi.yaml"
        spec_file.write_text(yaml.dump(self.SAMPLE_SPEC))
        parser = OpenAPIParser(str(spec_file))
        eps = parser.extract_endpoints("https://api.example.com")
        authed = [e for e in eps if e.auth_required]
        assert len(authed) >= 3

    def test_missing_file_returns_empty(self):
        parser = OpenAPIParser("/nonexistent/spec.yaml")
        eps = parser.extract_endpoints("https://api.example.com")
        assert eps == []

    def test_get_servers(self, tmp_path):
        import yaml
        spec_file = tmp_path / "openapi.yaml"
        spec_file.write_text(yaml.dump(self.SAMPLE_SPEC))
        parser = OpenAPIParser(str(spec_file))
        parser.load()
        servers = parser.get_servers()
        assert "https://api.example.com" in servers


# ── BOLA ───────────────────────────────────────────────────────────────────

class TestBOLAModule:
    def test_no_finding_when_all_404(self):
        mod = BOLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(404)
        eps = [make_endpoint("/api/v1/users/1")]
        assert mod.run(eps) == []

    def test_finding_on_multiple_200(self):
        mod = BOLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(200, text='{"id":1,"data":"secret"}', content=b'x'*200)
        eps = [make_endpoint("/api/v1/users/1")]
        findings = mod.run(eps)
        assert len(findings) >= 1
        assert findings[0].owasp_id == "API1:2023"
        assert findings[0].severity == "HIGH"

    def test_no_finding_on_non_id_path(self):
        mod = BOLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(200)
        eps = [make_endpoint("/api/v1/users")]
        assert mod.run(eps) == []

    def test_cvss_above_7(self):
        mod = BOLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(200, content=b'x'*300)
        eps = [make_endpoint("/api/v1/orders/1")]
        findings = mod.run(eps)
        if findings:
            assert findings[0].cvss_score >= 7.0


# ── Auth ───────────────────────────────────────────────────────────────────

class TestAuthModule:
    def test_no_finding_on_401(self):
        mod = AuthModule(target="http://test")
        mod._post = lambda path, **kw: mock_response(401)
        mod._get  = lambda path, **kw: mock_response(401)
        findings = mod.run([])
        assert findings == []

    def test_weak_cred_finding(self):
        mod = AuthModule(target="http://test")
        mod._post = lambda path, **kw: mock_response(
            200, text='{"access_token":"abc","token_type":"bearer"}')
        mod._get = lambda path, **kw: mock_response(401)
        findings = mod.run([])
        crit = [f for f in findings if f.severity == "CRITICAL" and f.owasp_id == "API2:2023"]
        assert len(crit) >= 1
        assert findings[0].cvss_score >= 9.0

    def test_jwt_alg_none_finding(self):
        mod = AuthModule(target="http://test")
        mod._post = lambda path, **kw: mock_response(401)
        mod._get = lambda path, **kw: mock_response(200, content=b'{"users":[{"id":1}]}')
        findings = mod.run([])
        jwt_findings = [f for f in findings if "alg" in f.description.lower()
                        or "jwt" in f.description.lower()]
        assert len(jwt_findings) >= 1

    def test_no_auth_bypass_finding(self):
        mod = AuthModule(target="http://test")
        mod._post = lambda path, **kw: mock_response(401)
        auth_ep = make_endpoint("/api/v1/users", auth=True)
        mod._get = lambda path, **kw: mock_response(200, content=b'x'*200)
        findings = mod.run([auth_ep])
        bypass = [f for f in findings if f.owasp_id == "API2:2023"]
        assert len(bypass) >= 1


# ── BFLA ───────────────────────────────────────────────────────────────────

class TestBFLAModule:
    def test_no_finding_on_403(self):
        mod = BFLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(403)
        assert mod.run([]) == []

    def test_admin_path_exposed(self):
        mod = BFLAModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(200, content=b'x'*100)
        findings = mod.run([])
        critical = [f for f in findings if f.severity == "CRITICAL"]
        assert len(critical) >= 1
        assert critical[0].owasp_id == "API5:2023"
        assert critical[0].cvss_score >= 9.0


# ── Misconfig ──────────────────────────────────────────────────────────────

class TestMisconfigModule:
    def test_env_file_exposed(self):
        def fake_get(path, **kw):
            if ".env" in path:
                return mock_response(200, text="SECRET_KEY=abc
DB_PASS=xyz",
                                     content=b"SECRET_KEY=abc")
            return mock_response(404)
        mod = MisconfigModule(target="http://test")
        mod._get = fake_get
        findings = mod.run([])
        env_findings = [f for f in findings if ".env" in f.endpoint]
        assert len(env_findings) >= 1
        assert env_findings[0].severity == "HIGH"

    def test_missing_security_headers(self):
        mod = MisconfigModule(target="http://test")
        mod._get = lambda path, **kw: mock_response(200, headers={})
        findings = mod.run([])
        header_findings = [f for f in findings
                           if "header" in f.description.lower()]
        assert len(header_findings) >= 1

    def test_cors_wildcard(self):
        def fake_get(path, **kw):
            return mock_response(200, headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            })
        mod = MisconfigModule(target="http://test")
        mod._get = fake_get
        findings = mod.run([])
        cors = [f for f in findings if "cors" in f.description.lower()]
        assert len(cors) >= 1


# ── Reporter ───────────────────────────────────────────────────────────────

SAMPLE_SCAN = {
    "scan_id": "as-test001",
    "target": "https://api.example.com",
    "spec_path": None,
    "started_at": "2026-05-01T10:00:00Z",
    "finished_at": "2026-05-01T10:00:10Z",
    "endpoints_tested": 15,
    "findings": [{
        "finding_id": "as-abc123",
        "timestamp": "2026-05-01T10:00:01Z",
        "severity": "HIGH",
        "owasp_id": "API1:2023",
        "owasp_name": "Broken Object Level Authorization",
        "endpoint": "/api/v1/users/1",
        "method": "GET",
        "description": "BOLA suspected on /api/v1/users/1",
        "evidence": {"tested_ids": [1, 2, 3], "http_200_ids": [1, 2]},
        "cwe": "CWE-639",
        "owasp_url": "https://owasp.org/API-Security/",
        "remediation": "Enforce object-level authorization.",
        "cvss_score": 8.2,
    }],
    "stats": {"total_findings": 1, "critical": 0, "high": 1,
              "medium": 0, "low": 0, "owasp_ids_triggered": ["API1:2023"]},
}


class TestReporter:
    def test_json_output(self, tmp_path):
        out = str(tmp_path / "report.json")
        Reporter.to_json(SAMPLE_SCAN, out)
        data = json.loads(open(out).read())
        assert data["scan_id"] == "as-test001"
        assert len(data["findings"]) == 1
        assert data["stats"]["high"] == 1

    def test_markdown_contains_finding(self, tmp_path):
        out = str(tmp_path / "report.md")
        Reporter.to_markdown(SAMPLE_SCAN, out)
        text = open(out).read()
        assert "API1:2023" in text
        assert "as-abc123" in text
        assert "Enforce object-level authorization" in text

    def test_sarif_valid_schema(self, tmp_path):
        out = str(tmp_path / "report.sarif")
        Reporter.to_sarif(SAMPLE_SCAN, out)
        data = json.loads(open(out).read())
        assert data["version"] == "2.1.0"
        assert data["runs"][0]["tool"]["driver"]["name"] == "APIStrike"
        result = data["runs"][0]["results"][0]
        assert result["ruleId"] == "API1-2023"
        assert result["level"] == "error"

    def test_markdown_no_findings(self, tmp_path):
        scan = dict(SAMPLE_SCAN)
        scan["findings"] = []
        scan["stats"] = {**SAMPLE_SCAN["stats"],
                         "total_findings": 0, "high": 0,
                         "owasp_ids_triggered": []}
        out = str(tmp_path / "empty.md")
        Reporter.to_markdown(scan, out)
        text = open(out).read()
        assert "No findings" in text
