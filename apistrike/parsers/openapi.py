"""OpenAPI 3.x and Swagger 2.0 parser."""
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

log = logging.getLogger("apistrike.parsers.openapi")


@dataclass
class Endpoint:
    path: str
    method: str
    params: Dict[str, Any]
    body: Optional[dict]
    auth_required: bool
    tags: List[str]
    operation_id: Optional[str] = None
    summary: Optional[str] = None


class OpenAPIParser:
    def __init__(self, spec_path: str):
        self.spec_path = spec_path
        self._spec: dict = {}

    def load(self) -> dict:
        text = Path(self.spec_path).read_text(encoding="utf-8")
        if self.spec_path.endswith((".yaml", ".yml")):
            self._spec = yaml.safe_load(text)
        else:
            self._spec = json.loads(text)
        return self._spec

    def extract_endpoints(self, base_url: str) -> List[Endpoint]:
        try:
            spec = self.load()
        except FileNotFoundError:
            log.warning("Spec file not found: %s", self.spec_path)
            return []
        except Exception as e:
            log.error("Failed to parse spec: %s", e)
            return []

        version = spec.get("openapi", spec.get("swagger", ""))
        is_v3 = str(version).startswith("3")
        endpoints = []

        paths = spec.get("paths", {})
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                if method.lower() not in ("get","post","put","patch","delete","head","options"):
                    continue
                if not isinstance(operation, dict):
                    continue

                params = self._extract_params(operation, path_item)
                body = self._extract_body(operation, is_v3)
                security = operation.get("security", spec.get("security", []))
                auth_required = bool(security)

                endpoints.append(Endpoint(
                    path=path,
                    method=method.upper(),
                    params=params,
                    body=body,
                    auth_required=auth_required,
                    tags=operation.get("tags", []),
                    operation_id=operation.get("operationId"),
                    summary=operation.get("summary"),
                ))

        log.info("Extracted %d endpoints from %s", len(endpoints), self.spec_path)
        return endpoints

    def _extract_params(self, operation: dict, path_item: dict) -> dict:
        params = {}
        all_params = path_item.get("parameters", []) + operation.get("parameters", [])
        for p in all_params:
            if isinstance(p, dict) and "name" in p:
                params[p["name"]] = {
                    "in": p.get("in"),
                    "required": p.get("required", False),
                    "schema": p.get("schema", {}),
                    "example": p.get("example"),
                }
        return params

    def _extract_body(self, operation: dict, is_v3: bool) -> Optional[dict]:
        if is_v3:
            rb = operation.get("requestBody", {})
            content = rb.get("content", {})
            for ct, schema_obj in content.items():
                return {"content_type": ct, "schema": schema_obj.get("schema", {})}
        else:
            for p in operation.get("parameters", []):
                if isinstance(p, dict) and p.get("in") == "body":
                    return {"content_type": "application/json", "schema": p.get("schema", {})}
        return None

    def get_servers(self) -> List[str]:
        """Return base URLs from spec (OpenAPI 3.x only)."""
        return [s.get("url", "") for s in self._spec.get("servers", [])]
