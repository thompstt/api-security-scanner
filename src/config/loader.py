"""Config loading: YAML parsing, validation, OpenAPI import, and conversion to ScanConfig."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from src.config.schema import ConfigSchema, EndpointSchema
from src.core.models import (
    AuthConfig,
    Endpoint,
    InjectionConfig,
    OutputConfig,
    RateLimitConfig,
    ScanConfig,
)


class ConfigError(Exception):
    """Raised when config loading or validation fails."""


def load_config(config_path: str) -> ScanConfig:
    """Load and validate a YAML config file, returning a ScanConfig."""
    path = Path(config_path)
    if not path.exists():
        raise ConfigError(f"Config file not found: {config_path}")

    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {config_path}: {e}")

    if not isinstance(raw, dict):
        raise ConfigError(f"Config file must contain a YAML mapping, got {type(raw).__name__}")

    try:
        schema = ConfigSchema(**raw)
    except ValidationError as e:
        errors = []
        for err in e.errors():
            loc = " → ".join(str(x) for x in err["loc"])
            errors.append(f"  {loc}: {err['msg']}")
        raise ConfigError("Config validation failed:\n" + "\n".join(errors))

    # Build endpoint list from manual config
    endpoints = [_schema_to_endpoint(ep) for ep in schema.endpoints]

    # Merge OpenAPI endpoints if configured
    if schema.openapi:
        openapi_endpoints = _load_openapi_endpoints(schema.openapi)
        endpoints = _merge_endpoints(endpoints, openapi_endpoints)

    # Build auth configs
    auth_primary = _build_auth_config(schema.auth) if schema.auth else None
    auth_secondary = None
    if schema.auth and schema.auth.secondary:
        auth_secondary = _build_auth_config_from_secondary(schema.auth.secondary)

    return ScanConfig(
        target_base_url=schema.target.base_url.rstrip("/"),
        endpoints=endpoints,
        plugins=schema.scan.plugins,
        auth_primary=auth_primary,
        auth_secondary=auth_secondary,
        rate_limit=RateLimitConfig(
            requests_per_burst=schema.scan.rate_limit_detection.requests_per_burst,
            threshold_status_code=schema.scan.rate_limit_detection.threshold_status_code,
        ),
        injection=InjectionConfig(
            max_payloads_per_param=schema.scan.injection.max_payloads_per_param,
        ),
        output=OutputConfig(
            terminal=schema.output.terminal,
            markdown=schema.output.markdown,
            json=schema.output.json_path,
        ),
        openapi_path=schema.openapi.path if schema.openapi else None,
        openapi_url=schema.openapi.url if schema.openapi else None,
    )


def _schema_to_endpoint(ep: EndpointSchema) -> Endpoint:
    return Endpoint(
        path=ep.path,
        method=ep.method.upper(),
        auth_required=ep.auth_required,
        body=ep.body,
        query_params=ep.query_params,
        tags=ep.tags,
        idor_params=ep.idor_params,
    )


def _build_auth_config(auth) -> AuthConfig:
    config = AuthConfig(method=auth.method, token=auth.token)
    if auth.login:
        config.login_url = auth.login.url
        config.login_method = auth.login.method
        config.login_body = auth.login.body
        extract = auth.login.extract
        config.extract_token_from = extract.get("token_from")
        config.extract_token_name = extract.get("token_name")
    return config


def _build_auth_config_from_secondary(secondary) -> AuthConfig:
    config = AuthConfig(method=secondary.method, token=secondary.token)
    if secondary.login:
        config.login_url = secondary.login.url
        config.login_method = secondary.login.method
        config.login_body = secondary.login.body
        extract = secondary.login.extract
        config.extract_token_from = extract.get("token_from")
        config.extract_token_name = extract.get("token_name")
    return config


def _load_openapi_endpoints(openapi_config) -> list[Endpoint]:
    """Parse an OpenAPI 3.x spec and extract endpoints."""
    if openapi_config.path:
        path = Path(openapi_config.path)
        if not path.exists():
            raise ConfigError(f"OpenAPI spec not found: {openapi_config.path}")
        content = path.read_text()
        if path.suffix in (".yaml", ".yml"):
            spec = yaml.safe_load(content)
        else:
            spec = json.loads(content)
    elif openapi_config.url:
        import requests as req

        resp = req.get(openapi_config.url, timeout=10)
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "")
        if "yaml" in content_type or openapi_config.url.endswith((".yaml", ".yml")):
            spec = yaml.safe_load(resp.text)
        else:
            spec = resp.json()
    else:
        return []

    if not isinstance(spec, dict) or "paths" not in spec:
        raise ConfigError("OpenAPI spec missing 'paths' key")

    # Check for global security schemes
    global_security = bool(spec.get("security"))

    endpoints = []
    for path_str, path_item in spec.get("paths", {}).items():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "delete", "patch"):
            if method not in path_item:
                continue
            operation = path_item[method]
            if not isinstance(operation, dict):
                continue

            # Determine auth requirement
            op_security = operation.get("security")
            auth_required = bool(op_security) if op_security is not None else global_security

            # Extract tags
            tags = operation.get("tags", [])

            # Extract query params
            query_params = {}
            for param in operation.get("parameters", []):
                if isinstance(param, dict) and param.get("in") == "query":
                    name = param.get("name", "")
                    schema = param.get("schema", {})
                    query_params[name] = _generate_sample_value(schema)

            # Extract body from requestBody
            body = None
            request_body = operation.get("requestBody", {})
            if isinstance(request_body, dict):
                content = request_body.get("content", {})
                json_content = content.get("application/json", {})
                if isinstance(json_content, dict):
                    body_schema = json_content.get("schema", {})
                    body = _generate_sample_body(body_schema)

            endpoints.append(
                Endpoint(
                    path=path_str,
                    method=method.upper(),
                    auth_required=auth_required,
                    body=body if body else None,
                    query_params=query_params if query_params else None,
                    tags=tags,
                )
            )

    return endpoints


def _generate_sample_value(schema: dict) -> str:
    """Generate a placeholder value from a JSON Schema type."""
    schema_type = schema.get("type", "string")
    default = schema.get("default")
    if default is not None:
        return str(default)
    if schema.get("example") is not None:
        return str(schema["example"])
    type_defaults = {
        "string": "test",
        "integer": "0",
        "number": "0",
        "boolean": "true",
    }
    return type_defaults.get(schema_type, "test")


def _generate_sample_body(schema: dict) -> dict | None:
    """Generate a sample request body from a JSON Schema object."""
    if schema.get("type") != "object" or "properties" not in schema:
        return None
    body = {}
    for prop_name, prop_schema in schema.get("properties", {}).items():
        if not isinstance(prop_schema, dict):
            continue
        default = prop_schema.get("default")
        example = prop_schema.get("example")
        if default is not None:
            body[prop_name] = default
        elif example is not None:
            body[prop_name] = example
        else:
            prop_type = prop_schema.get("type", "string")
            type_defaults = {
                "string": "test",
                "integer": 0,
                "number": 0.0,
                "boolean": True,
                "array": [],
                "object": {},
            }
            body[prop_name] = type_defaults.get(prop_type, "test")
    return body


def _merge_endpoints(
    manual: list[Endpoint], openapi: list[Endpoint]
) -> list[Endpoint]:
    """Merge manual and OpenAPI endpoints. Manual takes precedence on path+method collisions."""
    manual_keys = {(ep.path, ep.method) for ep in manual}
    merged = list(manual)
    for ep in openapi:
        if (ep.path, ep.method) not in manual_keys:
            merged.append(ep)
    return merged


def generate_starter_config(output_path: str, from_openapi: str | None = None) -> None:
    """Generate a starter YAML config file."""
    if from_openapi:
        # Load endpoints from OpenAPI and generate config
        from src.config.schema import OpenAPISchema

        openapi_config = OpenAPISchema(path=from_openapi)
        endpoints = _load_openapi_endpoints(openapi_config)
        endpoint_dicts = []
        for ep in endpoints:
            d = {"path": ep.path, "method": ep.method, "auth_required": ep.auth_required}
            if ep.body:
                d["body"] = ep.body
            if ep.query_params:
                d["query_params"] = ep.query_params
            if ep.tags:
                d["tags"] = ep.tags
            endpoint_dicts.append(d)
    else:
        endpoint_dicts = [
            {
                "path": "/api/example",
                "method": "GET",
                "auth_required": False,
            }
        ]

    config = {
        "target": {"base_url": "https://example.com"},
        "auth": {
            "method": "bearer",
            "token": "YOUR_TOKEN_HERE",
        },
        "endpoints": endpoint_dicts,
        "scan": {
            "plugins": ["all"],
            "rate_limit_detection": {
                "requests_per_burst": 50,
                "threshold_status_code": 429,
            },
            "injection": {"max_payloads_per_param": 20},
        },
        "output": {"terminal": True},
    }

    Path(output_path).write_text(yaml.dump(config, default_flow_style=False, sort_keys=False))
