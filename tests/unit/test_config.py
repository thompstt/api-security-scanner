"""Tests for config loading and validation."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
import yaml

from src.config.loader import ConfigError, load_config


def _write_config(tmp_path: Path, config: dict) -> str:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.dump(config, default_flow_style=False))
    return str(path)


class TestConfigValidation:
    def test_valid_minimal_config(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "endpoints": [{"path": "/api/test", "method": "GET"}],
        }
        result = load_config(_write_config(tmp_path, config))
        assert result.target_base_url == "https://example.com"
        assert len(result.endpoints) == 1
        assert result.endpoints[0].path == "/api/test"

    def test_valid_full_config(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "auth": {"method": "bearer", "token": "test-token"},
            "endpoints": [
                {
                    "path": "/api/test",
                    "method": "POST",
                    "auth_required": True,
                    "body": {"key": "value"},
                    "tags": ["financial"],
                }
            ],
            "scan": {
                "plugins": ["auth", "headers"],
                "rate_limit_detection": {"requests_per_burst": 20},
                "injection": {"max_payloads_per_param": 5},
            },
            "output": {"terminal": True, "markdown": "report.md", "json": "report.json"},
        }
        result = load_config(_write_config(tmp_path, config))
        assert result.auth_primary is not None
        assert result.auth_primary.token == "test-token"
        assert result.plugins == ["auth", "headers"]
        assert result.rate_limit.requests_per_burst == 20
        assert result.injection.max_payloads_per_param == 5
        assert result.output.markdown == "report.md"

    def test_missing_target(self, tmp_path):
        config = {"endpoints": [{"path": "/api/test"}]}
        with pytest.raises(ConfigError, match="Config validation failed"):
            load_config(_write_config(tmp_path, config))

    def test_missing_endpoints_and_openapi(self, tmp_path):
        config = {"target": {"base_url": "https://example.com"}}
        with pytest.raises(ConfigError, match="Config validation failed"):
            load_config(_write_config(tmp_path, config))

    def test_invalid_yaml(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text("invalid: yaml: [broken")
        with pytest.raises(ConfigError, match="Invalid YAML"):
            load_config(str(path))

    def test_file_not_found(self):
        with pytest.raises(ConfigError, match="Config file not found"):
            load_config("/nonexistent/config.yaml")

    def test_bearer_auth_without_token(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "auth": {"method": "bearer"},
            "endpoints": [{"path": "/api/test"}],
        }
        with pytest.raises(ConfigError, match="Config validation failed"):
            load_config(_write_config(tmp_path, config))

    def test_login_auth_without_login_config(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "auth": {"method": "login"},
            "endpoints": [{"path": "/api/test"}],
        }
        with pytest.raises(ConfigError, match="Config validation failed"):
            load_config(_write_config(tmp_path, config))

    def test_endpoint_defaults(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "endpoints": [{"path": "/api/test"}],
        }
        result = load_config(_write_config(tmp_path, config))
        ep = result.endpoints[0]
        assert ep.method == "GET"
        assert ep.auth_required is False
        assert ep.body is None
        assert ep.query_params is None
        assert ep.tags == []

    def test_base_url_trailing_slash_stripped(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com/"},
            "endpoints": [{"path": "/api/test"}],
        }
        result = load_config(_write_config(tmp_path, config))
        assert result.target_base_url == "https://example.com"

    def test_secondary_auth(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "auth": {
                "method": "bearer",
                "token": "primary-token",
                "secondary": {"method": "bearer", "token": "secondary-token"},
            },
            "endpoints": [{"path": "/api/test"}],
        }
        result = load_config(_write_config(tmp_path, config))
        assert result.auth_secondary is not None
        assert result.auth_secondary.token == "secondary-token"

    def test_scan_defaults(self, tmp_path):
        config = {
            "target": {"base_url": "https://example.com"},
            "endpoints": [{"path": "/api/test"}],
        }
        result = load_config(_write_config(tmp_path, config))
        assert result.plugins == ["all"]
        assert result.rate_limit.requests_per_burst == 50
        assert result.rate_limit.threshold_status_code == 429
        assert result.injection.max_payloads_per_param == 20
        assert result.request_timeout == 10
        assert result.retries == 3
