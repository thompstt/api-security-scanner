# API Security Scanner

A plugin-based CLI tool that scans REST APIs for security vulnerabilities. Covers OWASP API Top 10 categories including authentication, authorization (IDOR), injection, rate limiting, security headers, information disclosure, and business logic flaws.

## Features

- **7 built-in security plugins** covering the most common API vulnerabilities
- **Plugin architecture** — extensible, each test category is a standalone module
- **Multiple output formats** — Rich terminal output, Markdown reports, JSON for CI/CD
- **OpenAPI import** — auto-generate endpoint configs from OpenAPI 3.x specs
- **Configurable** — YAML config with per-plugin tuning (rate limit burst size, injection payload cap, etc.)
- **CI/CD ready** — `--fail-on` flag exits with code 1 when findings meet severity threshold

## Quick Start

### Install

```bash
git clone https://github.com/your-username/api-security-scanner.git
cd api-security-scanner
pip install -e ".[dev]"
```

### Generate a starter config

```bash
api-scanner init --output scan-config.yaml
```

### Run a scan

```bash
api-scanner scan --config scan-config.yaml
```

## Scanning Methodology

The scanner is designed around a **two-pass strategy** that separates passive reconnaissance from active testing. This matters when the target is behind a WAF or CDN — passive plugins won't trigger blocking rules, while active plugins (injection, rate limiting) might.

### Pass 1: Perimeter Scan (safe against production)

Run `headers` and `info_disclosure` directly against the production target. These plugins send normal-looking requests and analyze the responses — no injection payloads, no burst traffic.

```bash
api-scanner scan --config perimeter-config.yaml --plugins headers,info_disclosure
```

This tells you:
- Are security headers configured correctly (HSTS, CSP, X-Frame-Options, CORS)?
- Do error responses leak stack traces, framework versions, or internal paths?
- Are debug/admin endpoints exposed (`/debug`, `/.env`, `/swagger`, `/actuator`)?

### Pass 2: Application Scan (requires staging or WAF bypass)

Run the remaining plugins against a staging environment, branch deployment, or with your IP whitelisted in WAF. These plugins send malformed input, burst traffic, and cross-user requests that will trigger WAF rules.

```bash
api-scanner scan --config application-config.yaml --plugins auth,idor,injection,rate_limit,business_logic
```

Start with conservative settings and increase after confirming no unintended impact:

```yaml
scan:
  rate_limit_detection:
    requests_per_burst: 15   # start low, increase after first run
  injection:
    max_payloads_per_param: 10
```

### Reconnaissance: Building the Config

Before scanning, you need to map the target's API surface into a YAML config. There are several ways to discover endpoints:

**Automated:**
- **OpenAPI/Swagger spec** — check for `/api/docs`, `/swagger`, `/openapi.json`. If found, auto-generate a config with `api-scanner init --from-openapi spec.yaml`.
- **The scanner itself** — the `info_disclosure` plugin probes for common documentation and debug paths as part of Pass 1.

**Manual:**
- **Browser DevTools** — open the app, interact with every feature, and watch the Network tab (filter `Fetch/XHR`). Note each API call's path, method, request body, and response.
- **JavaScript source** — search the frontend bundle for hardcoded API paths (`/api/`, `fetch(`, `axios.`).
- **Documentation** — check the target's public docs, GitHub repos, or README for API references.
- **Sitemap/robots.txt** — may reveal API paths or disallowed routes.

For each endpoint, capture:
- **Method and path** — `POST /api/vault/open`
- **Request body** — JSON payload with example values
- **Query params** — URL parameters with sample values
- **Auth requirement** — does it return 401/403 without credentials?
- **Tags** — categorize as `financial`, `user-data`, `admin`, `webhook` for severity-aware scanning
- **IDOR params** — fields containing user identifiers (`user_id`, `player_id`, `account_id`)

### Authentication Setup

The scanner needs valid credentials to test authenticated endpoints. Create **two separate test accounts** (required for IDOR cross-user testing).

Extract session tokens by signing in via `curl` and capturing cookies or response body tokens:

```bash
# Cookie-based auth (most web apps)
curl -s -X POST https://target.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"test1@example.com","password":"..."}' \
  -c cookies.txt
# Then read the session cookie from cookies.txt
```

```yaml
# Cookie auth
auth:
  method: "cookie"
  token: "session_name=token_value_for_user_1"
  secondary:
    method: "cookie"
    token: "session_name=token_value_for_user_2"

# Bearer auth
auth:
  method: "bearer"
  token: "eyJhbGciOiJIUzI1NiIs..."
  secondary:
    method: "bearer"
    token: "eyJhbGciOiJIUzI1NiIs..."
```

### Infrastructure Considerations

- **WAF/CDN detection** — if the target is behind CloudFront, Cloudflare, or AWS WAF, injection payloads will likely be blocked. Use a staging environment or branch deployment for Pass 2.
- **Network restrictions** — some hosting platforms (e.g., AWS Amplify SSR) run compute outside your VPC. Ensure the scanner's requests can actually reach the target's backend, not just the CDN.
- **Authorization** — ensure you have explicit permission to scan the target. Scanning without authorization is illegal regardless of intent.

## Usage

```bash
# Full scan
api-scanner scan --config config.yaml

# Run specific plugins only
api-scanner scan --config config.yaml --plugins auth,headers,injection

# CI/CD mode — exit 1 if HIGH or CRITICAL findings
api-scanner scan --config config.yaml --fail-on high

# Dry run — preview what would be tested
api-scanner scan --config config.yaml --dry-run

# Save reports
api-scanner scan --config config.yaml --output-json report.json --output-md report.md

# Verbose (full request/response logging)
api-scanner scan --config config.yaml --verbose

# Quiet (suppress terminal, still writes reports)
api-scanner scan --config config.yaml --quiet --output-json report.json

# Generate config from OpenAPI spec
api-scanner init --from-openapi openapi.yaml --output config.yaml

# List available plugins
api-scanner plugins
```

## Config Reference

```yaml
target:
  base_url: "https://api.example.com"

auth:
  # Option A: Raw token
  method: "bearer"            # "bearer", "cookie", or "api_key"
  token: "eyJhbGciOiJIUz..."

  # Option B: Login flow
  # method: "login"
  # login:
  #   url: "/api/auth/login"
  #   method: "POST"
  #   body:
  #     email: "test@example.com"
  #     password: "password123"
  #   extract:
  #     token_from: "body"       # "body", "header", or "cookie"
  #     token_name: "data.token" # dot-path for body, header/cookie name

  # Secondary user for IDOR testing
  # secondary:
  #   method: "bearer"
  #   token: "second-user-token"

endpoints:
  - path: "/api/users/me"
    method: "GET"
    auth_required: true
    tags: ["user-data"]

  - path: "/api/orders"
    method: "POST"
    auth_required: true
    body:
      product_id: "prod_123"
      quantity: 1
    tags: ["financial"]
    idor_params: ["product_id"]   # mark fields for IDOR testing

  - path: "/api/health"
    method: "GET"

# Optional: import endpoints from OpenAPI spec
# openapi:
#   path: "./openapi.yaml"

scan:
  plugins:                        # or ["all"]
    - auth
    - idor
    - injection
    - rate_limit
    - headers
    - info_disclosure
    - business_logic

  rate_limit_detection:
    requests_per_burst: 50
    threshold_status_code: 429

  injection:
    max_payloads_per_param: 20

output:
  terminal: true
  markdown: "./reports/report.md"
  json: "./reports/report.json"
```

## Plugins

| Plugin | What it tests | Key findings |
|--------|--------------|--------------|
| **auth** | Missing/weak authentication on protected endpoints | Unauthenticated access, malformed token acceptance |
| **idor** | Insecure Direct Object References (cross-user access) | Cross-user data access, parameter manipulation |
| **injection** | SQL, NoSQL, and OS command injection | Error-based injection, time-based injection |
| **rate_limit** | Missing or inadequate rate limiting | No 429 responses under burst traffic |
| **headers** | Security header analysis | Missing HSTS/CSP/X-Frame-Options, wildcard CORS |
| **info_disclosure** | Information leakage via error responses | Stack traces, framework disclosure, debug endpoints |
| **business_logic** | Business logic flaws | Negative values, type confusion, race conditions |

## Writing Custom Plugins

Create a new file in `src/plugins/`:

```python
from src.plugins.base import BasePlugin
from src.core.models import Endpoint, Finding, ScanContext, Severity

class MyPlugin(BasePlugin):
    name = "my_plugin"          # must match config scan.plugins entry
    description = "Tests for custom security checks"

    def run(self, endpoints: list[Endpoint], ctx: ScanContext) -> list[Finding]:
        findings = []
        for endpoint in endpoints:
            response = ctx.http.request(endpoint.method, endpoint.path)
            if response and some_condition(response):
                findings.append(Finding(
                    plugin=self.name,
                    severity=Severity.HIGH,
                    title=f"Issue on {endpoint.path}",
                    endpoint=endpoint.path,
                    method=endpoint.method,
                    description="What was found",
                    evidence=ctx.http.format_evidence(endpoint.method, endpoint.path, response),
                    remediation="How to fix it",
                    cwe_id="CWE-XXX",
                    owasp_category="A01:2021 - Broken Access Control",
                ))
        return findings

    def is_relevant(self, endpoint: Endpoint) -> bool:
        # Optional: filter which endpoints to test
        return endpoint.auth_required
```

The plugin is auto-discovered at scan time — no registration needed.

## CI/CD Integration

```yaml
# GitHub Actions example
- name: Run API Security Scan
  run: |
    pip install ./api-security-scanner
    api-scanner scan \
      --config scan-config.yaml \
      --fail-on high \
      --output-json security-report.json \
      --quiet
```

The `--fail-on` flag controls the exit code:

| Flag | Fails on |
|------|----------|
| `--fail-on critical` | CRITICAL only |
| `--fail-on high` | HIGH + CRITICAL |
| `--fail-on medium` | MEDIUM + HIGH + CRITICAL |
| Not specified | Always exits 0 |

## Planned Features

- Async execution with `httpx` for parallel plugin runs
- HTML/rendered page scanning (XSS, CSRF, cookie analysis)
- Scan diffing — compare reports to track findings over time
- GitHub Action wrapper for reusable CI/CD integration

## License

MIT
