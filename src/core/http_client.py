"""HTTP client wrapper with auth injection, retries, and logging."""

from __future__ import annotations

import logging
import time

import requests
from requests.exceptions import ConnectionError, Timeout

from src.core.models import AuthContext

logger = logging.getLogger("scanner")


class HttpClient:
    """Wraps requests with auth injection, retries, timeouts, and logging."""

    def __init__(
        self,
        base_url: str,
        auth: AuthContext | None = None,
        timeout: int = 10,
        retries: int = 3,
        verbose: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.auth = auth
        self.timeout = timeout
        self.retries = retries
        self.verbose = verbose
        self.session = requests.Session()
        self._request_log: list[dict] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        query_params: dict | None = None,
        headers: dict | None = None,
        auth_override: AuthContext | None = None,
        inject_auth: bool = True,
        timeout: int | None = None,
    ) -> requests.Response | None:
        """Send an HTTP request with retries and auth injection.

        Returns the response, or None if all retries are exhausted.
        """
        url = f"{self.base_url}{path}"
        req_headers = {}

        # Inject auth if requested
        if inject_auth:
            auth_ctx = auth_override or self.auth
            if auth_ctx:
                req_headers.update(auth_ctx.get_headers())

        # Merge any custom headers
        if headers:
            req_headers.update(headers)

        req_timeout = timeout or self.timeout
        backoff_delays = [1, 2, 4]

        for attempt in range(self.retries):
            try:
                if self.verbose:
                    logger.debug(
                        "%s %s (attempt %d/%d)", method, url, attempt + 1, self.retries
                    )

                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    json=body,
                    params=query_params,
                    headers=req_headers,
                    timeout=req_timeout,
                )

                # Log the request/response pair
                log_entry = self._build_log_entry(method, url, body, query_params, req_headers, response)
                self._request_log.append(log_entry)

                if self.verbose:
                    logger.debug("← %d %s", response.status_code, response.reason)

                # Don't retry 4xx — they're meaningful results
                if response.status_code >= 500 and attempt < self.retries - 1:
                    delay = backoff_delays[attempt] if attempt < len(backoff_delays) else 4
                    logger.debug("Server error %d, retrying in %ds", response.status_code, delay)
                    time.sleep(delay)
                    continue

                return response

            except (ConnectionError, Timeout) as e:
                if attempt < self.retries - 1:
                    delay = backoff_delays[attempt] if attempt < len(backoff_delays) else 4
                    logger.debug("Connection error: %s, retrying in %ds", e, delay)
                    time.sleep(delay)
                else:
                    logger.warning("All %d retries exhausted for %s %s: %s", self.retries, method, url, e)
                    return None

        return None

    def check_connectivity(self) -> bool:
        """Verify the base URL is reachable. Returns True if reachable."""
        try:
            resp = self.session.get(self.base_url, timeout=self.timeout)
            return resp.status_code < 500
        except (ConnectionError, Timeout):
            return False

    def get_request_log(self) -> list[dict]:
        """Return all logged request/response pairs."""
        return list(self._request_log)

    def format_evidence(self, method: str, path: str, response: requests.Response | None) -> str:
        """Format a request/response pair as evidence text."""
        lines = [f"{method} {path}"]
        if response is not None:
            lines.append(f"→ {response.status_code} {response.reason}")
            body = response.text[:500]
            if body:
                lines.append(f"Body: {body}")
            if len(response.text) > 500:
                lines.append("... (truncated)")
        else:
            lines.append("→ No response (connection failed)")
        return "\n".join(lines)

    def _build_log_entry(
        self,
        method: str,
        url: str,
        body: dict | None,
        params: dict | None,
        headers: dict[str, str],
        response: requests.Response,
    ) -> dict:
        # Redact auth headers in logs
        safe_headers = {
            k: ("***" if k.lower() in ("authorization", "cookie") else v)
            for k, v in headers.items()
        }
        return {
            "method": method,
            "url": url,
            "body": body,
            "params": params,
            "headers": safe_headers,
            "status": response.status_code,
            "response_body": response.text[:1000],
        }
