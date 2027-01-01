"""Fail-closed etcd v3 JWT session with proactive token refresh.

This optional helper depends on requests, which is installed through the
isolated etcd pilot requirements rather than the core HexaHive dependencies.
Credentials remain in process memory and must be supplied by a secret manager.
"""
from __future__ import annotations

import threading
import time
from typing import Any

import requests

from .coordination import CoordinationUnavailable


class EtcdJWTSession(requests.Session):
    """requests.Session that obtains and refreshes etcd JWT auth tokens.

    The configured TTL is a conservative local refresh bound and must not be
    longer than the etcd server's configured JWT TTL. A 401 response invalidates
    the cached token and retries the request once with a newly authenticated
    token. Permission-denied responses are not retried.
    """

    def __init__(
        self,
        endpoint: str,
        username: str,
        password: str,
        *,
        verify: bool | str = True,
        cert: str | tuple[str, str] | None = None,
        token_ttl_seconds: float = 240,
        refresh_margin_seconds: float = 30,
        request_timeout_seconds: float = 5,
    ) -> None:
        super().__init__()
        if not isinstance(endpoint, str) or not endpoint.startswith(("https://", "http://")):
            raise ValueError("endpoint must be an absolute HTTP(S) URL")
        if not isinstance(username, str) or not username.strip():
            raise ValueError("username must be a non-empty string")
        if not isinstance(password, str) or not password:
            raise ValueError("password must be a non-empty string")
        if token_ttl_seconds <= 0:
            raise ValueError("token_ttl_seconds must be positive")
        if refresh_margin_seconds < 0 or refresh_margin_seconds >= token_ttl_seconds:
            raise ValueError("refresh_margin_seconds must be non-negative and less than the token TTL")
        if request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")

        self.endpoint = endpoint.rstrip("/")
        self.username = username
        self._password = password
        self.verify = verify
        self.cert = cert
        self.token_ttl_seconds = float(token_ttl_seconds)
        self.refresh_margin_seconds = float(refresh_margin_seconds)
        self.request_timeout_seconds = float(request_timeout_seconds)
        self._auth_url = self.endpoint + "/v3/auth/authenticate"
        self._token: str | None = None
        self._expires_at = 0.0
        self._refresh_count = 0
        self._token_lock = threading.RLock()

    @property
    def refresh_count(self) -> int:
        """Number of successful token acquisitions performed by this session."""
        with self._token_lock:
            return self._refresh_count

    def _obtain_token(self) -> str:
        try:
            response = super().request(
                "POST",
                self._auth_url,
                json={"name": self.username, "password": self._password},
                timeout=self.request_timeout_seconds,
            )
            response.raise_for_status()
            token = response.json().get("token")
            if not isinstance(token, str) or not token:
                raise ValueError("etcd authentication response omitted token")
        except Exception as exc:
            self._token = None
            self._expires_at = 0.0
            raise CoordinationUnavailable(
                "etcd JWT authentication/refresh failed; request blocked"
            ) from exc
        self._token = token
        self._expires_at = time.monotonic() + self.token_ttl_seconds
        self._refresh_count += 1
        return token

    def _get_token(self, *, force: bool = False) -> str:
        with self._token_lock:
            refresh_at = self._expires_at - self.refresh_margin_seconds
            if force or self._token is None or time.monotonic() >= refresh_at:
                return self._obtain_token()
            return self._token

    def _invalidate(self, token: str) -> None:
        with self._token_lock:
            if self._token == token:
                self._token = None
                self._expires_at = 0.0

    def request(self, method: str, url: str, **kwargs: Any):
        if url.rstrip("/") == self._auth_url:
            kwargs.setdefault("timeout", self.request_timeout_seconds)
            return super().request(method, url, **kwargs)

        token = self._get_token()
        headers = dict(kwargs.pop("headers", {}) or {})
        headers["Authorization"] = token
        kwargs.setdefault("timeout", self.request_timeout_seconds)
        response = super().request(method, url, headers=headers, **kwargs)

        if response.status_code == 401:
            self._invalidate(token)
            refreshed = self._get_token(force=True)
            headers["Authorization"] = refreshed
            response = super().request(method, url, headers=headers, **kwargs)
        return response

    def clear_credentials(self) -> None:
        """Clear cached token and password material held by this session."""
        with self._token_lock:
            self._token = None
            self._expires_at = 0.0
            self._password = ""
