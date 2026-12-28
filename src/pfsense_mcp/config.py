"""Configuration and safe-mode guard for pfSense MCP server."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlparse

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_ENV_FILE = ".env"
ENV_FILE_VARIABLE = "PFSENSE_ENV_FILE"
REDACTED = "***redacted***"
_URL_CREDS_RE = re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE)


class SafeModeBlockedError(Exception):
    """Raised when a mutating operation is attempted without valid confirmation in safe mode."""


class PfSenseSettings(BaseSettings):
    """Environment-backed settings for connecting to pfSense via REST API and SSH."""

    model_config = SettingsConfigDict(
        env_prefix="PFSENSE_",
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = ""
    api_key: SecretStr = SecretStr("")
    username: str = ""
    password: SecretStr = SecretStr("")
    verify_ssl: bool = False
    ca_cert_path: str = ""
    timeout: float = 15.0

    ssh_host: str = ""
    ssh_port: int = 22
    ssh_user: str = "admin"
    ssh_password: SecretStr = SecretStr("")
    ssh_key_path: str = ""
    ssh_known_hosts_path: str = ""
    ssh_host_key_fingerprint: str = ""
    ssh_insecure_accept_unknown_host_key: bool = False

    safe_mode: bool = True
    read_only: bool = False
    confirmation_ttl_seconds: int = 300
    audit_log_path: str = ""
    wan_interfaces: str = "wan"

    @property
    def base_url(self) -> str:
        """Return normalized REST API base URL."""
        url = self.host.strip().rstrip("/")
        if url and not url.startswith(("http://", "https://")):
            url = f"https://{url}"
        return url

    @property
    def tls_verify_enabled(self) -> bool:
        """Return True if TLS certificates are verified (explicitly or via a custom CA)."""
        return self.verify_ssl or bool(self.ca_cert_path)

    @property
    def rest_configured(self) -> bool:
        """Return True if REST API host and credentials are configured."""
        has_auth = bool(self.api_key.get_secret_value() or (self.username and self.password.get_secret_value()))
        return bool(self.base_url and has_auth)

    @property
    def effective_ssh_host(self) -> str:
        """Return the SSH host, falling back to the hostname of PFSENSE_HOST."""
        explicit = self.ssh_host.strip()
        if explicit:
            return explicit
        if self.base_url:
            return urlparse(self.base_url).hostname or ""
        return ""

    @property
    def ssh_configured(self) -> bool:
        """Return True if SSH host and authentication are configured."""
        has_auth = bool(self.ssh_password.get_secret_value() or self.ssh_key_path)
        return bool(self.effective_ssh_host and self.ssh_user and has_auth)

    @property
    def wan_interface_set(self) -> set[str]:
        """Return the configured WAN interface identifiers (lowercase)."""
        return {i.strip().lower() for i in self.wan_interfaces.split(",") if i.strip()}


def load_settings() -> PfSenseSettings:
    """Load settings, honouring PFSENSE_ENV_FILE for an explicit .env location."""
    env_file = os.environ.get(ENV_FILE_VARIABLE, DEFAULT_ENV_FILE)
    return PfSenseSettings(_env_file=env_file)  # type: ignore[call-arg]


def sanitize_error_text(text: str, settings: PfSenseSettings, *, max_length: int = 400) -> str:
    """Redact configured secrets and embedded URL credentials and cap length in error messages."""
    cleaned = _URL_CREDS_RE.sub(rf"\1{REDACTED}\3", str(text))
    for secret in (
        settings.api_key.get_secret_value(),
        settings.password.get_secret_value(),
        settings.ssh_password.get_secret_value(),
    ):
        if secret:
            cleaned = cleaned.replace(secret, REDACTED)
    cleaned = cleaned.strip()
    if max_length > 0 and len(cleaned) > max_length:
        return cleaned[:max_length].rstrip() + "..."
    return cleaned


def payload_fingerprint(action: str, payload: dict[str, Any]) -> str:
    """Return a stable SHA-256 fingerprint of an action and its payload."""
    canonical = json.dumps({"action": action, "payload": payload}, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SafeModeGuard:
    """Guards mutating pfSense operations with dry-run previews and one-time confirmation tokens.

    In safe mode, a mutation first returns a preview plus a short-lived token bound to the
    exact action and payload. Executing requires passing that token back; any change to the
    payload (or to the rule being deleted) invalidates it. Tokens are single-use.
    """

    def __init__(self, safe_mode: bool = True, ttl_seconds: int = 300, max_pending: int = 1000) -> None:
        self.safe_mode = safe_mode
        self.ttl_seconds = max(0, int(ttl_seconds))
        self.max_pending = max(1, int(max_pending))
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[str, float]] = {}

    def _purge_expired(self, now: float) -> None:
        expired = [token for token, (_, expiry) in self._pending.items() if expiry <= now]
        for token in expired:
            del self._pending[token]

    def check_mutation(
        self,
        action: str,
        payload: dict[str, Any],
        confirmation_token: str = "",
    ) -> dict[str, Any]:
        """Return a dry-run preview with a token, or approve when a matching token is given."""
        if not self.safe_mode:
            return {"status": "approved", "action": action, "payload": payload}

        fingerprint = payload_fingerprint(action, payload)
        with self._lock:
            now = time.monotonic()
            self._purge_expired(now)

            if confirmation_token:
                entry = self._pending.pop(confirmation_token, None)
                if entry is None:
                    raise SafeModeBlockedError(
                        "Confirmation token is unknown, expired or already used. "
                        "Run the tool again without a token to get a fresh preview."
                    )
                if not hmac.compare_digest(entry[0], fingerprint):
                    raise SafeModeBlockedError(
                        "Confirmation token does not match this request: the payload or the "
                        "target rule changed since the preview. Review a fresh preview first."
                    )
                return {"status": "approved", "action": action, "payload": payload}

            while len(self._pending) >= self.max_pending:
                del self._pending[next(iter(self._pending))]
            token = secrets.token_urlsafe(16)
            self._pending[token] = (fingerprint, now + self.ttl_seconds)
        return {
            "status": "dry_run",
            "requires_confirmation": True,
            "action": action,
            "payload": payload,
            "confirmation_token": token,
            "expires_in_seconds": self.ttl_seconds,
            "message": (
                f"Safe mode is enabled. Show this '{action}' preview to the user and, only after "
                "they approve it, re-run the same call with confirmation_token set to the token "
                "above. The token is single-use and bound to this exact payload."
            ),
        }
