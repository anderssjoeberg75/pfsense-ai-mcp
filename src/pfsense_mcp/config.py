"""Configuration and safe-mode guard for pfSense MCP server."""

from __future__ import annotations

from typing import Any
from pydantic_settings import BaseSettings, SettingsConfigDict


class SafeModeBlockedError(Exception):
    """Raised when a mutating operation is attempted without confirmation in safe mode."""


class PfSenseSettings(BaseSettings):
    """Environment-backed settings for connecting to pfSense via REST API and SSH."""

    model_config = SettingsConfigDict(
        env_prefix="PFSENSE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = ""
    api_key: str = ""
    username: str = ""
    password: str = ""
    verify_ssl: bool = False
    timeout: float = 15.0

    ssh_host: str = ""
    ssh_port: int = 22
    ssh_user: str = "admin"
    ssh_password: str = ""
    ssh_key_path: str = ""

    safe_mode: bool = True

    @property
    def base_url(self) -> str:
        """Return normalized REST API base URL."""
        url = self.host.strip().rstrip("/")
        if url and not url.startswith(("http://", "https://")):
            url = f"https://{url}"
        return url

    @property
    def rest_configured(self) -> bool:
        """Return True if REST API host and credentials are configured."""
        has_auth = bool(self.api_key or (self.username and self.password))
        return bool(self.base_url and has_auth)

    @property
    def ssh_configured(self) -> bool:
        """Return True if SSH host and authentication are configured."""
        target_host = self.ssh_host.strip()
        has_auth = bool(self.ssh_password or self.ssh_key_path)
        return bool(target_host and self.ssh_user and has_auth)


class SafeModeGuard:
    """Guards mutating pfSense operations with dry-run previews and explicit confirmation."""

    def __init__(self, safe_mode: bool = True) -> None:
        self.safe_mode = safe_mode

    def check_mutation(
        self,
        action: str,
        payload: dict[str, Any],
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Return dry-run preview when safe_mode is active and confirm is False."""
        if self.safe_mode and not confirm:
            return {
                "status": "dry_run",
                "requires_confirmation": True,
                "action": action,
                "payload": payload,
                "message": (
                    f"Safe mode is enabled. Review the planned '{action}' payload "
                    "and re-run with confirm=True to execute."
                ),
            }
        return {
            "status": "approved",
            "requires_confirmation": False,
            "action": action,
            "payload": payload,
        }
