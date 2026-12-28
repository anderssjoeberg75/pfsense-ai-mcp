"""Async REST API v2 client for pfSense (pfSense-pkg-RESTAPI)."""

from __future__ import annotations

import ssl
from typing import Any

import httpx

from pfsense_mcp.config import PfSenseSettings, sanitize_error_text


class PfSenseAPIError(Exception):
    """Raised when the pfSense REST API returns an error or is misconfigured."""


def _error_detail(payload: Any, fallback: str) -> str:
    if isinstance(payload, dict):
        detail = payload.get("message") or payload.get("status")
        if detail:
            return str(detail)
    return fallback.strip() or "no details"


class PfSenseRestClient:
    """Async HTTP client for pfSense REST API v2 with a reused connection pool."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings
        self._client: httpx.AsyncClient | None = None

    def _build_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        api_key = self.settings.api_key.get_secret_value()
        if api_key:
            headers["X-API-Key"] = api_key
        return headers

    def _build_auth(self) -> tuple[str, str] | None:
        password = self.settings.password.get_secret_value()
        if not self.settings.api_key.get_secret_value() and self.settings.username and password:
            return (self.settings.username, password)
        return None

    def _build_verify(self) -> bool | ssl.SSLContext:
        if self.settings.ca_cert_path:
            return ssl.create_default_context(cafile=self.settings.ca_cert_path)
        return self.settings.verify_ssl

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.settings.base_url,
                verify=self._build_verify(),
                timeout=self.settings.timeout,
                headers=self._build_headers(),
                auth=self._build_auth(),
                follow_redirects=False,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        if not self.settings.rest_configured:
            raise PfSenseAPIError(
                "pfSense REST API is not configured. Set PFSENSE_HOST and PFSENSE_API_KEY "
                "(or PFSENSE_USERNAME/PFSENSE_PASSWORD)."
            )

        try:
            response = await self._get_client().request(method, path, params=params, json=json_body)
        except httpx.HTTPError as exc:
            safe_exc = sanitize_error_text(str(exc), self.settings)
            raise PfSenseAPIError(f"pfSense API request failed: {type(exc).__name__}: {safe_exc}") from exc

        try:
            payload = response.json()
        except ValueError:
            payload = {"message": response.text}

        if response.status_code >= 400:
            detail = sanitize_error_text(_error_detail(payload, response.text), self.settings)
            raise PfSenseAPIError(f"pfSense API error {response.status_code}: {detail}")

        if isinstance(payload, dict) and "data" in payload:
            return payload["data"]
        return payload

    async def _get_list(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        data = await self._request("GET", path, params=params)
        return data if isinstance(data, list) else []

    async def get_system_status(self) -> dict[str, Any]:
        data = await self._request("GET", "/api/v2/status/system")
        return data if isinstance(data, dict) else {"raw": data}

    async def get_interfaces(self) -> list[dict[str, Any]]:
        return await self._get_list("/api/v2/status/interfaces")

    async def get_firewall_rules(self, interface: str | None = None) -> list[dict[str, Any]]:
        rules = await self._get_list("/api/v2/firewall/rules")
        if interface:
            target = interface.lower()
            rules = [r for r in rules if target in rule_interfaces(r)]
        return rules

    async def get_firewall_rule(self, rule_id: int) -> dict[str, Any]:
        data = await self._request("GET", "/api/v2/firewall/rule", params={"id": rule_id})
        if not isinstance(data, dict):
            raise PfSenseAPIError(f"Firewall rule {rule_id} was not found.")
        return data

    async def create_firewall_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", "/api/v2/firewall/rule", json_body=rule)

    async def delete_firewall_rule(self, rule_id: int) -> dict[str, Any]:
        return await self._request("DELETE", "/api/v2/firewall/rule", params={"id": rule_id})

    async def apply_firewall_changes(self) -> dict[str, Any]:
        return await self._request("POST", "/api/v2/firewall/apply", json_body={})

    async def get_aliases(self) -> list[dict[str, Any]]:
        return await self._get_list("/api/v2/firewall/aliases")

    async def get_dhcp_leases(self) -> list[dict[str, Any]]:
        return await self._get_list("/api/v2/services/dhcpd/leases")

    async def get_firewall_logs(self, limit: int = 100) -> list[Any]:
        return await self._get_list("/api/v2/status/logs/firewall", params={"limit": limit})


def rule_interfaces(rule: dict[str, Any]) -> list[str]:
    """Return a rule's interfaces as a lowercase list (accepts list or comma-separated string)."""
    value = rule.get("interface") or []
    if isinstance(value, str):
        value = value.split(",")
    return [str(i).strip().lower() for i in value if str(i).strip()]
