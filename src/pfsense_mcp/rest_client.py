"""Async REST API v2 client for pfSense (pfSense-pkg-RESTAPI)."""

from __future__ import annotations

from typing import Any
import httpx

from pfsense_mcp.config import PfSenseSettings


class PfSenseAPIError(Exception):
    """Raised when the pfSense REST API returns an error or is misconfigured."""


class PfSenseRestClient:
    """Async HTTP client for pfSense REST API v2."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings

    def _build_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.settings.api_key:
            headers["X-API-Key"] = self.settings.api_key
        return headers

    def _build_auth(self) -> tuple[str, str] | None:
        if not self.settings.api_key and self.settings.username and self.settings.password:
            return (self.settings.username, self.settings.password)
        return None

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

        url = f"{self.settings.base_url}{path}"
        async with httpx.AsyncClient(
            verify=self.settings.verify_ssl,
            timeout=self.settings.timeout,
            headers=self._build_headers(),
            auth=self._build_auth(),
        ) as client:
            response = await client.request(method, url, params=params, json=json_body)

        try:
            payload = response.json()
        except ValueError:
            payload = {"message": response.text}

        if response.status_code >= 400:
            detail = payload.get("message") or payload.get("status") or response.text
            raise PfSenseAPIError(f"pfSense API error {response.status_code}: {detail}")

        if isinstance(payload, dict) and "data" in payload:
            return payload["data"]
        return payload

    async def get_system_status(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v2/status/system")

    async def get_interfaces(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/api/v2/status/interfaces")
        return data if isinstance(data, list) else []

    async def get_firewall_rules(self, interface: str | None = None) -> list[dict[str, Any]]:
        data = await self._request("GET", "/api/v2/firewall/rules")
        rules = data if isinstance(data, list) else []
        if interface:
            target = interface.lower()
            rules = [
                r for r in rules
                if target in [str(i).lower() for i in (r.get("interface") or [])]
            ]
        return rules

    async def create_firewall_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", "/api/v2/firewall/rule", json_body=rule)

    async def delete_firewall_rule(self, rule_id: int) -> dict[str, Any]:
        return await self._request("DELETE", "/api/v2/firewall/rule", params={"id": rule_id})

    async def apply_firewall_changes(self) -> dict[str, Any]:
        return await self._request("POST", "/api/v2/firewall/apply", json_body={})

    async def get_aliases(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/api/v2/firewall/aliases")
        return data if isinstance(data, list) else []

    async def get_dhcp_leases(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/api/v2/services/dhcpd/leases")
        return data if isinstance(data, list) else []

    async def get_firewall_logs(self, limit: int = 100) -> list[Any]:
        data = await self._request("GET", "/api/v2/status/logs/firewall", params={"limit": limit})
        return data if isinstance(data, list) else []
