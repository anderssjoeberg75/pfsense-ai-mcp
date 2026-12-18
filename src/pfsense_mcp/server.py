"""MCP Server for connecting AI assistants to pfSense firewalls."""

from __future__ import annotations

from typing import Any
from mcp.server.mcpserver import MCPServer

from pfsense_mcp.analyzer import analyze_traffic_logs, audit_firewall_rules
from pfsense_mcp.config import PfSenseSettings, SafeModeGuard
from pfsense_mcp.rest_client import PfSenseRestClient
from pfsense_mcp.ssh_client import PfSenseSSHClient


class PfSenseToolkit:
    """Orchestrates pfSense REST API, SSH fallback, traffic analysis, and safe-mode guards."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings
        self.rest = PfSenseRestClient(settings)
        self.ssh = PfSenseSSHClient(settings)
        self.guard = SafeModeGuard(safe_mode=settings.safe_mode)

    async def system_status(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.settings.rest_configured:
            try:
                result["rest_system"] = await self.rest.get_system_status()
                result["interfaces"] = await self.rest.get_interfaces()
            except Exception as exc:
                result["rest_error"] = str(exc)

        if self.settings.ssh_configured and "rest_system" not in result:
            result["ssh_stats"] = await self.ssh.get_system_stats()

        return result

    async def list_firewall_rules(self, interface: str | None = None) -> list[dict[str, Any]]:
        return await self.rest.get_firewall_rules(interface=interface)

    async def list_aliases(self) -> list[dict[str, Any]]:
        return await self.rest.get_aliases()

    async def list_dhcp_leases(self) -> list[dict[str, Any]]:
        return await self.rest.get_dhcp_leases()

    async def analyze_firewall_logs(self, limit: int = 200) -> dict[str, Any]:
        entries: list[Any] = []
        source = "none"

        if self.settings.rest_configured:
            try:
                entries = await self.rest.get_firewall_logs(limit=limit)
                source = "rest"
            except Exception:
                entries = []

        if not entries and self.settings.ssh_configured:
            entries = await self.ssh.get_firewall_logs(limit=limit)
            source = "ssh"

        return {
            "source": source,
            "analysis": analyze_traffic_logs(entries),
        }

    async def active_connections(
        self, filter_ip: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        states = await self.ssh.get_active_states(filter_ip=filter_ip, limit=limit)
        return {"count": len(states), "states": states}

    async def audit_rules(self, interface: str | None = None) -> dict[str, Any]:
        rules = await self.rest.get_firewall_rules(interface=interface)
        return audit_firewall_rules(rules)

    async def create_firewall_rule(
        self,
        *,
        interface: str,
        rule_type: str,
        protocol: str,
        source: str,
        destination: str,
        dst_port: str = "",
        descr: str = "",
        log: bool = True,
        apply: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "interface": [interface.lower()],
            "type": rule_type.lower(),
            "ipprotocol": "inet",
            "protocol": protocol.lower(),
            "source": source,
            "destination": destination,
            "descr": descr,
            "log": log,
        }
        if dst_port:
            payload["destination_port"] = dst_port

        check = self.guard.check_mutation("create_firewall_rule", payload, confirm=confirm)
        if check["status"] != "approved":
            return check

        created = await self.rest.create_firewall_rule(payload)
        applied = None
        if apply:
            applied = await self.rest.apply_firewall_changes()
        return {"status": "created", "rule": created, "applied": applied}

    async def delete_firewall_rule(
        self,
        *,
        rule_id: int,
        apply: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        payload = {"id": rule_id, "apply": apply}
        check = self.guard.check_mutation("delete_firewall_rule", payload, confirm=confirm)
        if check["status"] != "approved":
            return check

        deleted = await self.rest.delete_firewall_rule(rule_id)
        applied = None
        if apply:
            applied = await self.rest.apply_firewall_changes()
        return {"status": "deleted", "result": deleted, "applied": applied}

    async def apply_firewall_changes(self, *, confirm: bool = False) -> dict[str, Any]:
        check = self.guard.check_mutation("apply_firewall_changes", {}, confirm=confirm)
        if check["status"] != "approved":
            return check
        result = await self.rest.apply_firewall_changes()
        return {"status": "applied", "result": result}


def create_toolkit(settings: PfSenseSettings | None = None) -> PfSenseToolkit:
    """Create a PfSenseToolkit from provided or environment-loaded settings."""
    return PfSenseToolkit(settings or PfSenseSettings())


def create_mcp_server(settings: PfSenseSettings | None = None) -> MCPServer:
    """Build and configure the MCPServer with all pfSense tools."""
    mcp = MCPServer("pfsense-ai")
    tk = create_toolkit(settings)

    @mcp.tool()
    async def pfsense_system_status() -> dict[str, Any]:
        """Get pfSense system health, interface statuses, and state table summary."""
        return await tk.system_status()

    @mcp.tool()
    async def pfsense_list_firewall_rules(interface: str | None = None) -> list[dict[str, Any]]:
        """List pfSense firewall rules, optionally filtered by interface (e.g. 'wan', 'lan')."""
        return await tk.list_firewall_rules(interface=interface)

    @mcp.tool()
    async def pfsense_list_aliases() -> list[dict[str, Any]]:
        """List configured pfSense firewall aliases."""
        return await tk.list_aliases()

    @mcp.tool()
    async def pfsense_list_dhcp_leases() -> list[dict[str, Any]]:
        """List DHCP leases to map internal IP addresses to hostnames and MACs."""
        return await tk.list_dhcp_leases()

    @mcp.tool()
    async def pfsense_analyze_firewall_logs(limit: int = 200) -> dict[str, Any]:
        """Fetch recent firewall filter logs (REST API or SSH fallback) and analyze traffic patterns."""
        return await tk.analyze_firewall_logs(limit=limit)

    @mcp.tool()
    async def pfsense_active_connections(
        filter_ip: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        """Inspect live pfctl connection states via SSH, optionally filtered by IP."""
        return await tk.active_connections(filter_ip=filter_ip, limit=limit)

    @mcp.tool()
    async def pfsense_audit_rules(interface: str | None = None) -> dict[str, Any]:
        """Audit pfSense firewall rules for overly permissive rules, unlogged WAN blocks, and hygiene issues."""
        return await tk.audit_rules(interface=interface)

    @mcp.tool()
    async def pfsense_create_firewall_rule(
        interface: str,
        rule_type: str,
        protocol: str,
        source: str,
        destination: str,
        dst_port: str = "",
        descr: str = "",
        log: bool = True,
        apply: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Create a pfSense firewall rule. In Safe Mode, confirm=False returns a dry-run preview."""
        return await tk.create_firewall_rule(
            interface=interface,
            rule_type=rule_type,
            protocol=protocol,
            source=source,
            destination=destination,
            dst_port=dst_port,
            descr=descr,
            log=log,
            apply=apply,
            confirm=confirm,
        )

    @mcp.tool()
    async def pfsense_delete_firewall_rule(
        rule_id: int, apply: bool = False, confirm: bool = False
    ) -> dict[str, Any]:
        """Delete a pfSense firewall rule by ID. In Safe Mode, confirm=False returns a dry-run preview."""
        return await tk.delete_firewall_rule(rule_id=rule_id, apply=apply, confirm=confirm)

    @mcp.tool()
    async def pfsense_apply_firewall_changes(confirm: bool = False) -> dict[str, Any]:
        """Apply pending pfSense firewall changes. In Safe Mode, confirm=False returns a dry-run preview."""
        return await tk.apply_firewall_changes(confirm=confirm)

    return mcp


def main() -> None:
    """Entry point for running the pfSense MCP server over stdio."""
    server = create_mcp_server()
    server.run()


if __name__ == "__main__":
    main()
