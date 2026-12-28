"""MCP Server for connecting AI assistants to pfSense firewalls."""

from __future__ import annotations

import asyncio
import functools
import logging
import sys
from collections.abc import Awaitable, Callable
from typing import Any, ParamSpec, TypeVar

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from pfsense_mcp.analyzer import analyze_traffic_logs, audit_firewall_rules, enrich_with_hostnames
from pfsense_mcp.audit import audit_event, configure_audit_logger
from pfsense_mcp.config import PfSenseSettings, SafeModeBlockedError, SafeModeGuard, load_settings
from pfsense_mcp.rest_client import PfSenseAPIError, PfSenseRestClient
from pfsense_mcp.ssh_client import PfSenseSSHClient, PfSenseSSHError
from pfsense_mcp.validation import (
    PORT_PROTOCOLS,
    IpProtocol,
    Protocol,
    RuleType,
    ValidationError,
    validate_address,
    validate_description,
    validate_interface,
    validate_ip_protocol,
    validate_port,
    validate_protocol,
    validate_rule_id,
    validate_rule_type,
)

logger = logging.getLogger("pfsense_mcp")

MAX_PAGE_SIZE = 500
COMPACT_RULE_FIELDS = (
    "id",
    "tracker",
    "interface",
    "type",
    "ipprotocol",
    "protocol",
    "source",
    "source_port",
    "destination",
    "destination_port",
    "descr",
    "disabled",
    "log",
    "floating",
)

READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)
MUTATING_TOOL = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False)


class ReadOnlyModeError(Exception):
    """Raised when a mutation is attempted while PFSENSE_READ_ONLY is enabled."""


EXPECTED_ERRORS = (
    ValidationError,
    SafeModeBlockedError,
    ReadOnlyModeError,
    PfSenseAPIError,
    PfSenseSSHError,
)
P = ParamSpec("P")
T = TypeVar("T")


def expose_errors(fn: Callable[P, Awaitable[T]]) -> Callable[P, Awaitable[T]]:
    """Turn anticipated failures into ToolError so their message reaches the AI client.

    MCPServer hides the text of any other exception from the client, which would leave the
    model guessing why a call failed (invalid input, expired token, API down, ...).
    """

    @functools.wraps(fn)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return await fn(*args, **kwargs)
        except EXPECTED_ERRORS as exc:
            raise ToolError(str(exc)) from exc

    return wrapper


def paginate(items: list[Any], offset: int = 0, limit: int = 100) -> dict[str, Any]:
    """Return a page of items with totals, so large lists don't flood the AI's context."""
    safe_offset = max(0, int(offset))
    safe_limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    page = items[safe_offset : safe_offset + safe_limit]
    next_offset = safe_offset + len(page)
    return {
        "total": len(items),
        "offset": safe_offset,
        "count": len(page),
        "next_offset": next_offset if next_offset < len(items) else None,
        "items": page,
    }


def compact_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {key: rule[key] for key in COMPACT_RULE_FIELDS if key in rule}


class PfSenseToolkit:
    """Orchestrates pfSense REST API, SSH fallback, traffic analysis, and safe-mode guards."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings
        self.rest = PfSenseRestClient(settings)
        self.ssh = PfSenseSSHClient(settings)
        self.guard = SafeModeGuard(safe_mode=settings.safe_mode, ttl_seconds=settings.confirmation_ttl_seconds)

    async def aclose(self) -> None:
        await self.rest.aclose()
        self.ssh.close()

    # ------------------------------------------------------------------ read

    async def system_status(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        errors: dict[str, str] = {}
        if self.settings.rest_configured:
            status, interfaces = await asyncio.gather(
                self.rest.get_system_status(), self.rest.get_interfaces(), return_exceptions=True
            )
            if isinstance(status, BaseException):
                errors["rest"] = str(status)
            else:
                result["rest_system"] = status
            if isinstance(interfaces, BaseException):
                errors.setdefault("rest", str(interfaces))
            else:
                result["interfaces"] = interfaces

        if self.settings.ssh_configured and "rest_system" not in result:
            try:
                result["ssh_stats"] = await self.ssh.get_system_stats()
            except Exception as exc:
                errors["ssh"] = str(exc)

        if not self.settings.rest_configured and not self.settings.ssh_configured:
            errors["config"] = "Neither the REST API nor SSH is configured."
        if errors:
            result["errors"] = errors
        return result

    async def list_firewall_rules(
        self,
        interface: str | None = None,
        offset: int = 0,
        limit: int = 100,
        compact: bool = True,
    ) -> dict[str, Any]:
        iface = validate_interface(interface) if interface else None
        rules = await self.rest.get_firewall_rules(interface=iface)
        if compact:
            rules = [compact_rule(r) for r in rules]
        return paginate(rules, offset, limit)

    async def list_aliases(self, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return paginate(await self.rest.get_aliases(), offset, limit)

    async def list_dhcp_leases(self, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return paginate(await self.rest.get_dhcp_leases(), offset, limit)

    async def analyze_firewall_logs(
        self,
        limit: int = 200,
        top_n: int = 10,
        block_threshold: int = 10,
        port_scan_threshold: int = 10,
        host_sweep_threshold: int = 10,
        enrich_hostnames: bool = True,
    ) -> dict[str, Any]:
        entries: list[Any] = []
        source = "none"
        errors: dict[str, str] = {}

        if self.settings.rest_configured:
            try:
                entries = await self.rest.get_firewall_logs(limit=limit)
                source = "rest"
            except Exception as exc:
                errors["rest"] = str(exc)

        if not entries and self.settings.ssh_configured:
            try:
                entries = await self.ssh.get_firewall_logs(limit=limit)
                source = "ssh"
            except Exception as exc:
                errors["ssh"] = str(exc)

        if not self.settings.rest_configured and not self.settings.ssh_configured:
            errors["config"] = "Neither the REST API nor SSH is configured."

        analysis = analyze_traffic_logs(
            entries,
            top_n=max(1, min(int(top_n), 100)),
            block_threshold=max(1, int(block_threshold)),
            port_scan_threshold=max(2, int(port_scan_threshold)),
            host_sweep_threshold=max(2, int(host_sweep_threshold)),
        )
        if enrich_hostnames and self.settings.rest_configured and analysis["top_blocked_sources"]:
            try:
                enrich_with_hostnames(analysis, await self.rest.get_dhcp_leases())
            except Exception as exc:
                errors["dhcp_enrichment"] = str(exc)

        result: dict[str, Any] = {"source": source, "analysis": analysis}
        if errors:
            result["errors"] = errors
        return result

    async def active_connections(self, filter_ip: str | None = None, limit: int = 100) -> dict[str, Any]:
        states = await self.ssh.get_active_states(filter_ip=filter_ip, limit=limit)
        return {"count": len(states), "states": states}

    async def audit_rules(self, interface: str | None = None, check_aliases: bool = True) -> dict[str, Any]:
        iface = validate_interface(interface) if interface else None
        rules = await self.rest.get_firewall_rules(interface=iface)
        aliases: list[dict[str, Any]] | None = None
        notes: list[str] = []
        if check_aliases:
            try:
                aliases = await self.rest.get_aliases()
            except Exception as exc:
                notes.append(f"Alias check skipped: {exc}")
        report = audit_firewall_rules(rules, wan_interfaces=self.settings.wan_interface_set, aliases=aliases)
        if notes:
            report["notes"] = notes
        return report

    # -------------------------------------------------------------- mutate

    def _ensure_writable(self, action: str) -> None:
        if self.settings.read_only:
            audit_event(action, "rejected_read_only", {})
            raise ReadOnlyModeError("The server runs with PFSENSE_READ_ONLY=true; changes to pfSense are disabled.")

    def _check(self, action: str, payload: dict[str, Any], confirmation_token: str) -> dict[str, Any]:
        try:
            check = self.guard.check_mutation(action, payload, confirmation_token=confirmation_token)
        except SafeModeBlockedError as exc:
            audit_event(action, "rejected_token", payload, reason=str(exc))
            raise
        if check["status"] != "approved":
            audit_event(action, "dry_run", payload)
        return check

    async def _execute(self, action: str, payload: dict[str, Any], operation: Any) -> Any:
        try:
            result = await operation
        except Exception as exc:
            audit_event(action, "failed", payload, error=str(exc))
            raise
        audit_event(action, "executed", payload, result=result)
        return result

    async def create_firewall_rule(
        self,
        *,
        interface: str,
        rule_type: str,
        protocol: str,
        source: str,
        destination: str,
        dst_port: str = "",
        ip_protocol: str = "inet",
        descr: str = "",
        log: bool = True,
        apply: bool = False,
        confirmation_token: str = "",
    ) -> dict[str, Any]:
        action = "create_firewall_rule"
        self._ensure_writable(action)

        proto = validate_protocol(protocol)
        port = validate_port(dst_port, "dst_port")
        if port and proto not in PORT_PROTOCOLS:
            raise ValidationError("dst_port can only be used with protocol tcp, udp or tcp/udp.")

        payload: dict[str, Any] = {
            "interface": [validate_interface(interface)],
            "type": validate_rule_type(rule_type),
            "ipprotocol": validate_ip_protocol(ip_protocol),
            "protocol": None if proto == "any" else proto,
            "source": validate_address(source, "source"),
            "destination": validate_address(destination, "destination"),
            "descr": validate_description(descr),
            "log": bool(log),
        }
        if port:
            payload["destination_port"] = port

        preview = {"rule": payload, "apply": bool(apply)}
        check = self._check(action, preview, confirmation_token)
        if check["status"] != "approved":
            return check

        created = await self._execute(action, preview, self.rest.create_firewall_rule(payload))
        applied = None
        if apply:
            applied = await self._execute("apply_firewall_changes", {}, self.rest.apply_firewall_changes())
        return {"status": "created", "rule": created, "applied": applied}

    async def delete_firewall_rule(
        self,
        *,
        rule_id: int,
        apply: bool = False,
        confirmation_token: str = "",
    ) -> dict[str, Any]:
        action = "delete_firewall_rule"
        self._ensure_writable(action)
        rid = validate_rule_id(rule_id)

        # Rule ids are list positions and shift when rules change. Bind the confirmation to
        # the rule's current content so a stale token can never delete a different rule.
        current_rule = await self.rest.get_firewall_rule(rid)
        preview = {"id": rid, "rule": current_rule, "apply": bool(apply)}
        check = self._check(action, preview, confirmation_token)
        if check["status"] != "approved":
            return check

        deleted = await self._execute(action, preview, self.rest.delete_firewall_rule(rid))
        applied = None
        if apply:
            applied = await self._execute("apply_firewall_changes", {}, self.rest.apply_firewall_changes())
        return {"status": "deleted", "result": deleted, "applied": applied}

    async def apply_firewall_changes(self, *, confirmation_token: str = "") -> dict[str, Any]:
        action = "apply_firewall_changes"
        self._ensure_writable(action)
        check = self._check(action, {}, confirmation_token)
        if check["status"] != "approved":
            return check
        result = await self._execute(action, {}, self.rest.apply_firewall_changes())
        return {"status": "applied", "result": result}


def create_toolkit(settings: PfSenseSettings | None = None) -> PfSenseToolkit:
    """Create a PfSenseToolkit from provided or environment-loaded settings."""
    return PfSenseToolkit(settings or load_settings())


CONFIRMATION_HELP = (
    " In Safe Mode the first call only returns a preview and a confirmation_token; show the "
    "preview to the user and call again with that token only after they approve."
)


def create_mcp_server(settings: PfSenseSettings | None = None) -> MCPServer:
    """Build and configure the MCPServer with all pfSense tools."""
    mcp = MCPServer("pfsense-ai")
    tk = create_toolkit(settings)

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_system_status() -> dict[str, Any]:
        """Get pfSense system health, interface statuses, and state table summary."""
        return await tk.system_status()

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_list_firewall_rules(
        interface: str | None = None, offset: int = 0, limit: int = 100, compact: bool = True
    ) -> dict[str, Any]:
        """List firewall rules (paginated), optionally filtered by interface (e.g. 'wan', 'lan').

        compact=True returns only the key fields of each rule.
        """
        return await tk.list_firewall_rules(interface=interface, offset=offset, limit=limit, compact=compact)

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_list_aliases(offset: int = 0, limit: int = 100) -> dict[str, Any]:
        """List configured pfSense firewall aliases (paginated)."""
        return await tk.list_aliases(offset=offset, limit=limit)

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_list_dhcp_leases(offset: int = 0, limit: int = 100) -> dict[str, Any]:
        """List DHCP leases (paginated) to map internal IP addresses to hostnames and MACs."""
        return await tk.list_dhcp_leases(offset=offset, limit=limit)

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_analyze_firewall_logs(
        limit: int = 200,
        top_n: int = 10,
        block_threshold: int = 10,
        port_scan_threshold: int = 10,
        host_sweep_threshold: int = 10,
        enrich_hostnames: bool = True,
    ) -> dict[str, Any]:
        """Fetch recent firewall logs (REST API or SSH fallback) and analyze traffic patterns.

        Detects high block volumes, port scans and host sweeps using the given thresholds,
        and adds DHCP hostnames to internal IPs when enrich_hostnames is True.
        """
        return await tk.analyze_firewall_logs(
            limit=limit,
            top_n=top_n,
            block_threshold=block_threshold,
            port_scan_threshold=port_scan_threshold,
            host_sweep_threshold=host_sweep_threshold,
            enrich_hostnames=enrich_hostnames,
        )

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_active_connections(filter_ip: str | None = None, limit: int = 100) -> dict[str, Any]:
        """Inspect live pfctl connection states via SSH, optionally filtered by an exact IP address."""
        return await tk.active_connections(filter_ip=filter_ip, limit=limit)

    @mcp.tool(annotations=READ_ONLY_TOOL)
    @expose_errors
    async def pfsense_audit_rules(interface: str | None = None, check_aliases: bool = True) -> dict[str, Any]:
        """Audit firewall rules: permissive WAN rules, exposed services, unreachable rules,
        unknown aliases, unlogged WAN blocks and hygiene issues."""
        return await tk.audit_rules(interface=interface, check_aliases=check_aliases)

    if tk.settings.read_only:
        return mcp

    @mcp.tool(
        annotations=MUTATING_TOOL,
        description=(
            "Create a pfSense firewall rule. All inputs are strictly validated. source/destination: "
            "'any', '(self)', an IP/CIDR, an alias or an interface network such as 'lan' or 'wan:ip' "
            "(prefix '!' to negate). dst_port: 22, 1000:2000 or a port alias." + CONFIRMATION_HELP
        ),
    )
    @expose_errors
    async def pfsense_create_firewall_rule(
        interface: str,
        rule_type: RuleType,
        protocol: Protocol,
        source: str,
        destination: str,
        dst_port: str = "",
        ip_protocol: IpProtocol = "inet",
        descr: str = "",
        log: bool = True,
        apply: bool = False,
        confirmation_token: str = "",
    ) -> dict[str, Any]:
        return await tk.create_firewall_rule(
            interface=interface,
            rule_type=rule_type,
            protocol=protocol,
            source=source,
            destination=destination,
            dst_port=dst_port,
            ip_protocol=ip_protocol,
            descr=descr,
            log=log,
            apply=apply,
            confirmation_token=confirmation_token,
        )

    @mcp.tool(
        annotations=MUTATING_TOOL,
        description=(
            "Delete a pfSense firewall rule by ID. The preview shows the rule's current content; "
            "the token is bound to it, so it is refused if the rule at that ID changed." + CONFIRMATION_HELP
        ),
    )
    @expose_errors
    async def pfsense_delete_firewall_rule(
        rule_id: int, apply: bool = False, confirmation_token: str = ""
    ) -> dict[str, Any]:
        return await tk.delete_firewall_rule(rule_id=rule_id, apply=apply, confirmation_token=confirmation_token)

    @mcp.tool(annotations=MUTATING_TOOL, description="Apply pending pfSense firewall changes." + CONFIRMATION_HELP)
    @expose_errors
    async def pfsense_apply_firewall_changes(confirmation_token: str = "") -> dict[str, Any]:
        return await tk.apply_firewall_changes(confirmation_token=confirmation_token)

    return mcp


def _log_startup_warnings(settings: PfSenseSettings) -> None:
    if settings.rest_configured and not settings.tls_verify_enabled:
        logger.warning(
            "TLS certificate verification is disabled (PFSENSE_VERIFY_SSL=false). Set "
            "PFSENSE_CA_CERT_PATH to the firewall's CA/certificate to protect the API key."
        )
    if settings.ssh_configured and settings.ssh_insecure_accept_unknown_host_key:
        logger.warning("PFSENSE_SSH_INSECURE_ACCEPT_UNKNOWN_HOST_KEY=true: unknown SSH host keys are accepted.")
    if not settings.safe_mode and not settings.read_only:
        logger.warning("Safe mode is disabled: firewall changes are executed without confirmation.")


def main() -> None:
    """Entry point for running the pfSense MCP server over stdio."""
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    settings = load_settings()
    configure_audit_logger(settings.audit_log_path)
    _log_startup_warnings(settings)
    server = create_mcp_server(settings)
    server.run()


if __name__ == "__main__":
    main()
