import json
import logging
from unittest.mock import AsyncMock

import pytest

from pfsense_mcp.audit import AUDIT_LOGGER_NAME, configure_audit_logger
from pfsense_mcp.config import PfSenseSettings, SafeModeBlockedError
from pfsense_mcp.rest_client import PfSenseAPIError
from pfsense_mcp.server import ReadOnlyModeError, create_mcp_server, create_toolkit, paginate
from pfsense_mcp.validation import ValidationError

SAMPLE_LOG = (
    "Dec 18 07:30:01 pfSense filterlog[12345]: "
    "5,,,1000000103,igb0,match,block,in,4,0x0,,54,12345,0,DF,6,tcp,60,"
    "203.0.113.50,198.51.100.10,54321,22,0,S,123456,,64240,,mss"
)

MUTATING_TOOLS = {
    "pfsense_create_firewall_rule",
    "pfsense_delete_firewall_rule",
    "pfsense_apply_firewall_changes",
}


def _settings(**overrides):
    values = {
        "host": "https://pfsense.local",
        "api_key": "test-key",
        "ssh_host": "192.168.1.1",
        "ssh_user": "admin",
        "ssh_password": "pw",
        "safe_mode": True,
    }
    values.update(overrides)
    return PfSenseSettings(_env_file=None, **values)


def _make_toolkit(settings):
    tk = create_toolkit(settings)
    tk.rest.get_system_status = AsyncMock(return_value={"hostname": "pfSense"})
    tk.rest.get_interfaces = AsyncMock(return_value=[{"name": "wan", "status": "up"}])
    tk.rest.get_firewall_rules = AsyncMock(
        return_value=[
            {"id": 0, "interface": ["wan"], "type": "pass", "source": "any", "destination": "any", "descr": ""}
        ]
    )
    tk.rest.get_firewall_rule = AsyncMock(
        return_value={"id": 3, "tracker": 1700, "interface": ["wan"], "type": "block", "descr": "Old"}
    )
    tk.rest.get_aliases = AsyncMock(return_value=[])
    tk.rest.get_dhcp_leases = AsyncMock(return_value=[{"ip": "203.0.113.50", "hostname": "odd-host"}])
    tk.rest.create_firewall_rule = AsyncMock(return_value={"id": 42})
    tk.rest.delete_firewall_rule = AsyncMock(return_value={"id": 3})
    tk.rest.apply_firewall_changes = AsyncMock(return_value={"applied": True})
    tk.rest.get_firewall_logs = AsyncMock(side_effect=PfSenseAPIError("REST log endpoint unavailable"))
    tk.ssh.get_firewall_logs = AsyncMock(return_value=[SAMPLE_LOG])
    tk.ssh.get_system_stats = AsyncMock(return_value={"uptime": "up", "pfctl_info": "ok"})
    return tk


@pytest.fixture
def toolkit():
    return _make_toolkit(_settings())


@pytest.fixture
def audit_records():
    logger = configure_audit_logger()
    records: list[dict] = []

    class Collector(logging.Handler):
        def emit(self, record):
            records.append(json.loads(record.getMessage()))

    handler = Collector()
    logger.addHandler(handler)
    yield records
    logging.getLogger(AUDIT_LOGGER_NAME).removeHandler(handler)


RULE_ARGS = {
    "interface": "wan",
    "rule_type": "block",
    "protocol": "tcp",
    "source": "203.0.113.50",
    "destination": "any",
    "dst_port": "22",
    "descr": "Block SSH scanner",
}


async def test_analyze_firewall_logs_uses_ssh_fallback_and_reports_rest_error(toolkit):
    result = await toolkit.analyze_firewall_logs(limit=50, block_threshold=1)
    assert result["source"] == "ssh"
    assert "unavailable" in result["errors"]["rest"]
    assert result["analysis"]["actions"]["block"] == 1
    top = result["analysis"]["top_blocked_sources"][0]
    assert top["ip"] == "203.0.113.50"
    assert top["hostname"] == "odd-host"


async def test_system_status_falls_back_to_ssh_and_reports_errors(toolkit):
    toolkit.rest.get_system_status = AsyncMock(side_effect=PfSenseAPIError("down"))
    result = await toolkit.system_status()
    assert result["errors"]["rest"] == "down"
    assert result["ssh_stats"]["uptime"] == "up"
    assert result["interfaces"] == [{"name": "wan", "status": "up"}]


async def test_create_firewall_rule_safe_mode_dry_run(toolkit, audit_records):
    result = await toolkit.create_firewall_rule(**RULE_ARGS)
    assert result["status"] == "dry_run"
    assert result["confirmation_token"]
    assert result["payload"]["rule"]["destination_port"] == "22"
    toolkit.rest.create_firewall_rule.assert_not_called()
    assert audit_records[-1]["status"] == "dry_run"


async def test_create_firewall_rule_with_token_executes(toolkit, audit_records):
    preview = await toolkit.create_firewall_rule(**RULE_ARGS)
    result = await toolkit.create_firewall_rule(**RULE_ARGS, confirmation_token=preview["confirmation_token"])
    assert result["status"] == "created"
    assert result["rule"]["id"] == 42
    sent = toolkit.rest.create_firewall_rule.call_args.args[0]
    assert sent["interface"] == ["wan"]
    assert sent["ipprotocol"] == "inet"
    assert audit_records[-1]["status"] == "executed"


async def test_create_firewall_rule_token_is_bound_to_payload(toolkit):
    preview = await toolkit.create_firewall_rule(**RULE_ARGS)
    changed = {**RULE_ARGS, "rule_type": "pass"}
    with pytest.raises(SafeModeBlockedError):
        await toolkit.create_firewall_rule(**changed, confirmation_token=preview["confirmation_token"])
    toolkit.rest.create_firewall_rule.assert_not_called()


async def test_create_firewall_rule_rejects_injection(toolkit):
    with pytest.raises(ValidationError):
        await toolkit.create_firewall_rule(**{**RULE_ARGS, "source": "0.0.0.0/0; reboot"})
    with pytest.raises(ValidationError):
        await toolkit.create_firewall_rule(**{**RULE_ARGS, "descr": "test\nrm -rf /"})
    with pytest.raises(ValidationError):
        await toolkit.create_firewall_rule(**{**RULE_ARGS, "protocol": "icmp"})


async def test_create_firewall_rule_supports_ipv6(toolkit):
    toolkit.guard.safe_mode = False
    await toolkit.create_firewall_rule(**{**RULE_ARGS, "source": "2001:db8::/32", "ip_protocol": "inet6"})
    sent = toolkit.rest.create_firewall_rule.call_args.args[0]
    assert sent["ipprotocol"] == "inet6"
    assert sent["source"] == "2001:db8::/32"


async def test_delete_preview_shows_rule_and_rejects_if_rule_changed(toolkit):
    preview = await toolkit.delete_firewall_rule(rule_id=3)
    assert preview["payload"]["rule"]["descr"] == "Old"

    toolkit.rest.get_firewall_rule = AsyncMock(
        return_value={"id": 3, "tracker": 1800, "interface": ["lan"], "type": "pass", "descr": "Other"}
    )
    with pytest.raises(SafeModeBlockedError, match="changed"):
        await toolkit.delete_firewall_rule(rule_id=3, confirmation_token=preview["confirmation_token"])
    toolkit.rest.delete_firewall_rule.assert_not_called()


async def test_delete_with_valid_token_deletes_and_applies(toolkit):
    preview = await toolkit.delete_firewall_rule(rule_id=3, apply=True)
    result = await toolkit.delete_firewall_rule(rule_id=3, apply=True, confirmation_token=preview["confirmation_token"])
    assert result["status"] == "deleted"
    toolkit.rest.delete_firewall_rule.assert_awaited_once_with(3)
    toolkit.rest.apply_firewall_changes.assert_awaited_once()


async def test_apply_requires_token_in_safe_mode(toolkit):
    preview = await toolkit.apply_firewall_changes()
    assert preview["status"] == "dry_run"
    toolkit.rest.apply_firewall_changes.assert_not_called()
    result = await toolkit.apply_firewall_changes(confirmation_token=preview["confirmation_token"])
    assert result["status"] == "applied"


async def test_read_only_mode_blocks_mutations():
    tk = _make_toolkit(_settings(read_only=True))
    with pytest.raises(ReadOnlyModeError):
        await tk.create_firewall_rule(**RULE_ARGS)
    with pytest.raises(ReadOnlyModeError):
        await tk.apply_firewall_changes()


async def test_audit_rules_returns_issues(toolkit):
    report = await toolkit.audit_rules()
    assert report["total_rules"] == 1
    assert report["issues"][0]["code"] == "WAN_ANY_ANY_PASS"


async def test_list_firewall_rules_is_paginated_and_compact(toolkit):
    toolkit.rest.get_firewall_rules = AsyncMock(
        return_value=[{"id": i, "interface": ["lan"], "type": "pass", "created_by": "x"} for i in range(5)]
    )
    page = await toolkit.list_firewall_rules(offset=2, limit=2)
    assert page["total"] == 5
    assert [r["id"] for r in page["items"]] == [2, 3]
    assert page["next_offset"] == 4
    assert "created_by" not in page["items"][0]


def test_paginate_clamps_limits():
    page = paginate(list(range(1000)), offset=-5, limit=10_000)
    assert page["offset"] == 0
    assert page["count"] == 500


async def test_server_registers_tools_with_annotations():
    server = create_mcp_server(_settings())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert MUTATING_TOOLS <= set(tools)
    assert tools["pfsense_list_firewall_rules"].annotations.read_only_hint is True
    assert tools["pfsense_delete_firewall_rule"].annotations.destructive_hint is True
    create_schema = tools["pfsense_create_firewall_rule"].input_schema
    assert "confirmation_token" in create_schema["properties"]
    assert "confirm" not in create_schema["properties"]


async def test_read_only_server_does_not_register_mutating_tools():
    server = create_mcp_server(_settings(read_only=True))
    names = {tool.name for tool in await server.list_tools()}
    assert "pfsense_system_status" in names
    assert not (MUTATING_TOOLS & names)


async def test_tool_errors_reach_the_client():
    server = create_mcp_server(_settings())
    with pytest.raises(Exception, match="Invalid source"):
        await server.call_tool(
            "pfsense_create_firewall_rule",
            {**RULE_ARGS, "source": "0.0.0.0/0; reboot"},
        )
