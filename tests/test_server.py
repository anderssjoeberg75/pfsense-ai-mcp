from unittest.mock import AsyncMock
import pytest

from pfsense_mcp.config import PfSenseSettings
from pfsense_mcp.server import create_toolkit, create_mcp_server


SAMPLE_LOG = (
    "Dec 18 07:30:01 pfSense filterlog[12345]: "
    "5,,,1000000103,igb0,match,block,in,4,0x0,,54,12345,0,DF,6,tcp,60,"
    "203.0.113.50,198.51.100.10,54321,22,0,S,123456,,64240,,mss"
)


@pytest.fixture
def toolkit():
    settings = PfSenseSettings(
        _env_file=None,
        host="https://pfsense.local",
        api_key="test-key",
        ssh_host="192.168.1.1",
        ssh_user="admin",
        ssh_password="pw",
        safe_mode=True,
    )
    tk = create_toolkit(settings)
    tk.rest.get_system_status = AsyncMock(return_value={"hostname": "pfSense"})
    tk.rest.get_interfaces = AsyncMock(return_value=[{"name": "wan", "status": "up"}])
    tk.rest.get_firewall_rules = AsyncMock(
        return_value=[
            {"id": 0, "interface": ["wan"], "type": "pass", "source": "any", "destination": "any", "descr": ""}
        ]
    )
    tk.rest.create_firewall_rule = AsyncMock(return_value={"id": 42})
    tk.rest.apply_firewall_changes = AsyncMock(return_value={"applied": True})
    tk.rest.get_firewall_logs = AsyncMock(side_effect=Exception("REST log endpoint unavailable"))
    tk.ssh.get_firewall_logs = AsyncMock(return_value=[SAMPLE_LOG])
    return tk


async def test_analyze_firewall_logs_uses_ssh_fallback(toolkit):
    result = await toolkit.analyze_firewall_logs(limit=50)
    assert result["source"] == "ssh"
    assert result["analysis"]["actions"]["block"] == 1
    assert result["analysis"]["top_blocked_sources"][0]["ip"] == "203.0.113.50"


async def test_create_firewall_rule_safe_mode_dry_run(toolkit):
    result = await toolkit.create_firewall_rule(
        interface="wan",
        rule_type="block",
        protocol="tcp",
        source="203.0.113.50",
        destination="any",
        dst_port="22",
        descr="Block SSH scanner",
        confirm=False,
    )
    assert result["status"] == "dry_run"
    assert result["requires_confirmation"] is True
    toolkit.rest.create_firewall_rule.assert_not_called()


async def test_create_firewall_rule_confirmed_executes(toolkit):
    result = await toolkit.create_firewall_rule(
        interface="wan",
        rule_type="block",
        protocol="tcp",
        source="203.0.113.50",
        destination="any",
        dst_port="22",
        descr="Block SSH scanner",
        confirm=True,
    )
    assert result["status"] == "created"
    assert result["rule"]["id"] == 42
    toolkit.rest.create_firewall_rule.assert_called_once()


async def test_audit_rules_returns_issues(toolkit):
    report = await toolkit.audit_rules()
    assert report["total_rules"] == 1
    assert report["issues"][0]["code"] == "WAN_ANY_ANY_PASS"


def test_create_mcp_server_registers_tools():
    settings = PfSenseSettings(_env_file=None, safe_mode=True)
    server = create_mcp_server(settings)
    assert server.name == "pfsense-ai"
