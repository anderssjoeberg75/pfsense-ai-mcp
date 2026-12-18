from unittest.mock import MagicMock, patch
import httpx
import pytest
import respx

from pfsense_mcp.config import PfSenseSettings
from pfsense_mcp.rest_client import PfSenseRestClient, PfSenseAPIError
from pfsense_mcp.ssh_client import PfSenseSSHClient, PfSenseSSHError


@pytest.fixture
def rest_settings():
    return PfSenseSettings(
        _env_file=None,
        host="https://pfsense.local",
        api_key="secret-api-key",
        verify_ssl=False,
    )


@pytest.fixture
def ssh_settings():
    return PfSenseSettings(
        _env_file=None,
        ssh_host="192.168.1.1",
        ssh_port=22,
        ssh_user="admin",
        ssh_password="ssh-password",
    )


@respx.mock
async def test_rest_get_system_status(rest_settings):
    route = respx.get("https://pfsense.local/api/v2/status/system").mock(
        return_value=httpx.Response(
            200,
            json={"code": 200, "status": "ok", "data": {"hostname": "pfSense", "uptime": "3 days"}},
        )
    )
    client = PfSenseRestClient(rest_settings)
    data = await client.get_system_status()
    assert route.called
    assert route.calls[0].request.headers["X-API-Key"] == "secret-api-key"
    assert data["hostname"] == "pfSense"


@respx.mock
async def test_rest_get_firewall_rules_filters_by_interface(rest_settings):
    respx.get("https://pfsense.local/api/v2/firewall/rules").mock(
        return_value=httpx.Response(
            200,
            json={
                "code": 200,
                "status": "ok",
                "data": [
                    {"id": 0, "interface": ["wan"], "type": "block", "descr": "Block bad"},
                    {"id": 1, "interface": ["lan"], "type": "pass", "descr": "Allow LAN"},
                ],
            },
        )
    )
    client = PfSenseRestClient(rest_settings)
    lan_rules = await client.get_firewall_rules(interface="lan")
    assert len(lan_rules) == 1
    assert lan_rules[0]["descr"] == "Allow LAN"


@respx.mock
async def test_rest_api_error_raises(rest_settings):
    respx.get("https://pfsense.local/api/v2/status/system").mock(
        return_value=httpx.Response(401, json={"code": 401, "status": "unauthorized", "message": "Invalid API key"})
    )
    client = PfSenseRestClient(rest_settings)
    with pytest.raises(PfSenseAPIError, match="401"):
        await client.get_system_status()


@respx.mock
async def test_rest_create_and_apply_firewall_rule(rest_settings):
    create_route = respx.post("https://pfsense.local/api/v2/firewall/rule").mock(
        return_value=httpx.Response(200, json={"code": 200, "status": "ok", "data": {"id": 10}})
    )
    apply_route = respx.post("https://pfsense.local/api/v2/firewall/apply").mock(
        return_value=httpx.Response(200, json={"code": 200, "status": "ok", "data": {"applied": True}})
    )
    client = PfSenseRestClient(rest_settings)
    created = await client.create_firewall_rule({"interface": ["lan"], "type": "block", "protocol": "tcp"})
    applied = await client.apply_firewall_changes()
    assert create_route.called
    assert apply_route.called
    assert created["id"] == 10
    assert applied["applied"] is True


async def test_ssh_get_firewall_logs(ssh_settings):
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = b"line1\nline2\nline3\n"
    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 0

    mock_ssh = MagicMock()
    mock_ssh.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)

    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        client = PfSenseSSHClient(ssh_settings)
        logs = await client.get_firewall_logs(limit=3)

    assert logs == ["line1", "line2", "line3"]
    mock_ssh.connect.assert_called_once()
    mock_ssh.close.assert_called_once()


async def test_ssh_get_active_states_filters_ip(ssh_settings):
    raw_states = (
        "all tcp 192.168.1.10:54321 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED\n"
        "all udp 192.168.1.20:5353 -> 224.0.0.251:5353 NO_TRAFFIC:SINGLE\n"
    ).encode()
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = raw_states
    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 0

    mock_ssh = MagicMock()
    mock_ssh.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)

    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        client = PfSenseSSHClient(ssh_settings)
        states = await client.get_active_states(filter_ip="192.168.1.10", limit=50)

    assert len(states) == 1
    assert "192.168.1.10:54321" in states[0]


async def test_ssh_raises_when_not_configured():
    unconfigured = PfSenseSettings(_env_file=None)
    client = PfSenseSSHClient(unconfigured)
    with pytest.raises(PfSenseSSHError, match="not configured"):
        await client.get_firewall_logs()
