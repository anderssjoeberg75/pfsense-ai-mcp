from unittest.mock import MagicMock, patch

import httpx
import paramiko
import pytest
import respx

from pfsense_mcp.config import PfSenseSettings
from pfsense_mcp.rest_client import PfSenseAPIError, PfSenseRestClient
from pfsense_mcp.ssh_client import PfSenseSSHClient, PfSenseSSHError, _FingerprintPolicy, host_key_fingerprint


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
    command = mock_ssh.exec_command.call_args.args[0]
    assert "tail -n 3 /var/log/filter.log" in command


async def test_ssh_get_active_states_filters_ip(ssh_settings):
    raw_states = (
        b"all tcp 192.168.1.10:54321 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED\n"
        b"all udp 192.168.1.20:5353 -> 224.0.0.251:5353 NO_TRAFFIC:SINGLE\n"
    )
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


def _mock_ssh(output: bytes, exit_code: int = 0) -> MagicMock:
    mock_stdout = MagicMock()
    mock_stdout.read.return_value = output
    mock_stdout.channel.recv_exit_status.return_value = exit_code
    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""
    mock_ssh = MagicMock()
    mock_ssh.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)
    mock_ssh.get_transport.return_value.is_active.return_value = True
    return mock_ssh


async def test_ssh_filter_ip_matches_exact_address_only(ssh_settings):
    raw = (
        b"all tcp 192.168.1.1:443 <- 10.0.0.5:5000 ESTABLISHED:ESTABLISHED\n"
        b"all tcp 192.168.1.10:54321 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED\n"
        b"all tcp 192.168.1.100:1234 -> 8.8.8.8:53 ESTABLISHED:ESTABLISHED\n"
        b"all udp fe80::1[546] -> ff02::1:2[547] NO_TRAFFIC:SINGLE\n"
    )
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=_mock_ssh(raw)):
        client = PfSenseSSHClient(ssh_settings)
        states = await client.get_active_states(filter_ip="192.168.1.1")
        ipv6_states = await client.get_active_states(filter_ip="fe80::1")
    assert len(states) == 1
    assert "192.168.1.1:443" in states[0]
    assert len(ipv6_states) == 1


async def test_ssh_filter_ip_rejects_invalid_ip(ssh_settings):
    client = PfSenseSSHClient(ssh_settings)
    with pytest.raises(ValueError):
        await client.get_active_states(filter_ip="1.2.3.4; reboot")


async def test_ssh_reuses_connection_and_combines_system_stats(ssh_settings):
    mock_ssh = _mock_ssh(b"10:00 up 3 days\n---PFCTL---\nStatus: Enabled\n")
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        client = PfSenseSSHClient(ssh_settings)
        stats = await client.get_system_stats()
        await client.get_system_stats()
    assert stats == {"uptime": "10:00 up 3 days", "pfctl_info": "Status: Enabled"}
    mock_ssh.connect.assert_called_once()
    assert mock_ssh.exec_command.call_count == 2


async def test_ssh_rejects_unknown_host_keys_by_default(ssh_settings):
    mock_ssh = _mock_ssh(b"")
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        await PfSenseSSHClient(ssh_settings).get_firewall_logs()
    policy = mock_ssh.set_missing_host_key_policy.call_args.args[0]
    assert isinstance(policy, paramiko.RejectPolicy)


async def test_ssh_uses_fingerprint_policy_when_configured(ssh_settings):
    settings = ssh_settings.model_copy(update={"ssh_host_key_fingerprint": "SHA256:abc"})
    mock_ssh = _mock_ssh(b"")
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        await PfSenseSSHClient(settings).get_firewall_logs()
    policy = mock_ssh.set_missing_host_key_policy.call_args.args[0]
    assert isinstance(policy, _FingerprintPolicy)


def test_fingerprint_policy_accepts_match_and_rejects_mismatch():
    key = MagicMock()
    key.asbytes.return_value = b"host-key-bytes"
    good = host_key_fingerprint(key)
    _FingerprintPolicy(good).missing_host_key(MagicMock(), "fw", key)
    with pytest.raises(PfSenseSSHError, match="does not match"):
        _FingerprintPolicy("SHA256:wrong").missing_host_key(MagicMock(), "fw", key)


async def test_ssh_connection_error_is_wrapped(ssh_settings):
    mock_ssh = MagicMock()
    mock_ssh.connect.side_effect = paramiko.SSHException("Server '192.168.1.1' not found in known_hosts")
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        with pytest.raises(PfSenseSSHError, match="PFSENSE_SSH_HOST_KEY_FINGERPRINT"):
            await PfSenseSSHClient(ssh_settings).get_firewall_logs()


@respx.mock
async def test_rest_error_with_list_payload_raises_api_error(rest_settings):
    respx.get("https://pfsense.local/api/v2/firewall/aliases").mock(return_value=httpx.Response(500, json=["oops"]))
    with pytest.raises(PfSenseAPIError, match="500"):
        await PfSenseRestClient(rest_settings).get_aliases()


@respx.mock
async def test_rest_transport_error_is_wrapped(rest_settings):
    respx.get("https://pfsense.local/api/v2/status/system").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(PfSenseAPIError, match="ConnectError"):
        await PfSenseRestClient(rest_settings).get_system_status()


@respx.mock
async def test_rest_reuses_client_and_filters_string_interfaces(rest_settings):
    respx.get("https://pfsense.local/api/v2/firewall/rules").mock(
        return_value=httpx.Response(
            200, json={"data": [{"id": 0, "interface": "wan,opt1"}, {"id": 1, "interface": "lan"}]}
        )
    )
    client = PfSenseRestClient(rest_settings)
    first_http_client = client._get_client()
    rules = await client.get_firewall_rules(interface="opt1")
    assert [r["id"] for r in rules] == [0]
    assert client._get_client() is first_http_client
    await client.aclose()


def test_rest_uses_ca_cert_for_verification(tmp_path, rest_settings):
    import ssl

    settings = rest_settings.model_copy(update={"ca_cert_path": "/nonexistent/ca.pem"})
    with pytest.raises((FileNotFoundError, ssl.SSLError, OSError)):
        PfSenseRestClient(settings)._build_verify()
    assert PfSenseRestClient(rest_settings)._build_verify() is False
