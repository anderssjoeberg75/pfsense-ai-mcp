"""Security regression tests for #38, #48, and #49 in pfsense-ai-mcp:
- #48: Thread-safe, memory-bounded SafeModeGuard confirmation tokens with constant-time
  fingerprint comparison.
- #38 / #49: Redacting configured secrets and URL credentials from REST/SSH error messages,
  truncating oversized error details, and explicitly disabling HTTP redirects on REST calls.
"""

from __future__ import annotations

import threading
from unittest.mock import MagicMock, patch

import httpx
import paramiko
import pytest
import respx

from pfsense_mcp.config import PfSenseSettings, SafeModeBlockedError, SafeModeGuard
from pfsense_mcp.rest_client import PfSenseAPIError, PfSenseRestClient
from pfsense_mcp.ssh_client import PfSenseSSHClient, PfSenseSSHError


def test_safe_mode_guard_caps_pending_tokens_issue_48():
    """#48: Unconsumed previews must not grow SafeModeGuard._pending without bound."""
    guard = SafeModeGuard(safe_mode=True, ttl_seconds=300, max_pending=3)
    tokens = [guard.check_mutation("apply_firewall_changes", {"i": i})["confirmation_token"] for i in range(5)]
    assert len(guard._pending) == 3
    # Oldest tokens (0, 1) were evicted; newest tokens (2, 3, 4) remain valid.
    with pytest.raises(SafeModeBlockedError):
        guard.check_mutation("apply_firewall_changes", {"i": 0}, confirmation_token=tokens[0])
    assert (
        guard.check_mutation("apply_firewall_changes", {"i": 4}, confirmation_token=tokens[4])["status"] == "approved"
    )


def test_safe_mode_guard_is_thread_safe_during_concurrent_purge_and_consume_issue_48():
    """#48: Concurrent check_mutation calls must serialize access to _pending so a single-use
    token is only approved once and concurrent iteration never raises RuntimeError."""
    guard = SafeModeGuard(safe_mode=True, ttl_seconds=60)
    payload = {"interface": "wan", "type": "block"}
    token = guard.check_mutation("create_firewall_rule", payload)["confirmation_token"]

    # Deterministic race: pause Thread 1 inside _purge_expired while Thread 2 consumes.
    t1_inside = threading.Event()
    t2_done = threading.Event()
    orig_purge = guard._purge_expired

    def racing_purge(now: float) -> None:
        if not t1_inside.is_set():
            t1_inside.set()
            t2_done.wait(timeout=0.15)
        orig_purge(now)

    guard._purge_expired = racing_purge  # type: ignore[method-assign]

    outcomes: list[str] = []

    def worker1() -> None:
        try:
            res = guard.check_mutation("create_firewall_rule", payload, confirmation_token=token)
            outcomes.append(res["status"])
        except SafeModeBlockedError:
            outcomes.append("blocked")

    def worker2() -> None:
        assert t1_inside.wait(timeout=2.0)
        try:
            res = guard.check_mutation("create_firewall_rule", payload, confirmation_token=token)
            outcomes.append(res["status"])
        except SafeModeBlockedError:
            outcomes.append("blocked")
        finally:
            t2_done.set()

    t1 = threading.Thread(target=worker1)
    t2 = threading.Thread(target=worker2)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert outcomes.count("approved") == 1
    assert outcomes.count("blocked") == 1
    assert hasattr(guard, "_lock")


@respx.mock
async def test_rest_errors_redact_secrets_and_truncate_large_bodies_issue_38_49():
    """#38/#49: Secrets echoed by upstream errors or huge HTML pages must not leak into PfSenseAPIError."""
    settings = PfSenseSettings(
        _env_file=None,
        host="https://pfsense.local",
        api_key="top-secret-api-key-999",
        password="top-secret-password-888",
        verify_ssl=False,
    )
    huge_body = "Failed auth for top-secret-api-key-999 and top-secret-password-888 " + ("X" * 2000)
    respx.get("https://pfsense.local/api/v2/status/system").mock(return_value=httpx.Response(500, text=huge_body))

    client = PfSenseRestClient(settings)
    with pytest.raises(PfSenseAPIError) as exc_info:
        await client.get_system_status()

    msg = str(exc_info.value)
    assert "top-secret-api-key-999" not in msg
    assert "top-secret-password-888" not in msg
    assert "***redacted***" in msg
    assert len(msg) <= 500


@respx.mock
async def test_rest_transport_error_redacts_embedded_url_credentials_and_disables_redirects_issue_38_49():
    """#38/#49: Transport errors redact credentials and REST client disables redirect following."""
    settings = PfSenseSettings(
        _env_file=None,
        host="https://pfsense.local",
        api_key="key-xyz-12345",
        verify_ssl=False,
    )
    respx.get("https://pfsense.local/api/v2/status/system").mock(
        side_effect=httpx.ConnectError("connect failed to https://admin:s3cr3tPass@pfsense.local with key-xyz-12345")
    )

    client = PfSenseRestClient(settings)
    assert client._get_client().follow_redirects is False

    with pytest.raises(PfSenseAPIError) as exc_info:
        await client.get_system_status()

    msg = str(exc_info.value)
    assert "s3cr3tPass" not in msg
    assert "key-xyz-12345" not in msg
    assert "***redacted***" in msg


async def test_ssh_errors_redact_password_and_truncate_stderr_issue_38_49():
    """#38/#49: SSH exceptions and stderr output never echo ssh_password or unbounded dumps."""
    settings = PfSenseSettings(
        _env_file=None,
        ssh_host="192.168.1.1",
        ssh_user="admin",
        ssh_password="ssh-super-secret-password",
    )
    mock_ssh = MagicMock()
    mock_ssh.connect.side_effect = paramiko.SSHException(
        "Auth failed with password ssh-super-secret-password " + ("E" * 1000)
    )
    with patch("pfsense_mcp.ssh_client.paramiko.SSHClient", return_value=mock_ssh):
        with pytest.raises(PfSenseSSHError) as exc_info:
            await PfSenseSSHClient(settings).get_firewall_logs()

    msg = str(exc_info.value)
    assert "ssh-super-secret-password" not in msg
    assert "***redacted***" in msg
    assert len(msg) <= 550
