import pytest
from pfsense_mcp.config import PfSenseSettings, SafeModeGuard, SafeModeBlockedError


def test_settings_defaults(monkeypatch):
    monkeypatch.delenv("PFSENSE_HOST", raising=False)
    monkeypatch.delenv("PFSENSE_SAFE_MODE", raising=False)
    settings = PfSenseSettings(_env_file=None)
    assert settings.safe_mode is True
    assert settings.verify_ssl is False
    assert settings.ssh_port == 22
    assert settings.rest_configured is False
    assert settings.ssh_configured is False


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("PFSENSE_HOST", "https://192.168.1.1")
    monkeypatch.setenv("PFSENSE_API_KEY", "test-key-123")
    monkeypatch.setenv("PFSENSE_SSH_HOST", "192.168.1.1")
    monkeypatch.setenv("PFSENSE_SSH_USER", "admin")
    monkeypatch.setenv("PFSENSE_SSH_PASSWORD", "secret")
    monkeypatch.setenv("PFSENSE_SAFE_MODE", "false")

    settings = PfSenseSettings(_env_file=None)
    assert settings.base_url == "https://192.168.1.1"
    assert settings.rest_configured is True
    assert settings.ssh_configured is True
    assert settings.safe_mode is False


def test_safe_mode_guard_blocks_unconfirmed_mutation():
    guard = SafeModeGuard(safe_mode=True)
    result = guard.check_mutation(
        action="create_firewall_rule",
        payload={"interface": "lan", "type": "block"},
        confirm=False,
    )
    assert result["status"] == "dry_run"
    assert result["requires_confirmation"] is True
    assert result["action"] == "create_firewall_rule"
    assert result["payload"] == {"interface": "lan", "type": "block"}


def test_safe_mode_guard_allows_confirmed_mutation():
    guard = SafeModeGuard(safe_mode=True)
    result = guard.check_mutation(
        action="create_firewall_rule",
        payload={"interface": "lan", "type": "block"},
        confirm=True,
    )
    assert result["status"] == "approved"
    assert result["requires_confirmation"] is False


def test_safe_mode_guard_allows_when_safe_mode_disabled():
    guard = SafeModeGuard(safe_mode=False)
    result = guard.check_mutation(
        action="delete_firewall_rule",
        payload={"id": 5},
        confirm=False,
    )
    assert result["status"] == "approved"
