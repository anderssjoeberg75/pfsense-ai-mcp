import pytest

from pfsense_mcp.config import PfSenseSettings, SafeModeBlockedError, SafeModeGuard, load_settings


def test_settings_defaults(monkeypatch):
    monkeypatch.delenv("PFSENSE_HOST", raising=False)
    monkeypatch.delenv("PFSENSE_SAFE_MODE", raising=False)
    settings = PfSenseSettings(_env_file=None)
    assert settings.safe_mode is True
    assert settings.read_only is False
    assert settings.verify_ssl is False
    assert settings.ssh_port == 22
    assert settings.rest_configured is False
    assert settings.ssh_configured is False
    assert settings.wan_interface_set == {"wan"}


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("PFSENSE_HOST", "https://192.168.1.1")
    monkeypatch.setenv("PFSENSE_API_KEY", "test-key-123")
    monkeypatch.setenv("PFSENSE_SSH_HOST", "192.168.1.1")
    monkeypatch.setenv("PFSENSE_SSH_USER", "admin")
    monkeypatch.setenv("PFSENSE_SSH_PASSWORD", "secret")
    monkeypatch.setenv("PFSENSE_SAFE_MODE", "false")
    monkeypatch.setenv("PFSENSE_WAN_INTERFACES", "wan, opt1")

    settings = PfSenseSettings(_env_file=None)
    assert settings.base_url == "https://192.168.1.1"
    assert settings.rest_configured is True
    assert settings.ssh_configured is True
    assert settings.safe_mode is False
    assert settings.wan_interface_set == {"wan", "opt1"}


def test_secrets_are_not_leaked_in_repr():
    settings = PfSenseSettings(_env_file=None, api_key="super-secret", ssh_password="hunter2")
    text = repr(settings) + str(settings.model_dump())
    assert "super-secret" not in text
    assert "hunter2" not in text
    assert settings.api_key.get_secret_value() == "super-secret"


def test_ssh_host_falls_back_to_rest_host():
    settings = PfSenseSettings(_env_file=None, host="https://fw.example.lan:8443", ssh_password="pw")
    assert settings.effective_ssh_host == "fw.example.lan"
    assert settings.ssh_configured is True


def test_load_settings_uses_env_file_variable(tmp_path, monkeypatch):
    env_file = tmp_path / "custom.env"
    env_file.write_text("PFSENSE_HOST=10.0.0.1\nPFSENSE_API_KEY=abc\n", encoding="utf-8")
    monkeypatch.delenv("PFSENSE_HOST", raising=False)
    monkeypatch.delenv("PFSENSE_API_KEY", raising=False)
    monkeypatch.setenv("PFSENSE_ENV_FILE", str(env_file))
    settings = load_settings()
    assert settings.base_url == "https://10.0.0.1"
    assert settings.rest_configured is True


def test_safe_mode_guard_returns_preview_with_token():
    guard = SafeModeGuard(safe_mode=True)
    result = guard.check_mutation("create_firewall_rule", {"interface": "lan", "type": "block"})
    assert result["status"] == "dry_run"
    assert result["requires_confirmation"] is True
    assert result["payload"] == {"interface": "lan", "type": "block"}
    assert result["confirmation_token"]


def test_safe_mode_guard_approves_matching_token_once():
    guard = SafeModeGuard(safe_mode=True)
    payload = {"interface": "lan", "type": "block"}
    token = guard.check_mutation("create_firewall_rule", payload)["confirmation_token"]

    approved = guard.check_mutation("create_firewall_rule", payload, confirmation_token=token)
    assert approved["status"] == "approved"

    with pytest.raises(SafeModeBlockedError, match="already used"):
        guard.check_mutation("create_firewall_rule", payload, confirmation_token=token)


def test_safe_mode_guard_rejects_token_for_changed_payload():
    guard = SafeModeGuard(safe_mode=True)
    token = guard.check_mutation("create_firewall_rule", {"type": "block"})["confirmation_token"]
    with pytest.raises(SafeModeBlockedError, match="does not match"):
        guard.check_mutation("create_firewall_rule", {"type": "pass"}, confirmation_token=token)


def test_safe_mode_guard_rejects_made_up_token():
    guard = SafeModeGuard(safe_mode=True)
    with pytest.raises(SafeModeBlockedError):
        guard.check_mutation("apply_firewall_changes", {}, confirmation_token="guessed")


def test_safe_mode_guard_rejects_expired_token():
    guard = SafeModeGuard(safe_mode=True, ttl_seconds=0)
    token = guard.check_mutation("apply_firewall_changes", {})["confirmation_token"]
    with pytest.raises(SafeModeBlockedError, match="expired"):
        guard.check_mutation("apply_firewall_changes", {}, confirmation_token=token)


def test_safe_mode_guard_allows_when_safe_mode_disabled():
    guard = SafeModeGuard(safe_mode=False)
    result = guard.check_mutation("delete_firewall_rule", {"id": 5})
    assert result["status"] == "approved"
