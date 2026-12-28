"""SSH fallback client for pfSense logs, pfctl states, and system diagnostics.

Only a fixed allowlist of read-only commands can be executed. No caller-supplied text is
ever interpolated into a shell command (only validated integers), which rules out shell
injection.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import os
import re
import threading
from typing import Any

import paramiko

from pfsense_mcp.config import PfSenseSettings, sanitize_error_text
from pfsense_mcp.validation import validate_ip


class PfSenseSSHError(Exception):
    """Raised when SSH is not configured, the host key is untrusted, or a command fails."""


# Fixed read-only commands. Values are format strings that only take validated integers.
_ALLOWED_COMMANDS: dict[str, str] = {
    "firewall_log": "if [ -f /var/log/filter.log ]; then tail -n {limit:d} /var/log/filter.log; fi",
    "states": "pfctl -ss",
    "system_stats": "uptime; echo '---PFCTL---'; pfctl -si",
}

_IP_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]+")


def host_key_fingerprint(key: paramiko.PKey) -> str:
    """Return an OpenSSH-style SHA256 fingerprint, e.g. 'SHA256:abc...'."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class _FingerprintPolicy(paramiko.MissingHostKeyPolicy):
    """Accept an unknown host key only if it matches the configured SHA256 fingerprint."""

    def __init__(self, expected: str) -> None:
        self.expected = expected.strip()
        if not self.expected.startswith("SHA256:"):
            self.expected = "SHA256:" + self.expected
        self.expected = self.expected.rstrip("=")

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        actual = host_key_fingerprint(key)
        if actual != self.expected:
            raise PfSenseSSHError(
                f"SSH host key for {hostname} does not match PFSENSE_SSH_HOST_KEY_FINGERPRINT "
                f"(got {actual}). Refusing to connect."
            )


def _state_matches_ip(line: str, target: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if a pfctl state line contains exactly this IP (not just a prefix of it)."""
    for token in line.replace("(", " ").replace(")", " ").replace("[", " ").replace("]", " ").split():
        candidates = [token]
        # pfctl prints IPv4 as 1.2.3.4:443 and IPv6 as fe80::1[443].
        if token.count(":") == 1 and "." in token:
            candidates.append(token.rsplit(":", 1)[0])
        for candidate in candidates:
            if not _IP_TOKEN_RE.fullmatch(candidate):
                continue
            try:
                if ipaddress.ip_address(candidate) == target:
                    return True
            except ValueError:
                continue
    return False


class PfSenseSSHClient:
    """Async-friendly SSH client wrapping Paramiko, with a reused, host-key-verified connection."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings
        self._client: paramiko.SSHClient | None = None
        self._lock = threading.Lock()

    def _configure_host_keys(self, client: paramiko.SSHClient) -> None:
        if self.settings.ssh_known_hosts_path:
            path = os.path.expanduser(self.settings.ssh_known_hosts_path)
            client.load_host_keys(path)
        else:
            try:
                client.load_system_host_keys()
            except OSError:
                pass

        if self.settings.ssh_host_key_fingerprint:
            client.set_missing_host_key_policy(_FingerprintPolicy(self.settings.ssh_host_key_fingerprint))
        elif self.settings.ssh_insecure_accept_unknown_host_key:
            client.set_missing_host_key_policy(paramiko.WarningPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())

    def _connect(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        self._configure_host_keys(client)
        connect_kwargs: dict[str, Any] = {
            "hostname": self.settings.effective_ssh_host,
            "port": self.settings.ssh_port,
            "username": self.settings.ssh_user,
            "timeout": self.settings.timeout,
        }
        if self.settings.ssh_key_path:
            connect_kwargs["key_filename"] = os.path.expanduser(self.settings.ssh_key_path)
        elif self.settings.ssh_password.get_secret_value():
            connect_kwargs["password"] = self.settings.ssh_password.get_secret_value()
        try:
            client.connect(**connect_kwargs)
        except PfSenseSSHError:
            client.close()
            raise
        except paramiko.SSHException as exc:
            client.close()
            hint = ""
            if "not found in known_hosts" in str(exc):
                hint = " Add the firewall to known_hosts (ssh-keyscan) or set PFSENSE_SSH_HOST_KEY_FINGERPRINT."
            safe_exc = sanitize_error_text(str(exc), self.settings)
            raise PfSenseSSHError(f"SSH connection failed: {safe_exc}.{hint}") from exc
        except OSError as exc:
            client.close()
            safe_exc = sanitize_error_text(str(exc), self.settings)
            raise PfSenseSSHError(f"SSH connection failed: {safe_exc}") from exc
        return client

    def _is_alive(self, client: paramiko.SSHClient) -> bool:
        transport = client.get_transport()
        return bool(transport is not None and transport.is_active())

    def _exec_sync(self, command: str) -> str:
        if not self.settings.ssh_configured:
            raise PfSenseSSHError(
                "pfSense SSH is not configured. Set PFSENSE_SSH_HOST (or PFSENSE_HOST), "
                "PFSENSE_SSH_USER, and PFSENSE_SSH_KEY_PATH or PFSENSE_SSH_PASSWORD."
            )

        with self._lock:
            if self._client is None or not self._is_alive(self._client):
                if self._client is not None:
                    self._client.close()
                self._client = self._connect()
            client = self._client
            try:
                _, stdout, stderr = client.exec_command(command, timeout=self.settings.timeout)
                exit_code = stdout.channel.recv_exit_status()
                out = stdout.read().decode("utf-8", errors="replace")
                err = stderr.read().decode("utf-8", errors="replace")
            except (paramiko.SSHException, OSError) as exc:
                client.close()
                self._client = None
                safe_exc = sanitize_error_text(str(exc), self.settings)
                raise PfSenseSSHError(f"SSH command failed: {safe_exc}") from exc

        if exit_code != 0 and not out.strip():
            safe_err = sanitize_error_text(err, self.settings)
            raise PfSenseSSHError(f"SSH command failed ({exit_code}): {safe_err}")
        return out

    async def _run(self, name: str, **params: int) -> str:
        template = _ALLOWED_COMMANDS[name]
        for key, value in params.items():
            if isinstance(value, bool) or not isinstance(value, int):
                raise PfSenseSSHError(f"Invalid parameter {key} for SSH command {name}.")
        return await asyncio.to_thread(self._exec_sync, template.format(**params))

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                self._client.close()
                self._client = None

    async def get_firewall_logs(self, limit: int = 100) -> list[str]:
        safe_limit = max(1, min(int(limit), 2000))
        output = await self._run("firewall_log", limit=safe_limit)
        return [line for line in output.splitlines() if line.strip()]

    async def get_active_states(self, filter_ip: str | None = None, limit: int = 100) -> list[str]:
        safe_limit = max(1, min(int(limit), 1000))
        target = ipaddress.ip_address(validate_ip(filter_ip)) if filter_ip else None
        output = await self._run("states")
        lines = [line for line in output.splitlines() if line.strip()]
        if target is not None:
            lines = [line for line in lines if _state_matches_ip(line, target)]
        return lines[:safe_limit]

    async def get_system_stats(self) -> dict[str, str]:
        output = await self._run("system_stats")
        uptime_info, _, pfctl_info = output.partition("---PFCTL---")
        return {
            "uptime": uptime_info.strip(),
            "pfctl_info": pfctl_info.strip(),
        }
