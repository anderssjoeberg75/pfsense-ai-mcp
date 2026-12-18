"""SSH fallback client for pfSense logs, pfctl states, and system diagnostics."""

from __future__ import annotations

import asyncio
from typing import Any
import paramiko

from pfsense_mcp.config import PfSenseSettings


class PfSenseSSHError(Exception):
    """Raised when SSH is not configured or a remote command fails."""


class PfSenseSSHClient:
    """Async-friendly SSH client wrapping Paramiko for pfSense diagnostics."""

    def __init__(self, settings: PfSenseSettings) -> None:
        self.settings = settings

    def _exec_sync(self, command: str) -> str:
        if not self.settings.ssh_configured:
            raise PfSenseSSHError(
                "pfSense SSH is not configured. Set PFSENSE_SSH_HOST, PFSENSE_SSH_USER, "
                "and PFSENSE_SSH_KEY_PATH or PFSENSE_SSH_PASSWORD."
            )

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs: dict[str, Any] = {
            "hostname": self.settings.ssh_host.strip(),
            "port": self.settings.ssh_port,
            "username": self.settings.ssh_user,
            "timeout": self.settings.timeout,
        }
        if self.settings.ssh_key_path:
            connect_kwargs["key_filename"] = self.settings.ssh_key_path
        elif self.settings.ssh_password:
            connect_kwargs["password"] = self.settings.ssh_password

        try:
            client.connect(**connect_kwargs)
            _, stdout, stderr = client.exec_command(command)
            exit_code = stdout.channel.recv_exit_status()
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            if exit_code != 0 and not out.strip():
                raise PfSenseSSHError(f"SSH command failed ({exit_code}): {err.strip()}")
            return out
        finally:
            client.close()

    async def run_command(self, command: str) -> str:
        return await asyncio.to_thread(self._exec_sync, command)

    async def get_firewall_logs(self, limit: int = 100) -> list[str]:
        safe_limit = max(1, min(int(limit), 2000))
        cmd = (
            f"if [ -f /var/log/filter.log ]; then "
            f"tail -n {safe_limit} /var/log/filter.log; "
            f"fi"
        )
        output = await self.run_command(cmd)
        return [line for line in output.splitlines() if line.strip()]

    async def get_active_states(
        self, filter_ip: str | None = None, limit: int = 100
    ) -> list[str]:
        safe_limit = max(1, min(int(limit), 1000))
        output = await self.run_command("pfctl -ss")
        lines = [line for line in output.splitlines() if line.strip()]
        if filter_ip:
            lines = [line for line in lines if filter_ip in line]
        return lines[:safe_limit]

    async def get_system_stats(self) -> dict[str, str]:
        pfctl_info = await self.run_command("pfctl -si")
        uptime_info = await self.run_command("uptime")
        return {
            "uptime": uptime_info.strip(),
            "pfctl_info": pfctl_info.strip(),
        }
