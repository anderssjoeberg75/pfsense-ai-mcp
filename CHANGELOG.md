# Changelog

## 0.2.0

### Security
- Safe mode now uses single-use, payload-bound confirmation tokens with a TTL in place of
  the `confirm=True` flag. **Breaking:** tools take `confirmation_token` and no longer take `confirm`.
- Deleting a rule previews its current content and refuses a token if the rule at that ID changed.
- New read-only mode (`PFSENSE_READ_ONLY`), in which mutating tools are not registered.
- MCP tool annotations (`readOnlyHint`, `destructiveHint`).
- Strict validation of all rule inputs (interface, type, protocol, addresses, ports, description) (#5).
- SSH runs only a fixed allowlist of commands with no caller text interpolated (#3).
- SSH host keys are verified (`known_hosts` or `PFSENSE_SSH_HOST_KEY_FINGERPRINT`); unknown keys are rejected.
- TLS verification against a custom CA (`PFSENSE_CA_CERT_PATH`), plus a startup warning when verification is off.
- Secrets are stored as `SecretStr`.
- Audit log of every change attempt (stderr and optional `PFSENSE_AUDIT_LOG_PATH`).
- Documented the stdio-only transport and access model (#4).

### Fixed
- REST error handling crashed when the API returned a list payload.
- `filter_ip` matched IP prefixes (`10.0.0.1` matched `10.0.0.10`); it now matches exact addresses (IPv4 and IPv6).
- The `mcp` dependency is now `>=2.0` (the code uses the 2.x `MCPServer` API).
- IPv6 and dual-stack rules can now be created (`ip_protocol`).
- Error messages (validation, API, SSH) now reach the AI client instead of being hidden.
- REST and SSH failures are reported in `errors` instead of being silently swallowed.

### Added
- Port-scan and host-sweep detection, configurable thresholds, log time window and DHCP hostname enrichment.
- New audit checks: exposed WAN services, WAN rules passing any protocol, unreachable (shadowed) rules, unknown aliases, configurable WAN interfaces (`PFSENSE_WAN_INTERFACES`).
- Pagination and a compact rule format for the list tools.
- Reused HTTP and SSH connections, parallel REST calls, a single SSH round-trip for system stats.
- `PFSENSE_ENV_FILE`; the SSH host defaults to the REST host.
- CI (ruff, mypy, pytest on Python 3.11–3.13), `uv.lock`, an English README and an MCP client config example.
