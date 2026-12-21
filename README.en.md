# pfSense AI MCP Server

*[Svensk version](README.md)*

An MCP (Model Context Protocol) server that connects AI assistants (Antigravity, Claude Desktop, Cursor, …) to your **pfSense** firewall for traffic analysis, security auditing and safe configuration.

## Features

- **REST API v2 (`pfSense-pkg-RESTAPI`) + SSH fallback**: reads system status, interfaces, firewall rules, aliases and DHCP leases over the REST API, and falls back to SSH (`filter.log`, `pfctl -ss`, `pfctl -si`) for logs and live connections. Connections are reused between calls.
- **Traffic & log analysis**: parses `filterlog` lines (BSD and RFC 5424 timestamps) and summarises blocked source IPs, most targeted ports, protocols and the time window. Detects **port scans** (one source hitting many ports) and **host sweeps** (one source hitting many hosts) with configurable thresholds, and maps IPs to DHCP hostnames.
- **Rule audit**: flags `any -> any` on WAN, services exposed to the whole internet, WAN rules without a protocol restriction, rules that can never match (shadowed by an earlier rule), references to aliases that don't exist, unlogged WAN blocks, disabled rules and rules without a description.
- **Safe mode** and **read-only mode**, strict input validation and an audit log (see [Security](#security)).

## Tools

| Tool | Description |
|---|---|
| `pfsense_system_status` | System health, interfaces and `pfctl` statistics |
| `pfsense_list_firewall_rules` | List rules (paginated, compact, filter by interface) |
| `pfsense_list_aliases` | List aliases (paginated) |
| `pfsense_list_dhcp_leases` | List DHCP leases (paginated) |
| `pfsense_analyze_firewall_logs` | Analyse recent firewall logs (REST or SSH) |
| `pfsense_active_connections` | Live states (`pfctl -ss` over SSH), filter by exact IP |
| `pfsense_audit_rules` | Audit rules for security risks |
| `pfsense_create_firewall_rule` | Create a rule (IPv4/IPv6); needs confirmation in safe mode |
| `pfsense_delete_firewall_rule` | Delete a rule by ID; needs confirmation in safe mode |
| `pfsense_apply_firewall_changes` | Apply pending changes; needs confirmation in safe mode |

Tools carry MCP annotations (`readOnlyHint` / `destructiveHint`) so the client can ask for your approval before a change runs. With `PFSENSE_READ_ONLY=true` the last three tools are not registered at all.

## Setup

1. Install **`pfSense-pkg-RESTAPI`** on pfSense and create an API key under **System → REST API → Keys**. Prefer a **dedicated least-privilege user**.
2. Enable **SSH** (**System → Advanced → Admin Access**, key-based auth recommended).
3. Trust the firewall's SSH host key by adding it to `known_hosts` (`ssh-keyscan 192.168.1.1 >> ~/.ssh/known_hosts`), or set `PFSENSE_SSH_HOST_KEY_FINGERPRINT` (`ssh-keyscan 192.168.1.1 2>/dev/null | ssh-keygen -lf -`). Unknown host keys are rejected.
4. Copy `.env.example` to `.env` and fill it in. Every setting is documented there. If your MCP client starts the server from another directory, set `PFSENSE_ENV_FILE` to the absolute path.
5. Add the server to your MCP client:

```json
{
  "mcpServers": {
    "pfsense": {
      "command": "uv",
      "args": ["--directory", "/path/to/pfsense-ai-mcp", "run", "pfsense-mcp"],
      "env": { "PFSENSE_ENV_FILE": "/path/to/pfsense-ai-mcp/.env" }
    }
  }
}
```

## Development

```bash
uv sync
```

```bash
uv run pytest -v
```

```bash
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy
```

## Security

- **Transport**: the server runs over **stdio** and is started locally by your MCP client. It listens on no network interface, so there is no endpoint to authenticate. Access is controlled by who can start the process and read `.env`. Do not expose it over an HTTP transport without authentication in front of it.
- **Safe mode (`PFSENSE_SAFE_MODE=true`, default)**: every change first returns a preview and a **single-use token** bound to that exact payload, valid for `PFSENSE_CONFIRMATION_TTL_SECONDS`. To execute, repeat the call with `confirmation_token`. The token is refused if the payload, or the rule being deleted, changed. Delete previews show the rule's current content, because rule IDs are positions that shift when rules change.
  - The token proves that the preview was produced, but an AI agent can pass it back on its own. The real human approval is your MCP client's tool approval. Have the client ask before `destructive` tools run, or use read-only mode.
- **Read-only mode (`PFSENSE_READ_ONLY=true`)**: tools that change the firewall are not registered.
- **Input validation**: interface, rule type, protocol, addresses (IP/CIDR, alias, interface network), ports, description and IP filters are strictly validated before anything is sent to pfSense.
- **SSH**: only a fixed allowlist of read-only commands can run, and no free text is ever put into a shell command. The host key is verified against `known_hosts` or a fingerprint.
- **TLS**: set `PFSENSE_CA_CERT_PATH` to verify the firewall's certificate. The server warns at startup if verification is off.
- **Audit log**: every change attempt (dry run, executed, rejected, failed) is logged as JSON to stderr and optionally to `PFSENSE_AUDIT_LOG_PATH`.
- **Secrets** are stored as `SecretStr` and never appear in logs or `repr`.
