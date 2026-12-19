# pfSense AI MCP Server

En MCP-server (Model Context Protocol) som kopplar AI-assistenter (Antigravity, Claude Desktop, Cursor m.fl.) till din **pfSense**-brandvägg för trafikanalys, säkerhetsgranskning och säker konfiguration.

## Funktioner

- **REST API v2 (`pfSense-pkg-RESTAPI`) + SSH-fallback**: Läser systemstatus, interface, brandväggsregler, alias och DHCP-leases via REST API, och faller tillbaka till SSH (`filter.log`, `pfctl -ss`, `pfctl -si`) för loggar och live-anslutningar.
- **Trafik- & logganalys**: Parsar `filterlog`-rader och sammanfattar blockerade käll-IP:n, mest attackerade portar, protokollfördelning och misstänkta skanningar.
- **Regelgranskning (Audit)**: Flaggar automatiskt riskabla regler (t.ex. `any -> any` på WAN), ologgade block-regler på WAN och inaktiverade regler.
- **Säkert läge (`PFSENSE_SAFE_MODE=true`)**: Alla ändringar (skapa/ta bort regel, verkställa ändringar) returnerar först en *dry-run*-förhandsvisning tills du uttryckligen bekräftar med `confirm=True`.

## Tillgängliga MCP-verktyg

| Verktyg | Beskrivning |
|---|---|
| `pfsense_system_status` | Systemhälsa, interface och `pfctl`-statistik |
| `pfsense_list_firewall_rules` | Lista regler (kan filtreras på interface, t.ex. `wan`, `lan`) |
| `pfsense_list_aliases` | Lista konfigurerade alias |
| `pfsense_list_dhcp_leases` | Lista DHCP-leases (kopplar IP till värdnamn/MAC) |
| `pfsense_analyze_firewall_logs` | Analyserar de senaste brandväggsloggarna (REST eller SSH) |
| `pfsense_active_connections` | Visar aktiva anslutningar (`pfctl -ss` via SSH) |
| `pfsense_audit_rules` | Granskar reglerna efter säkerhetsrisker |
| `pfsense_create_firewall_rule` | Skapar en ny regel (dry-run om `confirm=False`) |
| `pfsense_delete_firewall_rule` | Tar bort en regel med ID (dry-run om `confirm=False`) |
| `pfsense_apply_firewall_changes` | Verkställer väntande ändringar (dry-run om `confirm=False`) |

## Installation & Konfiguration

### 1. Förbered pfSense
1. Installera paketet **`pfSense-pkg-RESTAPI`** (från `jaredhendrickson13/pfsense-api`) på din pfSense-brandvägg och skapa en API-nyckel under **System → REST API → Keys**.
2. Aktivera **SSH** under **System → Advanced → Admin Access** (rekommenderas med SSH-nyckel) så att logg- och `pfctl`-verktygen fungerar som fallback och för live-trafik.

### 2. Konfigurera miljövariabler
Kopiera `.env.example` till `.env` och fyll i dina uppgifter:
```powershell
Copy-Item .env.example .env
```

### 3. Koppla till Antigravity / Claude / Cursor
Lägg till servern i din MCP-klient (t.ex. via `uv --directory <sökväg-till-projektet> run pfsense-mcp` med miljövariablerna från `.env.example`).

### 4. Köra tester
```powershell
uv run pytest -v
```
