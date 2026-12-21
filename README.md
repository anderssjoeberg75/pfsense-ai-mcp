# pfSense AI MCP Server

*[English version](README.en.md)*

En MCP-server (Model Context Protocol) som kopplar AI-assistenter (Antigravity, Claude Desktop, Cursor m.fl.) till din **pfSense**-brandvägg för trafikanalys, säkerhetsgranskning och säker konfiguration.

## Funktioner

- **REST API v2 (`pfSense-pkg-RESTAPI`) + SSH-fallback**: Läser systemstatus, interface, brandväggsregler, alias och DHCP-leases via REST API, och faller tillbaka till SSH (`filter.log`, `pfctl -ss`, `pfctl -si`) för loggar och live-anslutningar. Anslutningarna återanvänds mellan anrop.
- **Trafik- & logganalys**: Parsar `filterlog`-rader (både BSD- och RFC 5424-tidsstämplar) och sammanfattar blockerade käll-IP:n, mest attackerade portar, protokollfördelning och tidsfönster. Upptäcker **portskanningar** (en källa mot många portar) och **nätverkssvep** (en källa mot många värdar) med justerbara trösklar, och kopplar IP-adresser till DHCP-värdnamn.
- **Regelgranskning (Audit)**: Flaggar `any -> any` på WAN, tjänster som exponeras mot hela internet, WAN-regler utan protokollbegränsning, regler som aldrig kan matcha (skuggas av en tidigare regel), referenser till alias som inte finns, ologgade block-regler på WAN, inaktiverade regler och regler utan beskrivning.
- **Säkert läge** och **skrivskyddat läge**, strikt indatavalidering och granskningslogg – se [Säkerhet](#säkerhet).

## Tillgängliga MCP-verktyg

| Verktyg | Beskrivning |
|---|---|
| `pfsense_system_status` | Systemhälsa, interface och `pfctl`-statistik |
| `pfsense_list_firewall_rules` | Lista regler (paginerat, kompakt format, filter på interface) |
| `pfsense_list_aliases` | Lista konfigurerade alias (paginerat) |
| `pfsense_list_dhcp_leases` | Lista DHCP-leases (paginerat) |
| `pfsense_analyze_firewall_logs` | Analyserar de senaste brandväggsloggarna (REST eller SSH) |
| `pfsense_active_connections` | Visar aktiva anslutningar (`pfctl -ss` via SSH), filter på exakt IP |
| `pfsense_audit_rules` | Granskar reglerna efter säkerhetsrisker |
| `pfsense_create_firewall_rule` | Skapar en ny regel (IPv4/IPv6) – kräver bekräftelse i säkert läge |
| `pfsense_delete_firewall_rule` | Tar bort en regel med ID – kräver bekräftelse i säkert läge |
| `pfsense_apply_firewall_changes` | Verkställer väntande ändringar – kräver bekräftelse i säkert läge |

Verktygen har MCP-annotationer (`readOnlyHint` / `destructiveHint`) så att klienten kan be om ditt godkännande innan en ändring körs. Med `PFSENSE_READ_ONLY=true` registreras de tre sista verktygen inte alls.

## Installation & konfiguration

### 1. Förbered pfSense

1. Installera paketet **`pfSense-pkg-RESTAPI`** (från `jaredhendrickson13/pfsense-api`) och skapa en API-nyckel under **System → REST API → Keys**. Använd helst en **dedikerad användare med minsta möjliga behörighet** (bara läsrättigheter om du kör i skrivskyddat läge).
2. Aktivera **SSH** under **System → Advanced → Admin Access** (helst med SSH-nyckel) så att logg- och `pfctl`-verktygen fungerar.
3. Lägg till brandväggens SSH-värdnyckel i `known_hosts` **eller** ange dess fingeravtryck:

   ```bash
   ssh-keyscan 192.168.1.1 >> ~/.ssh/known_hosts
   ```

   ```bash
   ssh-keyscan 192.168.1.1 2>/dev/null | ssh-keygen -lf -
   ```

   Okända värdnycklar avvisas (skydd mot man-in-the-middle).

### 2. Konfigurera miljövariabler

Kopiera `.env.example` till `.env` och fyll i dina uppgifter. Alla inställningar finns dokumenterade i filen.

```bash
cp .env.example .env
```

```powershell
Copy-Item .env.example .env
```

`.env` läses från arbetskatalogen. Startar din MCP-klient servern från en annan katalog, sätt `PFSENSE_ENV_FILE` till den absoluta sökvägen.

### 3. Koppla till Antigravity / Claude / Cursor

Exempel på klientkonfiguration (t.ex. `claude_desktop_config.json` eller `mcp_config.json`):

```json
{
  "mcpServers": {
    "pfsense": {
      "command": "uv",
      "args": ["--directory", "/sökväg/till/pfsense-ai-mcp", "run", "pfsense-mcp"],
      "env": {
        "PFSENSE_ENV_FILE": "/sökväg/till/pfsense-ai-mcp/.env"
      }
    }
  }
}
```

### 4. Utveckling & tester

```bash
uv sync
```

```bash
uv run pytest -v
```

```bash
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy
```

CI (GitHub Actions) kör lint, formatkontroll, typkontroll och tester på Python 3.11–3.13.

## Säkerhet

- **Transport**: Servern körs över **stdio** och startas lokalt av din MCP-klient. Den lyssnar inte på något nätverksgränssnitt, så det finns ingen endpoint att autentisera mot. Åtkomsten styrs av vem som kan starta processen och läsa `.env`. Exponera den inte via en HTTP-transport utan autentisering framför.
- **Säkert läge (`PFSENSE_SAFE_MODE=true`, standard)**: Varje ändring returnerar först en förhandsvisning och en **engångstoken** som är knuten till exakt den payloaden och gäller i `PFSENSE_CONFIRMATION_TTL_SECONDS` sekunder. För att verkställa måste samma anrop göras igen med `confirmation_token`. Ändras payloaden, eller regeln som ska raderas, avvisas token. Vid radering visar förhandsvisningen regelns aktuella innehåll, eftersom regel-ID:n är positioner som flyttas när regler ändras.
  - Token bevisar att förhandsvisningen faktiskt togs fram, men en AI-agent kan själv skicka tillbaka den. Det verkliga mänskliga godkännandet är din MCP-klients verktygsgodkännande. Låt därför klienten fråga innan `destructive`-verktyg körs, eller använd skrivskyddat läge.
- **Skrivskyddat läge (`PFSENSE_READ_ONLY=true`)**: Verktyg som ändrar brandväggen registreras inte alls. Rekommenderas för ren analys.
- **Indatavalidering**: Interface, regeltyp, protokoll, adresser (IP/CIDR, alias, interface-nät), portar, beskrivning och IP-filter valideras strikt innan något skickas till pfSense.
- **SSH**: Bara en fast lista med läskommandon kan köras, och ingen fri text sätts någonsin in i ett skalkommando. Värdnyckeln verifieras mot `known_hosts` eller ett fingeravtryck.
- **TLS**: Ange `PFSENSE_CA_CERT_PATH` för att verifiera brandväggens certifikat. Servern varnar vid start om verifieringen är avstängd.
- **Granskningslogg**: Alla ändringsförsök (förhandsvisning, utförd, avvisad, misslyckad) loggas som JSON till stderr och valfritt till `PFSENSE_AUDIT_LOG_PATH`.
- **Hemligheter** lagras som `SecretStr` och syns inte i loggar eller `repr`.
