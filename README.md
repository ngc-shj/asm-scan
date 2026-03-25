# asm-scan

A Claude Code custom command for Attack Surface Management (ASM) scanning. Enumerates subdomains, IPs, ASNs, and exposed services for target domains using parallel sub-agents.

## Quick Start

```bash
bash install.sh
```

This checks and installs dependencies, sets up `.env`, and initializes the database.

## Prerequisites

### Required Tools

Install the following tools. The scan will skip steps for any missing tools and note them in warnings.

```bash
# Subdomain enumeration
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# DNS resolution and record lookup
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# HTTP probing (active mode)
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Vulnerability scanning (active mode)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# RDAP client (domain/IP registration lookup, replaces whois)
go install -v github.com/openrdap/rdap/cmd/rdap@latest

# Standard tools (usually pre-installed)
# whois (fallback for RDAP), curl, jq, sqlite3, uuidgen
```

On macOS, some tools are also available via Homebrew:

```bash
brew install subfinder dnsx httpx nuclei rdap jq
```

### Environment Variables

Copy `.env.example` to `.env` and fill in your API keys:

```bash
cp .env.example .env
```

| Variable | Required | Description |
|----------|----------|-------------|
| `SHODAN_API_KEY` | No | Shodan API key for host enumeration |
| `CENSYS_API_ID` | No | Censys API ID for exposure analysis |
| `CENSYS_API_SECRET` | No | Censys API secret |
| `SLACK_WEBHOOK_URL` | No | Slack webhook for scan notifications |

## Usage

```bash
# Single domain (passive mode, default)
/asm-scan example.com

# Single domain with active mode (includes httpx/nuclei)
/asm-scan example.com --mode active

# Multiple domains from scope file
/asm-scan --scope scope.yaml

# Scope file with mode override
/asm-scan --scope scope.yaml --mode active
```

### Scan Modes

| Mode | Description |
|------|-------------|
| `passive` | Default. Uses only third-party APIs and public databases (crt.sh, Shodan, Censys, BGP). No direct connections to target hosts. |
| `active` | Includes passive sources plus direct probing: httpx for HTTP services, nuclei for vulnerability detection. |

### Scope File

See [scope.example.yaml](.claude/skills/asm-agent/scope.example.yaml) for the format:

```yaml
targets:
  - domain: example.com
    asn: AS12345
    notes: "Primary domain"
  - domain: subsidiary.co.jp
    notes: "Subsidiary A"

exclude:
  ips:
    - 192.168.0.0/24
  domains:
    - internal.example.com

mode: passive
```

## Output

Each scan produces:

```
reports/
  {YYYYMMDD}_{target}/
    report.md     # Markdown report with summary, diffs, and risk highlights
    assets.json   # JSON dump of all discovered assets
```

### Asset Database

Scan results are stored in `db/assets.sqlite` for diff detection across runs. The schema is defined in [db/schema.sql](db/schema.sql).

## Architecture

The `/asm-scan` command invokes an orchestrator that launches three sub-agents in parallel:

| Agent | Data Sources | Passive | Active |
|-------|-------------|---------|--------|
| DNS/Subdomain | crt.sh, subfinder, dnsx, SPF/DKIM/DMARC, DNSSEC | Yes | Yes |
| IP/ASN | RDAP (whois fallback), BGP API, Shodan | Yes | Yes |
| Exposure/Port | Censys, httpx, nuclei | Censys only | All |

Results are aggregated, deduplicated, compared against previous scans for diff detection, and written to both the SQLite database and report files.

## Security Considerations

- **`db/assets.sqlite`** contains discovered subdomains, IPs, open ports, and TLS certificate details. Set file permissions to `chmod 600 db/assets.sqlite` to restrict access.
- **`reports/`** directory contains full scan results. Store reports in access-controlled storage and avoid sharing them over insecure channels.
- **`.env`** contains API keys. Never commit this file (it is in `.gitignore`).
- **Active mode** makes direct connections to target hosts. Ensure you have authorization before using `--mode active`.

## Testing

```bash
# Run all tests
bash tests/test_diff_logic.sh
bash tests/test_preflight.sh
bash tests/test_email_dns.sh
```

## License

MIT
