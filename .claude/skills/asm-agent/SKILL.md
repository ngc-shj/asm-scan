---
name: asm-agent
description: "Attack Surface Management scanner. Enumerates subdomains, IPs, ASNs, and exposed services for given targets. Launches three sub-agents (DNS/Subdomain, IP/ASN, Exposure/Port) in parallel, stores results in SQLite, and generates reports with diff detection. Use this skill when: asked to scan a domain's attack surface; asked to enumerate subdomains or exposed services; invoked via /asm-scan."
---

# ASM Agent Skill

Orchestrator for Attack Surface Management scanning. Launches three sub-agents in parallel, aggregates results, detects diffs against previous scans, and produces reports.

---

## Input Parsing

Parse the arguments passed from the `/asm-scan` command:

| Argument | Description |
|----------|-------------|
| `$ARGUMENTS` | Raw arguments string from the command |

Extract from `$ARGUMENTS`:
- **target**: Domain name (e.g. `example.com`) or `--scope <path>` for YAML file
- **mode**: `--mode passive` (default) or `--mode active`

If `--scope` is specified, read the YAML file and extract `targets`, `exclude`, and `mode`.
Command-line `--mode` overrides the YAML `mode` value.

---

## Pre-flight Checks

Before launching sub-agents, the orchestrator MUST:

### 1. Check required tools

```bash
# Check each tool availability
for tool in subfinder dnsx httpx nuclei whois; do
  command -v "$tool" >/dev/null 2>&1 || echo "MISSING: $tool"
done
```

Log missing tools. Sub-agents that depend on missing tools will skip those steps and note it in their output.

### 2. Check environment variables

```bash
# Optional but recommended
echo "SHODAN_API_KEY: ${SHODAN_API_KEY:+set}"
echo "CENSYS_API_ID: ${CENSYS_API_ID:+set}"
echo "CENSYS_API_SECRET: ${CENSYS_API_SECRET:+set}"
echo "SLACK_WEBHOOK_URL: ${SLACK_WEBHOOK_URL:+set}"
```

Missing API keys are non-fatal — the corresponding data source is skipped.

### 3. Initialize Asset DB

```bash
sqlite3 db/assets.sqlite < db/schema.sql
```

### 4. Generate Scan ID

Generate a UUIDv4 for this scan run:

```bash
SCAN_ID=$(uuidgen | tr '[:upper:]' '[:lower:]')
```

Insert a scan record:

```bash
sqlite3 db/assets.sqlite "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN_ID', '$TARGET', '$MODE', datetime('now'), 'running');"
```

---

## Sub-agent Execution

Launch all three sub-agents **in parallel** using the Agent tool. Each sub-agent receives the target, mode, exclude list, and scan ID.

**CRITICAL**: In `passive` mode, sub-agents MUST NOT make any direct connections to target hosts. Only third-party APIs and public databases are allowed.

### Sub-agent 1: DNS / Subdomain

**Role**: Enumerate subdomains and DNS records for the target domain(s).

**Instructions for the sub-agent**:

```
You are the DNS/Subdomain enumeration agent for an ASM scan.

Target: {target}
Mode: {mode}
Scan ID: {scan_id}
Exclude domains: {exclude_domains}

Your task is to enumerate subdomains and collect DNS records.

## Steps

1. **crt.sh query** (passive — always run):
   ```bash
   curl -s "https://crt.sh/?q=%25.{target}&output=json" | \
     jq -r '.[].name_value' | sort -u | \
     grep -v -F -f <(echo "{exclude_domains_one_per_line}") \
     > /tmp/asm_crtsh_{target}.txt
   ```
   Rate limit: wait 1 second before/after this call.

2. **subfinder** (passive — always run, if installed):
   ```bash
   subfinder -d {target} -silent -o /tmp/asm_subfinder_{target}.txt
   ```

3. **Merge and deduplicate**:
   ```bash
   cat /tmp/asm_crtsh_{target}.txt /tmp/asm_subfinder_{target}.txt 2>/dev/null | \
     sort -u > /tmp/asm_subdomains_{target}.txt
   ```

4. **dnsx resolution** (if installed):
   ```bash
   dnsx -l /tmp/asm_subdomains_{target}.txt -a -cname -mx -silent -json \
     > /tmp/asm_dns_{target}.json
   ```

5. **Filter excluded domains** from all results.

## Output Format

Return a JSON array of asset objects:
```json
[
  {
    "target": "{target}",
    "type": "subdomain",
    "value": "api.example.com",
    "metadata": "{\"a_records\": [\"1.2.3.4\"], \"cname\": \"lb.example.com\", \"source\": \"crt.sh, subfinder\"}"
  },
  {
    "target": "{target}",
    "type": "subdomain",
    "value": "mail.example.com",
    "metadata": "{\"mx_records\": [\"mx1.example.com\"], \"source\": \"dnsx\"}"
  }
]
```

If a tool is not installed, skip that step and note it in a "warnings" field.
Return the result as: {"assets": [...], "warnings": [...]}
```

### Sub-agent 2: IP / ASN

**Role**: Identify IP ranges, ASN ownership, and publicly exposed hosts.

**Instructions for the sub-agent**:

```
You are the IP/ASN enumeration agent for an ASM scan.

Target: {target}
Mode: {mode}
Scan ID: {scan_id}
Exclude IPs: {exclude_ips}

Your task is to identify IP ranges, ASN ownership, and exposed hosts.

## Steps

1. **whois lookup** (passive — always run):
   ```bash
   whois {target}
   ```
   Parse: registrant org, creation date, name servers.

2. **BGP/ASN info** (passive — always run):
   ```bash
   # Get IP first
   IP=$(dig +short {target} | head -1)
   curl -s "https://api.bgpview.io/ip/$IP" | jq .
   curl -s "https://api.bgpview.io/asn/{asn}/prefixes" | jq .
   ```
   Rate limit: 1 second between API calls.

3. **Shodan search** (passive — if SHODAN_API_KEY is set):
   ```bash
   curl -s "https://api.shodan.io/dns/domain/{target}?key=$SHODAN_API_KEY"
   curl -s "https://api.shodan.io/shodan/host/search?key=$SHODAN_API_KEY&query=hostname:{target}"
   ```
   Rate limit: 1 second between API calls.

4. **Filter excluded IPs** from all results.

## Output Format

Return a JSON object:
```json
{
  "assets": [
    {
      "target": "{target}",
      "type": "ip",
      "value": "203.0.113.1",
      "metadata": "{\"asn\": \"AS12345\", \"org\": \"Example Inc.\", \"prefix\": \"203.0.113.0/24\"}"
    }
  ],
  "warnings": []
}
```
```

### Sub-agent 3: Exposure / Port

**Role**: Identify exposed HTTP services, TLS certificate details, and known vulnerabilities.

**IMPORTANT**: In `passive` mode, this agent MUST NOT run httpx, nuclei, or any tool that connects directly to the target. Only Censys API queries are allowed in passive mode.

**Instructions for the sub-agent**:

```
You are the Exposure/Port analysis agent for an ASM scan.

Target: {target}
Mode: {mode}
Scan ID: {scan_id}
Subdomains: {subdomains_from_agent1_if_available}
Exclude IPs: {exclude_ips}

CRITICAL RULE: If mode is "passive", you MUST NOT run httpx, nuclei,
or any tool that makes direct connections to target hosts.
Only third-party API queries (Censys) are allowed in passive mode.

## Steps

### Passive mode (always run):

1. **Censys search** (if CENSYS_API_ID and CENSYS_API_SECRET are set):
   ```bash
   curl -s -u "$CENSYS_API_ID:$CENSYS_API_SECRET" \
     "https://search.censys.io/api/v2/hosts/search?q={target}&per_page=100"
   ```
   Parse: open ports, services, TLS certificates, certificate expiry.
   Rate limit: 1 second between API calls.

### Active mode only (SKIP entirely if mode is passive):

2. **httpx probe** (if installed):
   ```bash
   httpx -l /tmp/asm_subdomains_{target}.txt \
     -title -status-code -tech-detect -tls-probe -json \
     -o /tmp/asm_httpx_{target}.json
   ```

3. **nuclei scan** (if installed):
   ```bash
   nuclei -l /tmp/asm_subdomains_{target}.txt \
     -severity low,medium,high,critical -json \
     -o /tmp/asm_nuclei_{target}.json
   ```

## Output Format

```json
{
  "assets": [
    {
      "target": "{target}",
      "type": "service",
      "value": "https://api.example.com",
      "metadata": "{\"port\": 443, \"status_code\": 200, \"title\": \"API Docs\", \"tech\": [\"nginx\"]}"
    },
    {
      "target": "{target}",
      "type": "cert",
      "value": "api.example.com",
      "metadata": "{\"issuer\": \"Let's Encrypt\", \"expires\": \"2025-06-01\", \"san\": [\"api.example.com\"]}"
    }
  ],
  "warnings": []
}
```
```

---

## Result Aggregation

After all three sub-agents complete, the orchestrator:

### 1. Merge all assets

Combine the `assets` arrays from all three sub-agents. Deduplicate by `(type, value)` — keep the entry with richer metadata.

### 2. Diff detection

For each asset, query previous scan results:

```bash
sqlite3 db/assets.sqlite \
  "SELECT id, value, metadata FROM assets WHERE target='$TARGET' AND type='$TYPE' AND value='$VALUE' AND scan_id != '$SCAN_ID' ORDER BY last_seen DESC LIMIT 1;"
```

Assign `change_type`:
- **new**: No previous record exists
- **changed**: Previous record exists but metadata differs
- **unchanged**: Previous record exists with same metadata
- **gone**: Previous record exists but not found in current scan (query previous assets not in current set)

For detecting **gone** assets:

```bash
sqlite3 db/assets.sqlite \
  "SELECT id, type, value FROM assets WHERE target='$TARGET' AND status='active' AND scan_id=(SELECT id FROM scans WHERE target='$TARGET' AND status='done' ORDER BY finished_at DESC LIMIT 1);"
```

Compare with current results. Assets in previous scan but not in current scan get `change_type = 'gone'` and `status = 'gone'`.

### 3. Insert into Asset DB

```bash
sqlite3 db/assets.sqlite "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id) VALUES (...);"
```

For `change_type = 'unchanged'` or `'changed'`, preserve the original `first_seen` from the earliest record.

### 4. Update scan status

```bash
sqlite3 db/assets.sqlite "UPDATE scans SET finished_at=datetime('now'), status='done' WHERE id='$SCAN_ID';"
```

---

## Report Generation

### Create report directory

```bash
DATE=$(date +%Y%m%d)
REPORT_DIR="reports/${DATE}_${TARGET}"
mkdir -p "$REPORT_DIR"
```

### Generate report.md

Write a Markdown report to `$REPORT_DIR/report.md` with the following structure:

```markdown
# ASM Scan Report
- Target: {target}
- Mode: {mode}
- Scan ID: {scan_id}
- Date: {date}

## Summary
| Item | Count |
|------|-------|
| Subdomains | N |
| Public IP addresses | N |
| Public services | N |
| Newly detected (diff) | N |
| Gone (diff) | N |

## Newly Detected Assets (Diff)
| Type | Value | Details |
|------|-------|---------|
| ... | ... | ... |

## Risk Highlights
- Expiring or expired TLS certificates
- Dangerous open ports (e.g. 21, 23, 445, 3389)
- nuclei findings (active mode only)
- Subdomain takeover candidates (CNAME pointing to unclaimed resources)

## Gone Assets (Diff)
| Type | Value | Last Seen |
|------|-------|-----------|
| ... | ... | ... |

## All Assets
| Type | Value | Status | Change | First Seen | Last Seen |
|------|-------|--------|--------|------------|-----------|
| ... | ... | ... | ... | ... | ... |
```

### Generate assets.json

Export current scan assets:

```bash
sqlite3 db/assets.sqlite \
  "SELECT json_group_array(json_object('id',id,'target',target,'type',type,'value',value,'metadata',metadata,'status',status,'change_type',change_type,'first_seen',first_seen,'last_seen',last_seen,'scan_id',scan_id)) FROM assets WHERE scan_id='$SCAN_ID';" \
  > "$REPORT_DIR/assets.json"
```

---

## Slack Notification

Only if `SLACK_WEBHOOK_URL` is set:

```bash
curl -s -X POST "$SLACK_WEBHOOK_URL" \
  -H "Content-Type: application/json" \
  -d '{
    "blocks": [
      {
        "type": "header",
        "text": {"type": "plain_text", "text": "ASM Scan Complete: {target}"}
      },
      {
        "type": "section",
        "fields": [
          {"type": "mrkdwn", "text": "*Mode:* {mode}"},
          {"type": "mrkdwn", "text": "*Scan ID:* `{scan_id}`"},
          {"type": "mrkdwn", "text": "*Subdomains:* {n_subdomains}"},
          {"type": "mrkdwn", "text": "*Public IPs:* {n_ips}"},
          {"type": "mrkdwn", "text": "*Services:* {n_services}"},
          {"type": "mrkdwn", "text": "*New:* {n_new}"},
          {"type": "mrkdwn", "text": "*Gone:* {n_gone}"}
        ]
      },
      {
        "type": "section",
        "text": {"type": "mrkdwn", "text": "Report: `{report_dir}/report.md`"}
      }
    ]
  }'
```

---

## Warnings Collection

Aggregate all warnings from sub-agents and missing tools. Display at the end of the orchestrator output:

```
## Warnings
- subfinder not installed — skipped passive subdomain enumeration
- SHODAN_API_KEY not set — skipped Shodan queries
- ...
```

---

## Final Output to User

After report generation, display:

1. The **Summary table** from the report
2. **New/Gone asset counts**
3. **Risk highlights** (if any)
4. **Report file path**: `reports/{date}_{target}/report.md`
5. **Warnings** (if any)
