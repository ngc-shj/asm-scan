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

### Input Validation (MANDATORY)

Before any processing, validate all inputs to prevent injection attacks:

```bash
# Domain name validation — reject anything that is not a valid hostname
validate_domain() {
  local domain="$1"
  if [[ ! "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]; then
    echo "ERROR: Invalid domain name: $domain" >&2
    return 1
  fi
}

# Scope file path validation — must be within repo and have .yaml/.yml extension
validate_scope_path() {
  local path="$1"
  local resolved
  resolved=$(realpath "$path" 2>/dev/null || python3 -c "import os; print(os.path.realpath('$path'))" 2>/dev/null)
  if [ -z "$resolved" ]; then
    echo "ERROR: Cannot resolve path: $path" >&2
    return 1
  fi
  local repo_root
  repo_root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
  if [[ "$resolved" != "$repo_root"/* ]]; then
    echo "ERROR: Scope file must be within repository: $path" >&2
    return 1
  fi
  if [[ ! "$path" =~ \.(yaml|yml)$ ]]; then
    echo "ERROR: Scope file must have .yaml or .yml extension: $path" >&2
    return 1
  fi
}

# SQL value escaping — escape single quotes for sqlite3 CLI
sql_escape() {
  printf '%s' "$1" | sed "s/'/''/g"
}
```

Validate every target domain from command line or YAML scope file. Reject and abort if validation fails.

If `--scope` is specified:
1. Validate the scope file path
2. Read the YAML file and extract `targets`, `exclude`, and `mode`
3. Validate each domain in `targets`
4. Command-line `--mode` overrides the YAML `mode` value

### Mode Validation

Validate the `--mode` flag strictly:

```bash
validate_mode() {
  local mode="$1"
  if [[ "$mode" != "passive" && "$mode" != "active" ]]; then
    echo "ERROR: Invalid mode: $mode (must be 'passive' or 'active')" >&2
    return 1
  fi
}
```

### Multi-target Handling

When `--scope` provides multiple targets, the orchestrator iterates over each target domain:
- One separate `SCAN_ID` (UUID) per target domain — each gets its own `scans` record
- Sub-agents are launched per target
- Reports are generated per target under the scope directory (e.g. `reports/{date}_scope_{name}/`)
- `assets.json` is exported per target (filtered by each target's `SCAN_ID`)
- A combined summary table is shown at the end, aggregating counts from all targets
- Slack notification is sent once after all targets complete, with aggregated totals

---

## Pre-flight Checks

Before launching sub-agents, the orchestrator MUST:

### 1. Check required tools

```bash
# Check each tool availability (including uuidgen for scan ID generation)
MISSING_TOOLS=()
for tool in subfinder dnsx httpx nuclei rdap whois uuidgen sqlite3 jq curl dig; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    MISSING_TOOLS+=("$tool")
    echo "WARNING: $tool not installed — related steps will be skipped"
  fi
done

# uuidgen is critical — provide fallback
if [[ " ${MISSING_TOOLS[*]} " == *" uuidgen "* ]]; then
  echo "INFO: uuidgen not found, using python3 fallback for UUID generation"
fi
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
mkdir -p db
sqlite3 db/assets.sqlite < db/schema.sql
chmod 600 db/assets.sqlite
```

### 4. Generate Scan ID

Generate a UUIDv4 for this scan run:

```bash
if command -v uuidgen >/dev/null 2>&1; then
  SCAN_ID=$(uuidgen | tr '[:upper:]' '[:lower:]')
else
  SCAN_ID=$(python3 -c "import uuid; print(uuid.uuid4())")
fi
```

Insert a scan record (with SQL escaping):

```bash
SAFE_TARGET=$(sql_escape "$TARGET")
SAFE_MODE=$(sql_escape "$MODE")
sqlite3 db/assets.sqlite "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN_ID', '$SAFE_TARGET', '$SAFE_MODE', datetime('now'), 'running');"
```

---

## Sub-agent Execution

### Execution Strategy

**Phase 1 (parallel):** Launch Sub-agent 1 (DNS/Subdomain) and Sub-agent 2 (IP/ASN) in parallel. Sub-agent 3 passive steps (Censys) also run in parallel.

**Phase 2 (sequential, active mode only):** After Sub-agent 1 completes and the subdomain list is available, run Sub-agent 3's active steps (httpx, nuclei). This is skipped entirely in passive mode.

**CRITICAL**: In `passive` mode, sub-agents MUST NOT make any direct connections to target hosts. Only third-party APIs and public databases are allowed.

### Temp File Naming

All temporary files MUST use the SCAN_ID (not the target domain) to prevent path traversal and race conditions:

```bash
# Correct — use SCAN_ID
/tmp/asm_${SCAN_ID}_crtsh.txt

# WRONG — never use target in file paths
# /tmp/asm_${TARGET}_crtsh.txt
```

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

IMPORTANT: All shell variables must be double-quoted. Use SCAN_ID in temp file names.

## Steps

1. **crt.sh query** (passive — always run):
   ```bash
   sleep 1
   curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" | \
     jq -r '.[].name_value' | sort -u \
     > "/tmp/asm_${SCAN_ID}_crtsh.txt"
   sleep 1
   ```

2. **Apply exclude filter** (only if exclude list is non-empty):
   ```bash
   if [ -n "${EXCLUDE_DOMAINS_FILE}" ] && [ -s "${EXCLUDE_DOMAINS_FILE}" ]; then
     grep -v -F -f "${EXCLUDE_DOMAINS_FILE}" "/tmp/asm_${SCAN_ID}_crtsh.txt" \
       > "/tmp/asm_${SCAN_ID}_crtsh_filtered.txt"
     mv "/tmp/asm_${SCAN_ID}_crtsh_filtered.txt" "/tmp/asm_${SCAN_ID}_crtsh.txt"
   fi
   ```

3. **subfinder** (passive — always run, if installed):
   ```bash
   subfinder -d "${TARGET}" -silent -o "/tmp/asm_${SCAN_ID}_subfinder.txt"
   ```

4. **Merge and deduplicate**:
   ```bash
   cat "/tmp/asm_${SCAN_ID}_crtsh.txt" "/tmp/asm_${SCAN_ID}_subfinder.txt" 2>/dev/null | \
     sort -u > "/tmp/asm_${SCAN_ID}_subdomains.txt"
   ```

5. **dnsx resolution** (if installed):
   ```bash
   dnsx -l "/tmp/asm_${SCAN_ID}_subdomains.txt" -a -cname -mx -silent -json \
     > "/tmp/asm_${SCAN_ID}_dns.json"
   ```

## Output Format

Return a JSON object:
```json
{
  "assets": [
    {
      "target": "example.com",
      "type": "subdomain",
      "value": "api.example.com",
      "metadata": "{\"a_records\": [\"1.2.3.4\"], \"cname\": \"lb.example.com\", \"source\": \"crt.sh, subfinder\"}"
    }
  ],
  "warnings": ["subfinder not installed — skipped"],
  "subdomain_file": "/tmp/asm_{scan_id}_subdomains.txt"
}
```

If a tool is not installed, skip that step and note it in warnings.

6. **Email security checks** (if dig is installed):

   a. **SPF record**:
   ```bash
   SPF_RECORDS=$(dig TXT "${TARGET}" +short 2>/dev/null | tr -d '"' | grep '^v=spf1')
   SPF_COUNT=$(printf '%s\n' "$SPF_RECORDS" | grep -c '^v=spf1' || true)
   SAFE_SPF=$(sql_escape "$SPF_RECORDS")
   ```
   Evaluate:
   - SPF_COUNT == 0 → Critical risk (email spoofing possible)
   - SPF_COUNT > 1 → Major risk (RFC 7208 violation)
   - Contains `+all` or `?all` → Major risk (permissive)
   - Contains `~all` → Minor risk (soft fail)
   - Contains `-all` → Good

   b. **DMARC record**:
   ```bash
   DMARC_RECORD=$(dig TXT "_dmarc.${TARGET}" +short 2>/dev/null | tr -d '"' | grep '^v=DMARC1')
   SAFE_DMARC=$(sql_escape "$DMARC_RECORD")
   ```
   Evaluate:
   - Missing → Major risk
   - `p=none` → Minor risk (monitoring only)
   - `p=quarantine` or `p=reject` → Good
   - Missing `rua` tag → Minor (no reporting)

   c. **DKIM selectors** (best-effort):
   ```bash
   for selector in default google selector1 selector2 s1 s2 k1 mail dkim; do
     RESULT=$(dig TXT "${selector}._domainkey.${TARGET}" +short 2>/dev/null | tr -d '"')
     if [ -n "$RESULT" ] && echo "$RESULT" | grep -q "^v=DKIM1"; then
       SAFE_RESULT=$(sql_escape "$RESULT")
       SAFE_SELECTOR=$(sql_escape "$selector")
       # Build metadata JSON with escaped values
       DKIM_META="{\"selector\": \"${SAFE_SELECTOR}\", \"record\": \"${SAFE_RESULT}\", \"evaluation\": \"found\"}"
     fi
   done
   ```

7. **DNS security checks** (if dig is installed):

   a. **DNSSEC validation**:
   ```bash
   DNSSEC_RESPONSE=$(dig A "${TARGET}" +dnssec 2>/dev/null)
   AD_FLAG=$(echo "$DNSSEC_RESPONSE" | grep -c "flags:.*ad" || true)
   DNSKEY=$(dig DNSKEY "${TARGET}" +short 2>/dev/null)
   DS=$(dig DS "${TARGET}" +short 2>/dev/null)
   ```
   Evaluate:
   - No DNSKEY, no DS → DNSSEC not enabled (Informational)
   - DNSKEY present, no DS → Broken chain (Major risk)
   - AD flag present → DNSSEC validating (Good)
   - DNSKEY + DS, no AD → Informational (resolver may not validate)

   b. **Dangling CNAME detection** (after dnsx step 4):
   ```bash
   jq -r 'select(.cname != null) | .cname[]' "/tmp/asm_${SCAN_ID}_dns.json" 2>/dev/null | while read -r cname; do
     # Strip trailing dot from FQDN (dig returns e.g. "old.herokuapp.com.")
     cname="${cname%.}"
     if ! validate_domain "$cname"; then
       echo "WARNING: Skipping invalid CNAME: $cname" >&2
       continue
     fi
     RESOLVE_A=$(dig "$cname" A +short 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
     RESOLVE_AAAA=$(dig "$cname" AAAA +short 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' | head -1)
     if [ -z "$RESOLVE_A" ] && [ -z "$RESOLVE_AAAA" ]; then
       echo "DANGLING: $cname (no A/AAAA — potential subdomain takeover)"
     fi
   done
   ```
   Flag known vulnerable patterns: `*.github.io`, `*.herokuapp.com`,
   `*.s3.amazonaws.com`, `*.azurewebsites.net`, `*.cloudfront.net`,
   `*.pantheon.io`, `*.ghost.io`

## Output Format (updated)

Include email_security and dns_security assets in the output:
```json
{
  "assets": [
    {"target": "{target}", "type": "subdomain", "value": "...", "metadata": "..."},
    {"target": "{target}", "type": "email_security", "value": "SPF", "metadata": "{\"record\": \"v=spf1 ... -all\", \"evaluation\": \"good\", \"mechanism\": \"-all\"}"},
    {"target": "{target}", "type": "email_security", "value": "DMARC", "metadata": "{\"record\": \"v=DMARC1; p=reject; rua=...\", \"evaluation\": \"good\", \"policy\": \"reject\"}"},
    {"target": "{target}", "type": "email_security", "value": "DKIM:selector1", "metadata": "{\"selector\": \"selector1\", \"key_type\": \"rsa\", \"evaluation\": \"found\"}"},
    {"target": "{target}", "type": "dns_security", "value": "DNSSEC", "metadata": "{\"dnskey\": true, \"ds\": true, \"ad_flag\": true, \"evaluation\": \"good\"}"},
    {"target": "{target}", "type": "dns_security", "value": "DANGLING:sub.example.com", "metadata": "{\"cname\": \"old.herokuapp.com\", \"evaluation\": \"critical\", \"service\": \"heroku\"}"}
  ],
  "warnings": []
}
```

All metadata values must be sanitized with `sql_escape()` before DB insertion.
All DNS record values in reports must use backtick code formatting.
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

IMPORTANT: All shell variables must be double-quoted. Validate resolved IPs
before using them in API calls.

## IP Validation

Before using any resolved IP, check it is not a private/reserved address:

```bash
validate_ip() {
  local ip="$1"
  # Reject private, loopback, link-local, CGNAT, and reserved ranges
  if [[ "$ip" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.|100\.(6[4-9]|[7-9][0-9]|1[0-2][0-7])\.|198\.1[89]\.|198\.51\.100\.|203\.0\.113\.) ]] \
     || [[ "$ip" =~ : ]]; then  # Reject any IPv6 address
    echo "WARNING: Skipping private/reserved IP: $ip" >&2
    return 1
  fi
  return 0
}
```

## Steps

1. **RDAP lookup** (passive — always run, preferred over whois):

   Use the `rdap` CLI (OpenRDAP) which automatically handles IANA bootstrap,
   registry → registrar chain, and outputs structured JSON.

   ```bash
   # rdap CLI handles bootstrap and registry/registrar chain automatically
   RDAP_JSON=$(rdap --json "${TARGET}" 2>/dev/null)

   if [ -n "$RDAP_JSON" ]; then
     # Parse structured fields
     echo "$RDAP_JSON" | jq '{
       name: .ldhName,
       status: .status,
       registrar: (.entities[]? | select(.roles[]? == "registrar") | .vcardArray[1][]? | select(.[0] == "fn") | .[3] // null),
       registrant: (.entities[]? | select(.roles[]? == "registrant") | .vcardArray[1][]? | select(.[0] == "fn") | .[3] // null),
       nameservers: [.nameservers[]?.ldhName],
       events: [.events[]? | {action: .eventAction, date: .eventDate}]
     }' 2>/dev/null

     # Also query IP RDAP for network/ASN info
     IP=$(dig +short "${TARGET}" | head -1)
     if validate_ip "$IP"; then
       RDAP_IP=$(rdap --json "$IP" 2>/dev/null)
       echo "$RDAP_IP" | jq '{
         network_name: .name,
         network_handle: .handle,
         cidr: [.cidr0_cidrs[]? | "\(.v4prefix // .v6prefix)/\(.length)"],
         country: .country
       }' 2>/dev/null
     fi
   else
     # Fallback to whois if rdap CLI fails or is not installed
     whois "${TARGET}"
   fi
   ```

2. **BGP/ASN info** (passive — always run):
   ```bash
   # Get IP first
   IP=$(dig +short "${TARGET}" | head -1)

   # Validate IP is not private/reserved
   if validate_ip "$IP"; then
     sleep 1
     ASN_INFO=$(curl -s "https://api.bgpview.io/ip/$IP")
     ASN=$(echo "$ASN_INFO" | jq -r '.data.prefixes[0].asn.asn // empty')

     if [ -n "$ASN" ]; then
       sleep 1
       curl -s "https://api.bgpview.io/asn/$ASN/prefixes" | jq .
     fi
   fi
   ```
   Rate limit: 1 second between API calls.

3. **Shodan search** (passive — if SHODAN_API_KEY is set):
   ```bash
   # Note: Shodan requires API key in query parameter (no header auth available)
   # Avoid set -x around these calls to prevent key leakage in logs
   ( set +x
     sleep 1
     curl -s "https://api.shodan.io/dns/domain/${TARGET}?key=${SHODAN_API_KEY}"
     sleep 1
     curl -s "https://api.shodan.io/shodan/host/search?key=${SHODAN_API_KEY}&query=hostname:${TARGET}"
   )
   ```
   Rate limit: 1 second between API calls.

4. **Filter excluded IPs** from all results.

## Output Format

Return a JSON object:
```json
{
  "assets": [
    {
      "target": "example.com",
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
Subdomain file: {subdomain_file_from_agent1} (only available in active mode, after Agent 1 completes)
Exclude IPs: {exclude_ips}

CRITICAL RULE: If mode is "passive", you MUST NOT run httpx, nuclei,
or any tool that makes direct connections to target hosts.
Only third-party API queries (Censys) are allowed in passive mode.

VERIFICATION: Before executing any command, check:
- Is this command connecting directly to the target? If yes AND mode is passive → SKIP.
- httpx, nuclei, nmap, curl-to-target are ALL forbidden in passive mode.

## Steps

### Passive mode (always run):

1. **Censys search** (if CENSYS_API_ID and CENSYS_API_SECRET are set):
   ```bash
   sleep 1
   curl -s -u "${CENSYS_API_ID}:${CENSYS_API_SECRET}" \
     "https://search.censys.io/api/v2/hosts/search?q=${TARGET}&per_page=100"
   ```
   Parse: open ports, services, TLS certificates, certificate expiry.
   Rate limit: 1 second between API calls.

### Active mode only (SKIP entirely if mode is passive):

2. **httpx probe** (if installed, requires subdomain file from Agent 1):
   ```bash
   httpx -l "/tmp/asm_${SCAN_ID}_subdomains.txt" \
     -title -status-code -tech-detect -tls-probe -json \
     -o "/tmp/asm_${SCAN_ID}_httpx.json"
   ```

3. **nuclei scan** (if installed, requires subdomain file from Agent 1):
   ```bash
   nuclei -l "/tmp/asm_${SCAN_ID}_subdomains.txt" \
     -severity low,medium,high,critical -json \
     -o "/tmp/asm_${SCAN_ID}_nuclei.json"
   ```

## Output Format

```json
{
  "assets": [
    {
      "target": "example.com",
      "type": "service",
      "value": "https://api.example.com",
      "metadata": "{\"port\": 443, \"status_code\": 200, \"title\": \"API Docs\", \"tech\": [\"nginx\"]}"
    },
    {
      "target": "example.com",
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

After all sub-agents complete, the orchestrator:

### 1. Merge all assets

Combine the `assets` arrays from all three sub-agents. Deduplicate by `(type, value)`:
- If duplicate entries exist, keep the one with more JSON keys in `metadata`
- If key counts are equal, merge the `source` fields from both entries

### 2. Diff detection

For each asset, query previous scan results (with SQL escaping):

```bash
SAFE_VALUE=$(sql_escape "$VALUE")
SAFE_TYPE=$(sql_escape "$TYPE")
sqlite3 db/assets.sqlite \
  "SELECT id, value, metadata FROM assets WHERE target='$(sql_escape "$TARGET")' AND type='$SAFE_TYPE' AND value='$SAFE_VALUE' AND scan_id != '$SCAN_ID' ORDER BY last_seen DESC LIMIT 1;"
```

Assign `change_type`:
- **new**: No previous record exists
- **changed**: Previous record exists but metadata differs
- **unchanged**: Previous record exists with same metadata
- **gone**: Previous record exists but not found in current scan (query previous assets not in current set)

For detecting **gone** assets:

```bash
sqlite3 db/assets.sqlite \
  "SELECT id, type, value FROM assets WHERE target='$(sql_escape "$TARGET")' AND status='active' AND scan_id=(SELECT id FROM scans WHERE target='$(sql_escape "$TARGET")' AND status='done' ORDER BY finished_at DESC LIMIT 1);"
```

Compare with current results. Assets in previous scan but not in current scan get `change_type = 'gone'` and `status = 'gone'`.

### 3. Insert into Asset DB

Use SQL escaping for all values. Preserve `first_seen` from the earliest existing record:

```bash
SAFE_VALUE=$(sql_escape "$VALUE")
SAFE_TYPE=$(sql_escape "$TYPE")
SAFE_TARGET=$(sql_escape "$TARGET")
SAFE_META=$(sql_escape "$METADATA")

sqlite3 db/assets.sqlite "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id)
SELECT '$SAFE_TARGET', '$SAFE_TYPE', '$SAFE_VALUE', '$SAFE_META', 'active', '$CHANGE_TYPE',
  COALESCE(
    (SELECT first_seen FROM assets WHERE target='$SAFE_TARGET' AND type='$SAFE_TYPE' AND value='$SAFE_VALUE' ORDER BY first_seen ASC LIMIT 1),
    datetime('now')
  ),
  datetime('now'),
  '$SCAN_ID';"
```

### 4. Update scan status

```bash
sqlite3 db/assets.sqlite "UPDATE scans SET finished_at=datetime('now'), status='done' WHERE id='$SCAN_ID';"
```

---

## Report Generation

### Create report directory

```bash
DATE=$(date +%Y%m%d)
# For --scope mode, use the scope filename instead of target
if [ -n "${SCOPE_FILE:-}" ]; then
  SCOPE_BASENAME=$(basename "${SCOPE_FILE}" .yaml)
  SCOPE_BASENAME=$(basename "${SCOPE_BASENAME}" .yml)
  REPORT_DIR="reports/${DATE}_scope_${SCOPE_BASENAME}"
else
  REPORT_DIR="reports/${DATE}_${TARGET}"
fi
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
| Email/DNS security checks | N |
| Newly detected (diff) | N |
| Gone (diff) | N |

## Email & DNS Security
| Check | Status | Details |
|-------|--------|---------|
| SPF | `good` / `critical` / `major` / `minor` | `v=spf1 ... -all` |
| DMARC | `good` / `major` / `minor` | `v=DMARC1; p=reject; rua=...` |
| DKIM | `found` / `not_found` | Selectors: `selector1`, `google` |
| DNSSEC | `good` / `major` / `informational` | DNSKEY + DS + AD flag |
| Dangling CNAME | `none` / `critical` | Takeover candidates |

## Newly Detected Assets (Diff)
| Type | Value | Details |
|------|-------|---------|
| ... | ... | ... |

## Risk Highlights
- Expiring or expired TLS certificates
- Dangerous open ports (e.g. 21, 23, 445, 3389)
- nuclei findings (active mode only)
- Subdomain takeover candidates (CNAME pointing to unclaimed resources)
- Missing or misconfigured SPF/DMARC records
- DNSSEC not enabled or broken chain
- Dangling CNAMEs pointing to decommissioned services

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
SLACK_PAYLOAD=$(cat <<EOF
{
  "blocks": [
    {
      "type": "header",
      "text": {"type": "plain_text", "text": "ASM Scan Complete: ${TARGET}"}
    },
    {
      "type": "section",
      "fields": [
        {"type": "mrkdwn", "text": "*Mode:* ${MODE}"},
        {"type": "mrkdwn", "text": "*Scan ID:* \`${SCAN_ID}\`"},
        {"type": "mrkdwn", "text": "*Subdomains:* ${N_SUBDOMAINS}"},
        {"type": "mrkdwn", "text": "*Public IPs:* ${N_IPS}"},
        {"type": "mrkdwn", "text": "*Services:* ${N_SERVICES}"},
        {"type": "mrkdwn", "text": "*New:* ${N_NEW}"},
        {"type": "mrkdwn", "text": "*Gone:* ${N_GONE}"}
      ]
    },
    {
      "type": "section",
      "text": {"type": "mrkdwn", "text": "Report: \`${REPORT_DIR}/report.md\`"}
    }
  ]
}
EOF
)

( set +x
  curl -s -X POST "$SLACK_WEBHOOK_URL" \
    -H "Content-Type: application/json" \
    -d "$SLACK_PAYLOAD"
)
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
