# Plan: add-email-dns-security

## Objective

Extend the ASM scanner with email security and DNS security checks that can run in passive mode. These checks provide high-value security insights without requiring direct connections to target hosts.

## Requirements

### Functional Requirements
1. **Email security checks** — Query and evaluate SPF, DKIM, DMARC records
2. **DNS security checks** — Verify DNSSEC validation status, detect dangling CNAMEs (subdomain takeover candidates)
3. All new checks must work in passive mode (DNS queries only)
4. Results must be stored in the existing Asset DB using the existing free-text `type` column (values: `email_security`, `dns_security`)
5. Results must appear in the generated report under a new "Email & DNS Security" section
6. Risk highlights must flag misconfigurations
7. Summary table must include an "Email/DNS security checks" count row

### Non-functional Requirements
- Uses `dig` for DNS queries. If `dig` is unavailable, skip these checks with a warning (same pattern as other optional tools).
- Add `dig` to the tool check list in Pre-flight Checks (specific line: `for tool in subfinder dnsx ... dig; do`).
- Follow existing SKILL.md patterns for sub-agent instructions.
- All DNS record values stored in DB or rendered in reports must be sanitized (`sql_escape()` for DB, code blocks for Markdown).

## Technical Approach

### Asset DB compatibility
The `assets.type` column is free-text (`TEXT NOT NULL`). New values `email_security` and `dns_security` require no schema migration. Update `db/schema.sql` comments to document all valid type values.

### Sub-agent changes
Add a new section to **Sub-agent 1 (DNS/Subdomain)** since these are all DNS-based queries. No new sub-agent needed.

### Dangling CNAME data dependency
Sub-agent 1 already resolves CNAMEs via `dnsx -cname`. The dangling CNAME check runs **after** the CNAME resolution step within the same sub-agent, using the output from `/tmp/asm_${SCAN_ID}_dns.json`. This is an intra-agent dependency, not a cross-agent one.

### Checks to implement

#### 1. SPF Record Check
```bash
# Extract only SPF records — filter strictly for v=spf1
SPF_RECORDS=$(dig TXT "${TARGET}" +short 2>/dev/null | tr -d '"' | grep '^v=spf1')
SPF_COUNT=$(printf '%s\n' "$SPF_RECORDS" | grep -c '^v=spf1' || true)
```
Evaluate:
- Missing SPF (`SPF_COUNT == 0`) → Critical risk (email spoofing possible)
- Multiple SPF records (`SPF_COUNT > 1`) → Major risk (RFC 7208 violation)
- Contains `+all` or `?all` → Major risk (permissive policy)
- Contains `~all` → Minor risk (soft fail, monitoring)
- Contains `-all` → Good (hard fail)

#### 2. DMARC Record Check
```bash
DMARC_RECORD=$(dig TXT "_dmarc.${TARGET}" +short 2>/dev/null | tr -d '"' | grep '^v=DMARC1')
```
Evaluate:
- Missing DMARC → Major risk
- `p=none` → Minor risk (monitoring only, no enforcement)
- `p=quarantine` or `p=reject` → Good
- Missing `rua` tag → Minor (no aggregate reporting configured)

#### 3. DKIM Selector Discovery (best-effort)
```bash
# Check common selectors — this is inherently incomplete
for selector in default google selector1 selector2 s1 s2 k1 mail dkim; do
  RESULT=$(dig TXT "${selector}._domainkey.${TARGET}" +short 2>/dev/null | tr -d '"')
  if [ -n "$RESULT" ] && echo "$RESULT" | grep -q "^v=DKIM1"; then
    echo "Found DKIM: selector=$selector"
    # Store with sql_escape() when inserting to DB
    SAFE_RESULT=$(sql_escape "$RESULT")
  fi
done
```
Evaluate:
- No selectors found → Informational only (may use uncommon selector name)
- DKIM record found → Record key type, selector name, and key length

**Note**: DKIM discovery is best-effort. Only common selectors are checked. Full DKIM discovery requires email header analysis or DNS zone access, which is out of scope.

#### 4. DNSSEC Validation
```bash
# Query with +dnssec to check AD (Authenticated Data) flag
DNSSEC_RESPONSE=$(dig A "${TARGET}" +dnssec 2>/dev/null)
AD_FLAG=$(echo "$DNSSEC_RESPONSE" | grep -c "flags:.*ad" || true)
DNSKEY=$(dig DNSKEY "${TARGET}" +short 2>/dev/null)
DS=$(dig DS "${TARGET}" +short 2>/dev/null)
```
Evaluate:
- No DNSKEY and no DS → DNSSEC not enabled (Informational)
- DNSKEY present but no DS → Broken DNSSEC chain (Major risk — DS missing at parent)
- AD flag present → DNSSEC is validating correctly (Good)
- DNSKEY + DS present but no AD flag → Informational (resolver may not validate DNSSEC; not a domain misconfiguration)

**Note**: The AD flag depends on the resolver supporting DNSSEC validation. Public resolvers like 8.8.8.8 and 1.1.1.1 support it. If using a non-validating resolver, DNSKEY + DS presence without AD is expected and should not be flagged as a risk.

#### 5. Dangling CNAME Detection
After dnsx resolution (step 4 in existing Sub-agent 1), parse CNAME records:
```bash
# Extract CNAMEs from dnsx JSON output
jq -r 'select(.cname != null) | .cname[]' "/tmp/asm_${SCAN_ID}_dns.json" 2>/dev/null | while read -r cname; do
  # Validate CNAME target before passing to dig
  if ! validate_domain "$cname"; then
    echo "WARNING: Skipping invalid CNAME target: $cname" >&2
    continue
  fi
  # Check both A and AAAA to avoid false positives on IPv6-only hosts
  RESOLVE_A=$(dig A "$cname" +short 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
  RESOLVE_AAAA=$(dig AAAA "$cname" +short 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' | head -1)
  if [ -z "$RESOLVE_A" ] && [ -z "$RESOLVE_AAAA" ]; then
    echo "DANGLING: $cname (no A/AAAA records — potential subdomain takeover)"
  fi
done
```

Known vulnerable CNAME patterns to flag:
- `*.github.io` → GitHub Pages
- `*.herokuapp.com` → Heroku
- `*.s3.amazonaws.com` or `*.s3-*.amazonaws.com` → S3
- `*.azurewebsites.net` → Azure
- `*.cloudfront.net` → CloudFront
- `*.pantheon.io` → Pantheon
- `*.ghost.io` → Ghost

### Error handling for `dig`
- `dig` timeout or SERVFAIL → Skip the check, add warning "DNS query failed for {record type}"
- NXDOMAIN → Treat as "record not found" (not an error)
- `dig` not installed → Skip all email/DNS security checks, add warning to report
- Truncated responses → Use `+tcp` fallback for large TXT records (SPF/DKIM). The `$TARGET` value used in `+tcp` fallback is the same `validate_domain()`-verified value.

### Report output safety
All DNS record values rendered in the Markdown report must be wrapped in backtick code spans or code blocks to prevent Markdown injection or display corruption from unexpected characters in TXT records.

## Implementation Steps

1. Update `db/schema.sql` — add comments documenting new valid type values (`email_security`, `dns_security`)
2. Update `.claude/skills/asm-agent/SKILL.md`:
   a. Add `dig` to Pre-flight tool check: `for tool in subfinder dnsx httpx nuclei rdap whois uuidgen sqlite3 jq curl dig; do`
   b. Add email/DNS security steps to Sub-agent 1 instructions (after existing step 5)
   c. Add evaluation criteria for each check
   d. Define output format for new asset types (with `sql_escape()` for all values)
   e. Update report template: add "Email & DNS Security" section, add `| Email/DNS security checks | N |` to Summary table
   f. Update risk highlights to include email/DNS findings
   g. Specify that all DNS record values in reports use backtick code formatting
3. Create `tests/test_email_dns.sh` — dedicated test file for email/DNS evaluation logic (see Testing Strategy)
4. Update `.github/workflows/ci.yml` — add `Run email/DNS security tests` step. **Steps 3 and 4 must be in the same commit** to avoid CI failure from a missing test file.
5. Update `README.md` — document new checks in Architecture table

## Testing Strategy

### Approach
Since SKILL.md is an LLM instruction document (not importable code), evaluation logic is tested by reimplementing the same shell functions in the test file. This follows the existing pattern used in `test_preflight.sh` (which reimplements `validate_domain`, `validate_ip`, etc.).

To prevent implementation drift, each test function includes a comment referencing the corresponding SKILL.md section.

### Test file: `tests/test_email_dns.sh`

**SPF evaluation tests:**
- `SPF_RECORDS=""` (empty string) → Missing SPF, Critical
- `SPF_RECORDS="\n"` (newline only) → Missing SPF, Critical
- `SPF_RECORDS="v=spf1 -all"` → Good
- `SPF_RECORDS="v=spf1 ~all"` → Minor risk
- `SPF_RECORDS="v=spf1 +all"` → Major risk
- `SPF_RECORDS="v=spf1 ?all"` → Major risk
- Two `v=spf1` records → Major risk (multiple)

**DMARC evaluation tests:**
- Missing DMARC → Major risk
- `v=DMARC1; p=none` → Minor risk
- `v=DMARC1; p=quarantine` → Good
- `v=DMARC1; p=reject` → Good
- `v=DMARC1; p=reject; rua=...` → Good with reporting
- `v=DMARC1; p=reject` (no rua) → Minor (no reporting)
- `v=DMARC1; p=none` (no rua) → Minor + Minor (worst combo: no enforcement, no reporting)

**DKIM evaluation tests:**
- `RESULT=""` → Not found (informational)
- `RESULT="v=DKIM1; k=rsa; p=MIGf..."` → Found, valid
- `RESULT="some random text"` → Not a valid DKIM record, skip

**DNSSEC evaluation tests:**
- No DNSKEY, no DS → Not enabled (Informational)
- DNSKEY present, no DS → Broken chain (Major)
- AD flag present → Good
- DNSKEY + DS present, no AD → Informational (resolver issue)

**Dangling CNAME tests (with dig mocked):**
- Mock `dig` as a shell function to return predictable results
- CNAME target resolves → Not dangling
- CNAME target returns empty (NXDOMAIN) → Dangling detected
- CNAME matches `*.github.io` pattern → Flag as vulnerable service
- Invalid CNAME (fails validate_domain) → Skipped with warning

### CI integration
Add to `.github/workflows/ci.yml`:
```yaml
- name: Run email/DNS security tests
  run: bash tests/test_email_dns.sh
```

## Considerations & Constraints

- **DKIM selector discovery is best-effort** — only common selectors are checked. This is clearly documented as informational, not a security finding.
- **DNSSEC AD flag depends on resolver** — public resolvers (8.8.8.8, 1.1.1.1) validate DNSSEC. Non-validating resolvers will not set AD. This is documented and does not produce false risk ratings.
- **`dig` availability** — standard on macOS and most Linux distros. If missing, all email/DNS checks are skipped gracefully with a warning.
- **Input sanitization** — all CNAME targets validated with `validate_domain()` before `dig`. All values sanitized with `sql_escape()` before DB insertion. Report output uses code formatting.
- **`dig` output filtering** — When capturing IPs from `dig +short`, filter with `grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'` to strip non-IP output (comments, errors, newlines).
- **`+tcp` fallback trigger** — Use `+tcp` when the response has TC (truncation) flag set. Check with `dig ... | grep -c 'flags:.*tc'`.
- **DNSSEC test function signature** — Evaluation functions should accept `AD_FLAG` (integer 0 or 1), `DNSKEY` (string, empty if absent), `DS` (string, empty if absent) as inputs and return a severity string.
- **Out of scope**: MTA-STS, BIMI, TLSRPT, CAA records, DANE/TLSA (can be added in future iterations).
