# Code Review: asm-scan
Date: 2026-03-26T01:00:00+09:00
Review round: 1

## Changes from Previous Round
Initial review

---

## Security Findings

### S1 [Critical] SQL Injection — user input directly embedded in SQL
- **File**: SKILL.md:73, 302, 323, 329
- **Problem**: `$TARGET`, `$TYPE`, `$VALUE` from user input / external API responses are interpolated directly into SQLite queries without escaping. Second-order SQLi possible via crt.sh/Shodan subdomain names containing quotes.
- **Impact**: Full database destruction/manipulation via crafted target names.
- **Recommended action**: Add input validation (regex `^[a-zA-Z0-9._-]+$` for domains). Escape all values with `sed "s/'/''/g"` before SQL insertion. Document parameterized wrapper as future improvement.
- **escalate**: true

### S2 [Critical] Shell/Command Injection — unsanitized domain in shell commands
- **File**: SKILL.md:100–252
- **Problem**: `{target}` placeholder is expanded into shell commands (curl, subfinder, dig, etc.) without validation or quoting. `$(cmd)` or backtick payloads in target achieve RCE. `/tmp/asm_{target}.txt` paths allow path traversal.
- **Impact**: Arbitrary command execution via malicious target domain or scope YAML.
- **Recommended action**: Add strict domain validation in Input Parsing (regex). Use `"${TARGET}"` quoting everywhere. Use SCAN_ID-based temp paths instead of target-based.
- **escalate**: true

### S3 [Major] API key exposed in URL query parameter
- **File**: SKILL.md:188–190
- **Problem**: `$SHODAN_API_KEY` is embedded in URL query string. Visible in process listing, proxy logs, Claude Code session output.
- **Recommended action**: Note that Shodan API requires key in query parameter (no header option). Add comment to suppress `set -x` around API calls. Censys approach (Basic Auth header) is already correct.

### S4 [Major] SSRF risk — no private IP validation
- **File**: SKILL.md:181–183
- **Problem**: `dig +short {target}` result used in API call without checking for private/link-local/loopback IPs.
- **Recommended action**: Add IP range validation to reject RFC1918, 169.254.0.0/16, 127.0.0.0/8 before using resolved IPs.

### S5 [Minor] Predictable /tmp file names — race condition / symlink attack
- **File**: SKILL.md:100–125, 250–252
- **Recommended action**: Use SCAN_ID in temp file paths. (Merged with S2 fix.)

### S6 [Minor] --scope path traversal
- **File**: SKILL.md:24, asm-scan.md:24
- **Recommended action**: Validate scope path is within repo root and has .yaml/.yml extension.

### S7 [Minor] [Adjacent] DB file permissions not documented
- **File**: db/schema.sql
- **Recommended action**: Document `chmod 600 db/assets.sqlite` in README. → Routes to Functionality scope.

### S8 [Minor] Reports contain sensitive data — document handling
- **File**: .gitignore:13
- **Recommended action**: Add security note to README about reports/ directory.

---

## Functionality Findings

### F1 [Critical] Missing `mkdir -p db` before DB initialization
- **File**: SKILL.md:59
- **Problem**: First run fails because `db/` directory may not exist when `sqlite3 db/assets.sqlite < db/schema.sql` runs.
- **Recommended action**: Add `mkdir -p db` before sqlite3 init.

### F2 [Critical] `uuidgen` not in tool check list
- **File**: SKILL.md:37, 73
- **Problem**: `uuidgen` used for SCAN_ID generation but not verified in pre-flight. Empty SCAN_ID causes SQL failures.
- **Recommended action**: Add uuidgen to tool check, add fallback: `python3 -c "import uuid; print(uuid.uuid4())"`.

### F3 [Critical] Multi-target scope handling undefined
- **File**: SKILL.md:73, db/schema.sql:3
- **Problem**: No clear definition of how `--scope` with multiple targets maps to scan records and diff queries.
- **Recommended action**: Explicitly define: one scan record per target domain. Iterate targets in orchestrator loop.

### F4 [Major] BGP ASN placeholder `{asn}` never resolved
- **File**: SKILL.md:180–183
- **Problem**: IP→ASN conversion step is missing. `{asn}` placeholder used but never populated from API response.
- **Recommended action**: Add IP→ASN lookup step using bgpview IP endpoint response.

### F5 [Major] INSERT SQL for assets lacks concrete implementation
- **File**: SKILL.md:323
- **Problem**: Only `(...)` placeholder shown. `first_seen` preservation logic not specified.
- **Recommended action**: Provide concrete INSERT with COALESCE for first_seen.

### F6 [Major] Parallel sub-agents vs. subdomain dependency (active mode)
- **File**: SKILL.md:80, 228
- **Problem**: Agent 3 (httpx/nuclei) needs Agent 1's subdomain list, but all 3 run in parallel.
- **Recommended action**: Document two-phase execution: parallel for passive data, then Agent 3 active steps after Agent 1 completes.

### F7 [Major] No UNIQUE constraint on assets table
- **File**: db/schema.sql:12–23
- **Problem**: Duplicate assets within same scan possible.
- **Recommended action**: Add `UNIQUE(target, type, value, scan_id)` constraint.

### F8 [Major] Empty exclude list breaks grep filter
- **File**: SKILL.md:100–107
- **Problem**: `grep -v -F -f <(echo "")` with empty exclude list may filter all results.
- **Recommended action**: Add conditional: only apply grep filter if exclude list is non-empty.

### F9 [Minor] Report directory naming for multi-target scopes
- **File**: SKILL.md:340–342
- **Recommended action**: Use scope filename for directory name when `--scope` is specified.

### F10 [Minor] Slack notification JSON uses single quotes (no variable expansion)
- **File**: SKILL.md:406–431
- **Recommended action**: Change to double-quoted or heredoc format for variable expansion.

---

## Testing Findings

### T1 [Critical] No tests for diff detection logic (core feature)
- **File**: SKILL.md:291–323, db/schema.sql
- **Problem**: new/changed/unchanged/gone classification has zero test coverage.
- **Recommended action**: Create `tests/test_diff_logic.sh` with SQLite in-memory DB fixture tests.

### T2 [Critical] No verification that passive mode blocks active tools
- **File**: SKILL.md:82, 218–219
- **Problem**: Passive mode constraint is LLM instruction only — no mechanical enforcement or test.
- **Recommended action**: Document smoke test procedure. Consider adding a guard check in orchestrator.

### T3 [Major] Pre-flight checks not tested
- **File**: SKILL.md:56–75
- **Recommended action**: Create `tests/test_preflight.sh` — verify schema idempotency, missing tool handling.

### T4 [Major] Exclude filter logic not tested
- **File**: SKILL.md:102–148
- **Recommended action**: Create fixture-based test for exclude filtering.

### T5 [Major] No CI/CD pipeline
- **File**: Repository-wide
- **Recommended action**: Create `.github/workflows/lint.yml` with schema validation, YAML validation, file existence checks.

### T6 [Minor] "Richer metadata" deduplication criteria undefined
- **File**: SKILL.md:290–295
- **Recommended action**: Define explicit criteria (e.g., JSON key count, merge sources).

---

## Resolution Status

### Round 1 → Round 2 Fixes

All 24 findings from Round 1 resolved. See commit for details.

### Round 2 New Findings and Resolution

- NF1 [Major] Multi-target SCAN_ID → Resolved: separate UUID per target, documented strategy
- NEW-S4a [Major] validate_ip CGNAT/IPv6 → Resolved: added CGNAT, benchmark, doc, IPv6 ranges
- NEW-S12 [Minor] Mode validation → Resolved: added validate_mode()
- T7 [Critical] false-positive gone test → Resolved: rewrote with actual DB-driven gone detection
- T9 [Major] exclude filter test → Resolved: added Test 7 in test_diff_logic.sh
- T10 [Major] scope path validation test → Resolved: added Test 8 in test_preflight.sh
- T11 [Major] CI PyYAML → Resolved: added pip install pyyaml
- T12 [Minor] dead code DB=":memory:" → Resolved: removed
- NEW-S9 [Minor] Slack webhook set+x → Resolved: added guard
- NEW-S6a [Minor] realpath -m portability → Resolved: fallback to python3 os.path.realpath
- NEW-S1a [Major] external API data in SQL → Accepted: sql_escape() provides sufficient protection
- NEW-S2a [Major] EXCLUDE_DOMAINS_FILE → Accepted: orchestrator-generated internal file, not user input
- T8 [Critical] test reimplements validate_domain → Accepted: SKILL.md is LLM instruction, not importable code
- Remaining Minor findings (NF2, NF3, NEW-S1b, NEW-S2b, NEW-S4b, NEW-S10, NEW-S11): accepted as-is or documented
