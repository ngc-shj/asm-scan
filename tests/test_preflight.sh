#!/bin/bash
# Test pre-flight checks
# Usage: bash tests/test_preflight.sh

set -euo pipefail

PASS=0
FAIL=0

assert_eq() {
  local desc="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    echo "  PASS: $desc"
    PASS=$((PASS + 1))
  else
    echo "  FAIL: $desc (expected='$expected', actual='$actual')"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Test 1: Schema applies to fresh DB ==="
TMPDB=$(mktemp /tmp/asm_preflight_XXXXXX.db)
TMPDIR=$(mktemp -d /tmp/asm_preflight_dir_XXXXXX)
trap 'rm -f "$TMPDB"; rm -rf "$TMPDIR"' EXIT

sqlite3 "$TMPDB" < db/schema.sql
TABLES=$(sqlite3 "$TMPDB" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
assert_eq "Fresh DB has 2 tables" "2" "$TABLES"

echo ""
echo "=== Test 2: Schema is idempotent ==="
sqlite3 "$TMPDB" < db/schema.sql
sqlite3 "$TMPDB" < db/schema.sql
TABLES2=$(sqlite3 "$TMPDB" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
assert_eq "3x apply still has 2 tables" "2" "$TABLES2"

echo ""
echo "=== Test 3: UUID generation fallback ==="
if command -v uuidgen >/dev/null 2>&1; then
  UUID=$(uuidgen | tr '[:upper:]' '[:lower:]')
  assert_eq "uuidgen produces valid UUID" "36" "${#UUID}"
elif command -v python3 >/dev/null 2>&1; then
  UUID=$(python3 -c "import uuid; print(uuid.uuid4())")
  assert_eq "python3 fallback produces valid UUID" "36" "${#UUID}"
else
  echo "  SKIP: Neither uuidgen nor python3 available"
fi

echo ""
echo "=== Test 4: Domain validation ==="
validate_domain() {
  local domain="$1"
  [[ "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]
}

validate_domain "example.com" && assert_eq "Valid domain accepted" "ok" "ok" || assert_eq "Valid domain accepted" "ok" "rejected"
validate_domain "sub.example.co.jp" && assert_eq "Valid subdomain accepted" "ok" "ok" || assert_eq "Valid subdomain accepted" "ok" "rejected"
validate_domain "a-b.example.com" && assert_eq "Hyphenated domain accepted" "ok" "ok" || assert_eq "Hyphenated domain accepted" "ok" "rejected"

# These should be rejected
validate_domain "'; DROP TABLE--" && assert_eq "SQLi payload rejected" "rejected" "accepted" || assert_eq "SQLi payload rejected" "rejected" "rejected"
validate_domain '$(id)' && assert_eq "Command injection rejected" "rejected" "accepted" || assert_eq "Command injection rejected" "rejected" "rejected"
validate_domain "../etc/passwd" && assert_eq "Path traversal rejected" "rejected" "accepted" || assert_eq "Path traversal rejected" "rejected" "rejected"
validate_domain "" && assert_eq "Empty string rejected" "rejected" "accepted" || assert_eq "Empty string rejected" "rejected" "rejected"

echo ""
echo "=== Test 5: SQL escaping ==="
sql_escape() {
  printf '%s' "$1" | sed "s/'/''/g"
}

ESCAPED=$(sql_escape "O'Reilly")
assert_eq "Single quote escaped" "O''Reilly" "$ESCAPED"

ESCAPED2=$(sql_escape "normal.com")
assert_eq "No-op for safe string" "normal.com" "$ESCAPED2"

echo ""
echo "=== Test 6: IP validation (extended) ==="
validate_ip() {
  local ip="$1"
  if [[ "$ip" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.|100\.(6[4-9]|[7-9][0-9]|1[0-2][0-7])\.|198\.1[89]\.|198\.51\.100\.|203\.0\.113\.) ]] \
     || [[ "$ip" =~ : ]]; then
    return 1
  fi
  return 0
}

# Public IPs — should be accepted
validate_ip "8.8.8.8" && assert_eq "Public IP 8.8.8.8 accepted" "ok" "ok" || assert_eq "Public IP 8.8.8.8 accepted" "ok" "rejected"
validate_ip "1.1.1.1" && assert_eq "Public IP 1.1.1.1 accepted" "ok" "ok" || assert_eq "Public IP 1.1.1.1 accepted" "ok" "rejected"

# RFC1918 — should be rejected
validate_ip "10.0.0.1" && assert_eq "RFC1918 10.x rejected" "rejected" "accepted" || assert_eq "RFC1918 10.x rejected" "rejected" "rejected"
validate_ip "192.168.1.1" && assert_eq "RFC1918 192.168.x rejected" "rejected" "accepted" || assert_eq "RFC1918 192.168.x rejected" "rejected" "rejected"
validate_ip "172.16.0.1" && assert_eq "RFC1918 172.16.x rejected" "rejected" "accepted" || assert_eq "RFC1918 172.16.x rejected" "rejected" "rejected"

# Loopback, link-local
validate_ip "127.0.0.1" && assert_eq "Loopback rejected" "rejected" "accepted" || assert_eq "Loopback rejected" "rejected" "rejected"
validate_ip "169.254.169.254" && assert_eq "Link-local/IMDS rejected" "rejected" "accepted" || assert_eq "Link-local/IMDS rejected" "rejected" "rejected"

# CGNAT (RFC6598)
validate_ip "100.64.0.1" && assert_eq "CGNAT 100.64.x rejected" "rejected" "accepted" || assert_eq "CGNAT 100.64.x rejected" "rejected" "rejected"
validate_ip "100.127.255.1" && assert_eq "CGNAT 100.127.x rejected" "rejected" "accepted" || assert_eq "CGNAT 100.127.x rejected" "rejected" "rejected"

# Benchmark (RFC2544)
validate_ip "198.18.0.1" && assert_eq "Benchmark 198.18.x rejected" "rejected" "accepted" || assert_eq "Benchmark 198.18.x rejected" "rejected" "rejected"

# Documentation (RFC5737)
validate_ip "198.51.100.1" && assert_eq "TEST-NET-2 rejected" "rejected" "accepted" || assert_eq "TEST-NET-2 rejected" "rejected" "rejected"
validate_ip "203.0.113.1" && assert_eq "TEST-NET-3 rejected" "rejected" "accepted" || assert_eq "TEST-NET-3 rejected" "rejected" "rejected"

# IPv6 — should be rejected
validate_ip "::1" && assert_eq "IPv6 loopback rejected" "rejected" "accepted" || assert_eq "IPv6 loopback rejected" "rejected" "rejected"
validate_ip "fe80::1" && assert_eq "IPv6 link-local rejected" "rejected" "accepted" || assert_eq "IPv6 link-local rejected" "rejected" "rejected"
validate_ip "fd00::1" && assert_eq "IPv6 ULA rejected" "rejected" "accepted" || assert_eq "IPv6 ULA rejected" "rejected" "rejected"

echo ""
echo "=== Test 7: Mode validation ==="
validate_mode() {
  local mode="$1"
  [[ "$mode" == "passive" || "$mode" == "active" ]]
}

validate_mode "passive" && assert_eq "passive mode accepted" "ok" "ok" || assert_eq "passive mode accepted" "ok" "rejected"
validate_mode "active" && assert_eq "active mode accepted" "ok" "ok" || assert_eq "active mode accepted" "ok" "rejected"
validate_mode "aggressive" && assert_eq "invalid mode rejected" "rejected" "accepted" || assert_eq "invalid mode rejected" "rejected" "rejected"
validate_mode "" && assert_eq "empty mode rejected" "rejected" "accepted" || assert_eq "empty mode rejected" "rejected" "rejected"
validate_mode "passive; rm -rf /" && assert_eq "injection in mode rejected" "rejected" "accepted" || assert_eq "injection in mode rejected" "rejected" "rejected"

echo ""
echo "=== Test 8: Scope path validation ==="
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)

validate_scope_path() {
  local path="$1"
  local resolved
  resolved=$(realpath "$path" 2>/dev/null || python3 -c "import os; print(os.path.realpath('$path'))" 2>/dev/null)
  if [ -z "$resolved" ]; then
    return 1
  fi
  if [[ "$resolved" != "$REPO_ROOT"/* ]]; then
    return 1
  fi
  if [[ ! "$path" =~ \.(yaml|yml)$ ]]; then
    return 1
  fi
  return 0
}

# Valid scope paths (use paths relative to repo root)
touch "$REPO_ROOT/test_scope.yaml"
touch "$REPO_ROOT/test_scope.yml"
validate_scope_path "$REPO_ROOT/test_scope.yaml" && assert_eq "absolute scope.yaml accepted" "ok" "ok" || assert_eq "absolute scope.yaml accepted" "ok" "rejected"
validate_scope_path "$REPO_ROOT/test_scope.yml" && assert_eq "absolute scope.yml accepted" "ok" "ok" || assert_eq "absolute scope.yml accepted" "ok" "rejected"
rm -f "$REPO_ROOT/test_scope.yaml" "$REPO_ROOT/test_scope.yml"

# Invalid paths
validate_scope_path "/etc/passwd.yaml" && assert_eq "/etc/passwd.yaml rejected" "rejected" "accepted" || assert_eq "/etc/passwd.yaml rejected" "rejected" "rejected"
validate_scope_path "../../etc/shadow.yaml" && assert_eq "path traversal rejected" "rejected" "accepted" || assert_eq "path traversal rejected" "rejected" "rejected"
validate_scope_path "scope.json" && assert_eq "non-yaml extension rejected" "rejected" "accepted" || assert_eq "non-yaml extension rejected" "rejected" "rejected"
validate_scope_path "scope.txt" && assert_eq "txt extension rejected" "rejected" "accepted" || assert_eq "txt extension rejected" "rejected" "rejected"

echo ""
echo "================================"
echo "Results: $PASS passed, $FAIL failed"
echo "================================"
exit "$FAIL"
