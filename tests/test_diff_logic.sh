#!/bin/bash
# Test diff detection logic using SQLite
# Usage: bash tests/test_diff_logic.sh

set -euo pipefail

PASS=0
FAIL=0

DB=$(mktemp /tmp/asm_test_XXXXXX.db)
trap 'rm -f "$DB"' EXIT

sql() {
  sqlite3 "$DB" "$1"
}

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

echo "=== Initializing schema ==="
sqlite3 "$DB" < db/schema.sql

echo ""
echo "=== Test 1: First scan — all assets should be 'new' ==="
SCAN1="11111111-1111-1111-1111-111111111111"
sql "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN1', 'example.com', 'passive', datetime('now'), 'done');"
sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id) VALUES ('example.com', 'subdomain', 'api.example.com', '{\"source\":\"crt.sh\"}', 'active', 'new', datetime('now'), datetime('now'), '$SCAN1');"
sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id) VALUES ('example.com', 'ip', '1.2.3.4', '{\"asn\":\"AS12345\"}', 'active', 'new', datetime('now'), datetime('now'), '$SCAN1');"

ASSET_COUNT=$(sql "SELECT COUNT(*) FROM assets WHERE scan_id='$SCAN1' AND change_type='new';")
assert_eq "All first-scan assets are 'new'" "2" "$ASSET_COUNT"

echo ""
echo "=== Test 2: Second scan with same assets — should be 'unchanged' ==="
SCAN2="22222222-2222-2222-2222-222222222222"
sql "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN2', 'example.com', 'passive', datetime('now'), 'done');"

# Simulate diff detection: check if asset exists in previous scan
PREV_META=$(sql "SELECT metadata FROM assets WHERE target='example.com' AND type='subdomain' AND value='api.example.com' AND scan_id != '$SCAN2' ORDER BY last_seen DESC LIMIT 1;")
CURRENT_META='{"source":"crt.sh"}'
if [ "$PREV_META" = "$CURRENT_META" ]; then
  CHANGE="unchanged"
else
  CHANGE="changed"
fi
assert_eq "Same metadata → unchanged" "unchanged" "$CHANGE"

# Insert with preserved first_seen
sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id)
SELECT 'example.com', 'subdomain', 'api.example.com', '$CURRENT_META', 'active', '$CHANGE',
  COALESCE((SELECT first_seen FROM assets WHERE target='example.com' AND type='subdomain' AND value='api.example.com' ORDER BY first_seen ASC LIMIT 1), datetime('now')),
  datetime('now'), '$SCAN2';"

# Verify first_seen is preserved from scan1
FIRST_SEEN_1=$(sql "SELECT first_seen FROM assets WHERE scan_id='$SCAN1' AND value='api.example.com';")
FIRST_SEEN_2=$(sql "SELECT first_seen FROM assets WHERE scan_id='$SCAN2' AND value='api.example.com';")
assert_eq "first_seen preserved across scans" "$FIRST_SEEN_1" "$FIRST_SEEN_2"

echo ""
echo "=== Test 3: Changed metadata → 'changed' ==="
SCAN3="33333333-3333-3333-3333-333333333333"
sql "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN3', 'example.com', 'passive', datetime('now'), 'done');"

PREV_META2=$(sql "SELECT metadata FROM assets WHERE target='example.com' AND type='subdomain' AND value='api.example.com' AND scan_id != '$SCAN3' ORDER BY last_seen DESC LIMIT 1;")
NEW_META='{"source":"crt.sh","a_records":["5.6.7.8"]}'
if [ "$PREV_META2" = "$NEW_META" ]; then
  CHANGE3="unchanged"
else
  CHANGE3="changed"
fi
assert_eq "Different metadata → changed" "changed" "$CHANGE3"

echo ""
echo "=== Test 4: Asset missing in new scan → 'gone' ==="
SCAN4="44444444-4444-4444-4444-444444444444"
sql "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN4', 'example.com', 'passive', datetime('now'), 'done');"

# Get all active asset values from the latest completed scan (before SCAN4)
PREV_SCAN_ID=$(sql "SELECT id FROM scans WHERE target='example.com' AND status='done' AND id != '$SCAN4' ORDER BY finished_at DESC LIMIT 1;")
PREV_ASSET_VALUES=$(sql "SELECT value FROM assets WHERE target='example.com' AND status='active' AND scan_id='$PREV_SCAN_ID';")

# Simulate current scan results: only api.example.com found (1.2.3.4 is missing)
CURRENT_SCAN_VALUES="api.example.com"

# Detect gone assets by comparing DB query results against current scan
GONE_COUNT=0
while IFS= read -r prev_value; do
  [ -z "$prev_value" ] && continue
  if ! echo "$CURRENT_SCAN_VALUES" | grep -qF "$prev_value"; then
    GONE_COUNT=$((GONE_COUNT + 1))
    # Mark as gone in DB
    sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id)
    SELECT target, type, value, metadata, 'gone', 'gone',
      first_seen, datetime('now'), '$SCAN4'
    FROM assets WHERE target='example.com' AND value='$prev_value' AND scan_id='$PREV_SCAN_ID';"
  fi
done <<< "$PREV_ASSET_VALUES"

assert_eq "One asset detected as gone" "1" "$GONE_COUNT"

# Verify the gone asset is 1.2.3.4 (the IP)
GONE_VALUE=$(sql "SELECT value FROM assets WHERE scan_id='$SCAN4' AND change_type='gone';")
assert_eq "Gone asset is 1.2.3.4" "1.2.3.4" "$GONE_VALUE"

# Verify gone asset has status='gone'
GONE_STATUS=$(sql "SELECT status FROM assets WHERE scan_id='$SCAN4' AND value='1.2.3.4';")
assert_eq "Gone asset status is 'gone'" "gone" "$GONE_STATUS"

echo ""
echo "=== Test 5: Schema idempotency (apply twice) ==="
sqlite3 "$DB" < db/schema.sql
TABLES=$(sql "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
assert_eq "Schema applied twice without error, tables exist" "2" "$TABLES"

echo ""
echo "=== Test 6: UNIQUE constraint prevents duplicates ==="
SCAN5="55555555-5555-5555-5555-555555555555"
sql "INSERT INTO scans (id, target, mode, started_at, status) VALUES ('$SCAN5', 'test.com', 'passive', datetime('now'), 'done');"
sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id) VALUES ('test.com', 'subdomain', 'a.test.com', '{}', 'active', 'new', datetime('now'), datetime('now'), '$SCAN5');"

# Try inserting duplicate — should fail
if sql "INSERT INTO assets (target, type, value, metadata, status, change_type, first_seen, last_seen, scan_id) VALUES ('test.com', 'subdomain', 'a.test.com', '{}', 'active', 'new', datetime('now'), datetime('now'), '$SCAN5');" 2>/dev/null; then
  assert_eq "UNIQUE constraint rejects duplicate" "rejected" "accepted"
else
  assert_eq "UNIQUE constraint rejects duplicate" "rejected" "rejected"
fi

echo ""
echo "=== Test 7: Exclude filter logic ==="
TMPDIR=$(mktemp -d /tmp/asm_exclude_test_XXXXXX)
trap 'rm -rf "$TMPDIR" "$DB"' EXIT

# Create a subdomain list
cat > "$TMPDIR/subdomains.txt" <<'SUBS'
api.example.com
internal.example.com
www.example.com
admin.example.com
SUBS

# Create an exclude list
cat > "$TMPDIR/exclude.txt" <<'EXCL'
internal.example.com
admin.example.com
EXCL

# Apply exclude filter (same logic as SKILL.md)
EXCLUDE_DOMAINS_FILE="$TMPDIR/exclude.txt"
if [ -n "${EXCLUDE_DOMAINS_FILE}" ] && [ -s "${EXCLUDE_DOMAINS_FILE}" ]; then
  grep -v -F -f "${EXCLUDE_DOMAINS_FILE}" "$TMPDIR/subdomains.txt" \
    > "$TMPDIR/filtered.txt"
else
  cp "$TMPDIR/subdomains.txt" "$TMPDIR/filtered.txt"
fi

FILTERED_COUNT=$(wc -l < "$TMPDIR/filtered.txt" | tr -d ' ')
assert_eq "Exclude filter removes 2 domains" "2" "$FILTERED_COUNT"

# Verify excluded domains are not present
if grep -qF "internal.example.com" "$TMPDIR/filtered.txt"; then
  assert_eq "internal.example.com excluded" "excluded" "present"
else
  assert_eq "internal.example.com excluded" "excluded" "excluded"
fi

# Test with empty exclude list
EMPTY_EXCLUDE="$TMPDIR/empty_exclude.txt"
touch "$EMPTY_EXCLUDE"
if [ -n "${EMPTY_EXCLUDE}" ] && [ -s "${EMPTY_EXCLUDE}" ]; then
  grep -v -F -f "${EMPTY_EXCLUDE}" "$TMPDIR/subdomains.txt" > "$TMPDIR/no_filter.txt"
else
  cp "$TMPDIR/subdomains.txt" "$TMPDIR/no_filter.txt"
fi
NO_FILTER_COUNT=$(wc -l < "$TMPDIR/no_filter.txt" | tr -d ' ')
assert_eq "Empty exclude list keeps all domains" "4" "$NO_FILTER_COUNT"

echo ""
echo "================================"
echo "Results: $PASS passed, $FAIL failed"
echo "================================"
exit "$FAIL"
