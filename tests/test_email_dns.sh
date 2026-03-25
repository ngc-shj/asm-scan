#!/bin/bash
# Test email security and DNS security evaluation logic
# Mirrors evaluation logic from SKILL.md Sub-agent 1, steps 6-7
# Usage: bash tests/test_email_dns.sh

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

# --- SPF evaluation (SKILL.md Sub-agent 1, step 6a) ---
eval_spf() {
  local spf_records="$1"
  local spf_count
  spf_count=$(printf '%s\n' "$spf_records" | grep -c '^v=spf1' || true)

  if [ "$spf_count" -eq 0 ]; then
    echo "critical"
  elif [ "$spf_count" -gt 1 ]; then
    echo "major_multiple"
  elif echo "$spf_records" | grep -qE '\+all|\?all'; then
    echo "major_permissive"
  elif echo "$spf_records" | grep -q '~all'; then
    echo "minor"
  elif echo "$spf_records" | grep -q '\-all'; then
    echo "good"
  else
    echo "informational"
  fi
}

echo "=== Test 1: SPF evaluation ==="
assert_eq "Missing SPF → critical" "critical" "$(eval_spf "")"
assert_eq "Newline only → critical" "critical" "$(eval_spf $'\n')"
assert_eq "SPF -all → good" "good" "$(eval_spf "v=spf1 include:_spf.google.com -all")"
assert_eq "SPF ~all → minor" "minor" "$(eval_spf "v=spf1 include:example.com ~all")"
assert_eq "SPF +all → major" "major_permissive" "$(eval_spf "v=spf1 +all")"
assert_eq "SPF ?all → major" "major_permissive" "$(eval_spf "v=spf1 ?all")"
MULTI_SPF=$(printf 'v=spf1 -all\nv=spf1 include:other.com -all')
assert_eq "Multiple SPF → major" "major_multiple" "$(eval_spf "$MULTI_SPF")"
assert_eq "SPF no mechanism → informational" "informational" "$(eval_spf "v=spf1")"

# --- DMARC evaluation (SKILL.md Sub-agent 1, step 6b) ---
eval_dmarc() {
  local dmarc_record="$1"

  if [ -z "$dmarc_record" ] || ! echo "$dmarc_record" | grep -q '^v=DMARC1'; then
    echo "major_missing"
    return
  fi

  local policy
  # Match p= preceded by ; or start, avoiding sp= false match
  policy=$(echo "$dmarc_record" | sed -n 's/.*[; ]p=\([^;[:space:]]*\).*/\1/p' | head -1)
  # Fallback: p= right after v=DMARC1;
  if [ -z "$policy" ]; then
    policy=$(echo "$dmarc_record" | sed -n 's/^v=DMARC1;[[:space:]]*p=\([^;[:space:]]*\).*/\1/p' | head -1)
  fi
  local has_rua
  has_rua=$(echo "$dmarc_record" | grep -c 'rua=' || true)

  case "$policy" in
    reject|quarantine)
      if [ "$has_rua" -gt 0 ]; then
        echo "good_with_reporting"
      else
        echo "good_no_reporting"
      fi
      ;;
    none)
      if [ "$has_rua" -gt 0 ]; then
        echo "minor_monitoring"
      else
        echo "minor_no_reporting"
      fi
      ;;
    *)
      echo "major_invalid"
      ;;
  esac
}

echo ""
echo "=== Test 2: DMARC evaluation ==="
assert_eq "Missing DMARC → major" "major_missing" "$(eval_dmarc "")"
assert_eq "p=none → minor monitoring" "minor_monitoring" "$(eval_dmarc "v=DMARC1; p=none; rua=mailto:dmarc@example.com")"
assert_eq "p=none no rua → minor no reporting" "minor_no_reporting" "$(eval_dmarc "v=DMARC1; p=none")"
assert_eq "p=quarantine → good" "good_no_reporting" "$(eval_dmarc "v=DMARC1; p=quarantine")"
assert_eq "p=reject → good" "good_no_reporting" "$(eval_dmarc "v=DMARC1; p=reject")"
assert_eq "p=reject + rua → good with reporting" "good_with_reporting" "$(eval_dmarc "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")"
assert_eq "Not DMARC → major" "major_missing" "$(eval_dmarc "some random txt record")"
assert_eq "sp= before p= not confused" "good_no_reporting" "$(eval_dmarc "v=DMARC1; sp=quarantine; p=reject")"
assert_eq "p=none with sp=reject" "minor_no_reporting" "$(eval_dmarc "v=DMARC1; p=none; sp=reject")"

# --- DKIM evaluation (SKILL.md Sub-agent 1, step 6c) ---
eval_dkim() {
  local result="$1"
  if [ -z "$result" ]; then
    echo "not_found"
  elif echo "$result" | grep -q "^v=DKIM1"; then
    echo "found"
  else
    echo "invalid"
  fi
}

echo ""
echo "=== Test 3: DKIM evaluation ==="
assert_eq "Empty → not found" "not_found" "$(eval_dkim "")"
assert_eq "Valid DKIM → found" "found" "$(eval_dkim "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN...")"
assert_eq "Random text → invalid" "invalid" "$(eval_dkim "some random text")"
assert_eq "v=DKIM1 only → found" "found" "$(eval_dkim "v=DKIM1; p=...")"

# --- DNSSEC evaluation (SKILL.md Sub-agent 1, step 7a) ---
eval_dnssec() {
  local ad_flag="$1"  # integer: 0 or 1
  local dnskey="$2"   # non-empty if present
  local ds="$3"       # non-empty if present

  if [ "$ad_flag" -gt 0 ]; then
    echo "good"
  elif [ -n "$dnskey" ] && [ -z "$ds" ]; then
    echo "major_broken_chain"
  elif [ -z "$dnskey" ] && [ -z "$ds" ]; then
    echo "informational_not_enabled"
  elif [ -n "$dnskey" ] && [ -n "$ds" ]; then
    echo "informational_resolver"
  else
    echo "informational"
  fi
}

echo ""
echo "=== Test 4: DNSSEC evaluation ==="
assert_eq "No DNSKEY, no DS → not enabled" "informational_not_enabled" "$(eval_dnssec 0 "" "")"
assert_eq "DNSKEY, no DS → broken chain" "major_broken_chain" "$(eval_dnssec 0 "257 3 13 ..." "")"
assert_eq "AD flag → good" "good" "$(eval_dnssec 1 "257 3 13 ..." "12345 13 2 ...")"
assert_eq "DNSKEY + DS, no AD → resolver issue" "informational_resolver" "$(eval_dnssec 0 "257 3 13 ..." "12345 13 2 ...")"
assert_eq "AD flag without keys → good" "good" "$(eval_dnssec 1 "" "")"

# --- Dangling CNAME evaluation (SKILL.md Sub-agent 1, step 7b) ---

# Mock dig for testing
dig() {
  local query_type="$2"
  local domain="$1"
  # Shift past all arguments to handle +short etc
  case "$domain" in
    "live.example.com")
      echo "93.184.216.34"
      ;;
    "dangling.example.com")
      # Returns nothing (NXDOMAIN)
      ;;
    "ipv6only.example.com")
      if [ "$query_type" = "AAAA" ] || [ "${3:-}" = "AAAA" ]; then
        echo "2001:db8::1"
      fi
      ;;
  esac
}

# Simplified dangling check matching SKILL.md logic
eval_dangling_cname() {
  local cname="$1"

  # Validate domain
  if [[ ! "$cname" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]; then
    echo "skipped_invalid"
    return
  fi

  local resolve_a resolve_aaaa
  resolve_a=$(dig "$cname" A +short 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
  resolve_aaaa=$(dig "$cname" AAAA +short 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' | head -1)

  if [ -z "$resolve_a" ] && [ -z "$resolve_aaaa" ]; then
    # Check known vulnerable patterns
    if echo "$cname" | grep -qE '\.(github\.io|herokuapp\.com|s3\.amazonaws\.com|azurewebsites\.net|cloudfront\.net|pantheon\.io|ghost\.io)$'; then
      echo "dangling_vulnerable"
    else
      echo "dangling"
    fi
  else
    echo "ok"
  fi
}

echo ""
echo "=== Test 5: Dangling CNAME evaluation ==="
assert_eq "Live CNAME → ok" "ok" "$(eval_dangling_cname "live.example.com")"
assert_eq "Dangling CNAME → dangling" "dangling" "$(eval_dangling_cname "dangling.example.com")"
assert_eq "IPv6-only → ok (not dangling)" "ok" "$(eval_dangling_cname "ipv6only.example.com")"
assert_eq "Invalid domain → skipped" "skipped_invalid" "$(eval_dangling_cname '$(rm -rf /)')"
assert_eq "GitHub Pages pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "old-site.github.io")"
assert_eq "Heroku pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "myapp.herokuapp.com")"
assert_eq "S3 pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "bucket.s3.amazonaws.com")"
assert_eq "Azure pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "myapp.azurewebsites.net")"
assert_eq "CloudFront pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "abc123.cloudfront.net")"
assert_eq "Pantheon pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "mysite.pantheon.io")"
assert_eq "Ghost pattern → vulnerable" "dangling_vulnerable" "$(eval_dangling_cname "myblog.ghost.io")"

# Unset mock
unset -f dig

echo ""
echo "================================"
echo "Results: $PASS passed, $FAIL failed"
echo "================================"
exit "$FAIL"
