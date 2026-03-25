# Coding Deviation Log: add-email-dns-security
Created: 2026-03-26T03:00:00+09:00

## Deviations from Plan

### D1: DMARC policy extraction uses sed instead of grep -P
- **Plan description**: `grep -oP 'p=\K[^;[:space:]]+'`
- **Actual implementation**: `sed -n 's/.*p=\([^; ]*\).*/\1/p' | head -1`
- **Reason**: macOS grep does not support `-P` (PCRE). sed is POSIX-compatible.
- **Impact scope**: tests/test_email_dns.sh eval_dmarc function

No other deviations from plan.
