# Plan Review: add-email-dns-security
Date: 2026-03-26T02:30:00+09:00
Review rounds: 2

## Round 1

### Local LLM Pre-screening
10 findings (Critical 1, Major 5, Minor 4). All addressed before expert review.

### Functionality Findings
- F1 [Major] dig not in tool check list → Resolved
- F2 [Major] Summary table missing count row → Resolved
- F3 [Major] DNSSEC AD flag false positive → Resolved (changed to Informational)
- F4 [Minor] DKIM grep NXDOMAIN mismatch → Resolved (changed to ^v=DKIM1)
- F5 [Minor] SPF echo empty string → Resolved (changed to printf)

### Security Findings
- S1 [Major] Dangling CNAME validate_domain missing → Resolved
- S2 [Major] DKIM sql_escape missing → Resolved
- S3 [Minor] +tcp fallback validation → Resolved (documented)
- S4 [Minor] whois injection (Adjacent) → Noted
- S5 [Minor] DNS values in report → Resolved (code blocks)

### Testing Findings
- T1 [Critical] Evaluation logic not testable → Resolved (reimplementation pattern)
- T2 [Major] SPF edge cases → Resolved
- T3 [Major] CI missing test_email_dns.sh → Resolved
- T4 [Major] Dangling CNAME dig mock → Resolved
- T5 [Minor] DKIM test cases missing → Resolved

## Round 2

### Functionality Findings
- M2 [Major] Dangling CNAME AAAA-only false positive → Resolved (check both A+AAAA)
- M3 [Minor] +tcp trigger condition → Resolved (documented TC flag)

### Security Findings
- N1 [Minor] dig output newline injection → Resolved (grep IPv4 filter)

### Testing Findings
- T6 [Major] CI step + test file must be atomic commit → Resolved (documented)
- T7 [Major] DMARC p=none + no rua test case → Resolved (added)
- T8 [Minor] DNSSEC test function signature → Resolved (documented)

## Resolution Status
All findings resolved. Plan approved for implementation.
