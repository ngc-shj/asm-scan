---
description: "Run an Attack Surface Management scan against target domains. Enumerates subdomains, IPs, ASNs, exposed services, and detects changes from previous scans."
allowed-tools: Agent, Bash, Read, Write, Edit, Glob, Grep, WebFetch
---

# /asm-scan Command

You have been invoked as the ASM Scan orchestrator.

## Arguments

Raw arguments: $ARGUMENTS

## Skill Reference

Read and follow the instructions in `.claude/skills/asm-agent/SKILL.md` to execute this scan.

## Quick Reference

```
# Usage:
/asm-scan example.com                       # single domain, passive mode
/asm-scan example.com --mode active         # single domain, active mode
/asm-scan --scope scope.yaml                # multi-domain from YAML
/asm-scan --scope scope.yaml --mode active  # YAML with mode override
```

## Execution

1. Parse the arguments above to determine target(s) and mode
2. Follow the SKILL.md orchestration flow:
   - Pre-flight checks (tools, env vars, DB init, scan ID)
   - Launch 3 sub-agents in parallel (DNS/Subdomain, IP/ASN, Exposure/Port)
   - Aggregate results and detect diffs
   - Generate report and assets.json
   - Send Slack notification (if configured)
3. Display summary to user
