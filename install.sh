#!/bin/bash
# Install required tools for asm-scan
# Usage: bash install.sh            # local project setup only
#        bash install.sh --global   # also install command/skill to ~/.claude/

set -euo pipefail

GLOBAL=false
for arg in "$@"; do
  case "$arg" in
    --global) GLOBAL=true ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

ok()   { printf "${GREEN}  OK${NC}    %s\n" "$1"; }
skip() { printf "${YELLOW}  SKIP${NC}  %s\n" "$1"; }
miss() { printf "${RED}  MISS${NC}  %s\n" "$1"; }
info() { printf "  ...   %s\n" "$1"; }

echo "=== asm-scan: checking dependencies ==="
echo ""

# --- Standard tools (expected to be pre-installed) ---
echo "--- Standard tools ---"
MISSING_STD=()
for tool in sqlite3 jq curl whois uuidgen python3; do
  if command -v "$tool" >/dev/null 2>&1; then
    ok "$tool ($(command -v "$tool"))"
  else
    miss "$tool"
    MISSING_STD+=("$tool")
  fi
done

# --- Detect OS and package manager ---
OS="$(uname -s)"
PKG=""
if [ "$OS" = "Darwin" ]; then
  if command -v brew >/dev/null 2>&1; then
    PKG="brew"
  fi
elif [ "$OS" = "Linux" ]; then
  if command -v apt-get >/dev/null 2>&1; then
    PKG="apt"
  elif command -v yum >/dev/null 2>&1; then
    PKG="yum"
  fi
fi

# Install missing standard tools
if [ ${#MISSING_STD[@]} -gt 0 ]; then
  echo ""
  echo "Missing standard tools: ${MISSING_STD[*]}"
  if [ "$PKG" = "brew" ]; then
    info "Installing via Homebrew..."
    brew install "${MISSING_STD[@]}" 2>/dev/null || true
  elif [ "$PKG" = "apt" ]; then
    info "Installing via apt..."
    sudo apt-get update -qq && sudo apt-get install -y -qq "${MISSING_STD[@]}" 2>/dev/null || true
  else
    echo "  Please install manually: ${MISSING_STD[*]}"
  fi
fi

echo ""
echo "--- Security scanning tools ---"

# --- ProjectDiscovery tools ---
PD_TOOLS=(subfinder dnsx httpx nuclei rdap)
MISSING_PD=()

for tool in "${PD_TOOLS[@]}"; do
  if command -v "$tool" >/dev/null 2>&1; then
    ok "$tool ($(command -v "$tool"))"
  else
    miss "$tool"
    MISSING_PD+=("$tool")
  fi
done

if [ ${#MISSING_PD[@]} -gt 0 ]; then
  echo ""
  echo "Missing scanning tools: ${MISSING_PD[*]}"

  if [ "$PKG" = "brew" ]; then
    read -rp "Install via Homebrew? [Y/n] " ans
    if [[ "${ans:-Y}" =~ ^[Yy]$ ]]; then
      for tool in "${MISSING_PD[@]}"; do
        info "Installing $tool..."
        brew install "$tool" 2>/dev/null || skip "$tool (brew install failed, try go install)"
      done
    fi
  elif command -v go >/dev/null 2>&1; then
    read -rp "Install via go install? [Y/n] " ans
    if [[ "${ans:-Y}" =~ ^[Yy]$ ]]; then
      for tool in "${MISSING_PD[@]}"; do
        info "Installing $tool..."
        case "$tool" in
          subfinder) go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest ;;
          dnsx)      go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest ;;
          httpx)     go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest ;;
          nuclei)    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest ;;
          rdap)      go install -v github.com/openrdap/rdap/cmd/rdap@latest ;;
        esac || skip "$tool (install failed)"
      done
    fi
  else
    echo "  Neither Homebrew nor Go found. Install options:"
    echo "    brew install ${MISSING_PD[*]}"
    echo "    # or install Go first: https://go.dev/dl/"
  fi
fi

# --- Environment setup ---
echo ""
echo "--- Environment ---"

if [ -f .env ]; then
  ok ".env file exists"
else
  if [ -f .env.example ]; then
    cp .env.example .env
    ok ".env created from .env.example (edit to add API keys)"
  else
    miss ".env.example not found"
  fi
fi

# --- DB setup ---
echo ""
echo "--- Database ---"

mkdir -p db
if [ -f db/assets.sqlite ]; then
  ok "db/assets.sqlite exists"
else
  sqlite3 db/assets.sqlite < db/schema.sql
  chmod 600 db/assets.sqlite
  ok "db/assets.sqlite initialized"
fi

# --- Global install (copy command/skill to ~/.claude/) ---
echo ""
echo "--- Claude Code integration ---"

if $GLOBAL; then
  CLAUDE_DIR="$HOME/.claude"

  # Command
  mkdir -p "$CLAUDE_DIR/commands"
  if [ -f "$CLAUDE_DIR/commands/asm-scan.md" ]; then
    skip "~/.claude/commands/asm-scan.md already exists (use --force to overwrite)"
  else
    cp "$SCRIPT_DIR/.claude/commands/asm-scan.md" "$CLAUDE_DIR/commands/asm-scan.md"
    ok "Installed ~/.claude/commands/asm-scan.md"
  fi

  # Skill
  mkdir -p "$CLAUDE_DIR/skills/asm-agent"
  if [ -f "$CLAUDE_DIR/skills/asm-agent/SKILL.md" ]; then
    skip "~/.claude/skills/asm-agent/SKILL.md already exists"
  else
    cp "$SCRIPT_DIR/.claude/skills/asm-agent/SKILL.md" "$CLAUDE_DIR/skills/asm-agent/SKILL.md"
    cp "$SCRIPT_DIR/.claude/skills/asm-agent/scope.example.yaml" "$CLAUDE_DIR/skills/asm-agent/scope.example.yaml"
    ok "Installed ~/.claude/skills/asm-agent/"
  fi

  echo ""
  echo "  /asm-scan is now available globally in any project."
  echo "  Note: db/ and reports/ are still created in the current working directory."
else
  ok "Using project-local .claude/ (run with --global to install to ~/.claude/)"
fi

# --- Final status ---
echo ""
echo "=== Final check ==="
echo ""
ALL_OK=true
for tool in sqlite3 jq curl whois uuidgen subfinder dnsx httpx nuclei rdap; do
  if command -v "$tool" >/dev/null 2>&1; then
    ok "$tool"
  else
    skip "$tool (not installed — related features will be skipped)"
    ALL_OK=false
  fi
done

echo ""
if $ALL_OK; then
  echo "All tools installed. Ready to run:"
else
  echo "Some tools are missing (scan will skip related steps). You can run:"
fi
echo "  /asm-scan example.com --mode passive"
echo ""
