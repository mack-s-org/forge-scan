#!/bin/sh
set -eu

# forge-scan binary installer (POSIX sh)
# Installs the standalone forge-scan binary to ~/.local/bin/forge-scan
# and native agent hooks/plugins to ~/.local/share/forge-scan/plugins.

FORGE_SCAN_REPO="${FORGE_SCAN_REPO:-mack-s-org/forge-scan}"
FORGE_SCAN_VERSION="${FORGE_SCAN_VERSION:-latest}"
FORGE_SCAN_BASE_URL="${FORGE_SCAN_BASE_URL:-}"
BIN_DIR="${FORGE_SCAN_BIN_DIR:-$HOME/.local/bin}"
SHARE_DIR="${FORGE_SCAN_SHARE_DIR:-$HOME/.local/share/forge-scan}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'error: required command not found: %s\n' "$1" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd awk

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  *)
    printf 'error: unsupported OS: %s (expected Darwin or Linux)\n' "$OS_RAW" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="x86_64" ;;
  *)
    printf 'error: unsupported architecture: %s (expected arm64 or x86_64)\n' "$ARCH_RAW" >&2
    exit 1
    ;;
esac

TARGET="${OS}-${ARCH}"
ARCHIVE="forge-scan-${TARGET}.tar.gz"

if [ -n "$FORGE_SCAN_BASE_URL" ]; then
  BASE_URL="${FORGE_SCAN_BASE_URL%/}"
elif [ "$FORGE_SCAN_VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${FORGE_SCAN_REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${FORGE_SCAN_REPO}/releases/download/${FORGE_SCAN_VERSION}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$BASE_URL"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*" file { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
  printf 'error: %s not found in SHA256SUMS\n' "$ARCHIVE" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  printf 'error: neither shasum nor sha256sum is available for verification\n' >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  printf 'error: SHA-256 mismatch for %s\n  expected: %s\n  actual:   %s\n' "$ARCHIVE" "$EXPECTED" "$ACTUAL" >&2
  exit 1
fi

mkdir -p "$BIN_DIR" "$SHARE_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

if [ ! -f "${TMP_DIR}/forge-scan" ]; then
  printf 'error: forge-scan binary missing from archive\n' >&2
  exit 1
fi

TMP_BIN="${BIN_DIR}/.forge-scan.tmp.$$"
cp "${TMP_DIR}/forge-scan" "$TMP_BIN"
chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" "${BIN_DIR}/forge-scan"

if [ -d "${TMP_DIR}/plugins" ]; then
  rm -rf "${SHARE_DIR}/plugins"
  cp -R "${TMP_DIR}/plugins" "${SHARE_DIR}/plugins"
fi

printf '\nInstalled forge-scan to %s/forge-scan (SHA-256 verified).\n' "$BIN_DIR"
printf 'Verify SLSA provenance: gh attestation verify %s/forge-scan -R %s\n' "$BIN_DIR" "$FORGE_SCAN_REPO"
printf 'Or build from source:   cargo install --git https://github.com/%s\n' "$FORGE_SCAN_REPO"
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    printf 'Add to PATH: export PATH="%s:$PATH"\n' "$BIN_DIR"
    ;;
esac

printf '\nQuick start:\n'
printf '  forge-scan scan .\n'
printf '  forge-scan fuzz . --workers 20 --url http://127.0.0.1:8000/withdraw\n'
printf '\nEnable native hooks (run inside any repo):\n'
printf '  Claude Code: claude --plugin-dir %s/plugins/claude-code\n' "$SHARE_DIR"
printf '  Cursor:      mkdir -p .cursor/rules && cp %s/plugins/cursor/.cursor/rules/forge.mdc .cursor/rules/forge.mdc\n' "$SHARE_DIR"
printf '  Codex:       cp %s/plugins/codex/AGENTS.md ./AGENTS.forge-scan.md && mkdir -p .agents/skills/forge-scan && cp %s/plugins/codex/SKILL.md .agents/skills/forge-scan/SKILL.md\n' "$SHARE_DIR" "$SHARE_DIR"
printf '  pre-commit:  cp %s/plugins/hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit\n' "$SHARE_DIR"
