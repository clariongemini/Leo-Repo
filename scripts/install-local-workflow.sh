#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /path/to/project"
  exit 1
fi

TARGET="$(cd "$1" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RULE_SRC="$ROOT/cursor-rules/23-auto-report-output-contract.mdc.example"
RULE_DST="$TARGET/.cursor/rules/23-auto-report-output-contract.mdc"

if [[ ! -d "$TARGET" ]]; then
  echo "Error: target is not a directory: $TARGET"
  exit 1
fi

if [[ ! -f "$RULE_SRC" ]]; then
  echo "Error: rule example not found: $RULE_SRC"
  exit 1
fi

mkdir -p "$TARGET/.cursor/rules"
cp "$RULE_SRC" "$RULE_DST"
echo "Installed: $RULE_DST"

if [[ -d "$TARGET/.git" ]]; then
  EXCLUDE_FILE="$TARGET/.git/info/exclude"
  touch "$EXCLUDE_FILE"
  if ! grep -qxF ".cursor/rules/23-auto-report-output-contract.mdc" "$EXCLUDE_FILE" 2>/dev/null; then
    echo ".cursor/rules/23-auto-report-output-contract.mdc" >> "$EXCLUDE_FILE"
    echo "Added local exclude entry: $EXCLUDE_FILE"
  else
    echo "Exclude entry already present: $EXCLUDE_FILE"
  fi
else
  echo "Note: target has no .git directory; skipped .git/info/exclude update"
fi

cat <<EOF

Local workflow installed.

Next steps:
1. Open the project in Cursor.
2. Complete a task; Cursor writes:
   /Volumes/SSD/Leo/Bridge/cursor-report.md
3. Run Leo daily command:
   cd ~/ollama-profiles
   python3 leo_cli.py /cevapla
4. Use next prompt from:
   /Volumes/SSD/Leo/Bridge/cursor-next-prompt.md

Config example:
   cp ~/ollama-profiles/config/leo.local.example.json /Volumes/SSD/Leo/Config/leo.local.json
EOF
