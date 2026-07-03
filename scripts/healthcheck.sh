#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

failures=0

run_step() {
  local label="$1"
  shift
  echo "==> $label"
  if "$@"; then
    echo "OK: $label"
  else
    echo "FAIL: $label"
    failures=$((failures + 1))
  fi
  echo
}

run_step "py_compile leo_cli.py" python3 -m py_compile leo_cli.py
run_step "/cevap-self-test" python3 leo_cli.py /cevap-self-test
run_step "/cevap-status" python3 leo_cli.py /cevap-status
run_step "/cevap-artifacts" python3 leo_cli.py /cevap-artifacts
run_step "/cevap-export-verify" python3 leo_cli.py /cevap-export-verify

if [[ "$failures" -eq 0 ]]; then
  echo "HEALTHCHECK: PASS"
  exit 0
fi

echo "HEALTHCHECK: FAIL ($failures step(s))"
exit 1
