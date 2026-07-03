# Leo CLI — Local Cursor Workflow Tooling

Leo CLI (`leo_cli.py`) is a local Python tool for reviewing Cursor operation reports and exporting structured next-task prompts to the SSD Bridge.

**Runtime:** P2.0.2 · **Export pipeline:** P2.0.2

## Daily command

```bash
cd ~/ollama-profiles
python3 leo_cli.py /cevapla
```

Fast, deterministic, no LLM. Equivalent to `/cevap-kaydet`.

## Canonical SSD Bridge paths

| Role | Path |
|------|------|
| Cursor report (input) | `/Volumes/SSD/Leo/Bridge/cursor-report.md` |
| Next task prompt (output) | `/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md` |
| Report archive | `/Volumes/SSD/Leo/Rapor/` |
| History | `/Volumes/SSD/Leo/History/cevap-history.jsonl` |

**Legacy (non-authoritative — do not use):**

- `/Volumes/SSD/cursor-report.md`
- `/Volumes/SSD/cursor-next-prompt.md`

## Config

Copy example to SSD:

```bash
mkdir -p /Volumes/SSD/Leo/Config
cp config/leo.local.example.json /Volumes/SSD/Leo/Config/leo.local.json
```

Active config path: `/Volumes/SSD/Leo/Config/leo.local.json`

## Status & verification commands

```bash
python3 leo_cli.py /cevap-status      # workflow health dashboard
python3 leo_cli.py /cevap-artifacts   # Bridge artifact gate (read-only)
python3 leo_cli.py /cevap-export-verify
python3 leo_cli.py /cevap-self-test   # 154/154 deterministic tests
python3 leo_cli.py /cevap-version     # runtime version
```

## Healthcheck

```bash
./scripts/healthcheck.sh
```

## Install local Cursor overlay in a project

```bash
./scripts/install-local-workflow.sh /path/to/project
```

Installs `.cursor/rules/23-auto-report-output-contract.mdc` and adds it to `.git/info/exclude` (local only, not committed).

## Workflow

1. Cursor completes a task → writes `/Volumes/SSD/Leo/Bridge/cursor-report.md`
2. `python3 leo_cli.py /cevapla`
3. Copy next prompt from `/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md` into Cursor

## Safety rules

- No auto commit/push
- Manual user approval for git operations
- Do not commit generated reports, history, backups, or secrets
- Secret detector: real tokens/keys BLOCK; `.gitignore`/audit/doc references may WARN only
- Old chat context is not project intent
- APP-FABRIKA core stays separate from this local tooling repo

## Empty project smoke test

See [docs/EMPTY_PROJECT_SMOKE.md](docs/EMPTY_PROJECT_SMOKE.md).

## What this repo tracks

- `leo_cli.py` — main CLI
- `config/leo.local.example.json` — sanitized config template
- `cursor-rules/` — installable overlay examples
- `scripts/` — installer and healthcheck

## What this repo does **not** track

- `leo_cli.backup.*`
- `prompt-history.jsonl`, `cevap-history.jsonl`
- SSD Bridge reports and archives
- Ollama modelfiles / model caches
- Secrets and `.env`

## GitHub

After local commit review:

```bash
git remote add origin <your-private-repo-url>
git push -u origin main
```

Do not push backups, reports, or history.
