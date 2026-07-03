# Empty Project Smoke Test

Minimal end-to-end validation for Leo + Cursor + SSD Bridge workflow in a fresh project.

## Prerequisites

- SSD mounted at `/Volumes/SSD`
- Leo config at `/Volumes/SSD/Leo/Config/leo.local.json` (copy from `config/leo.local.example.json`)
- `~/ollama-profiles` healthcheck passing: `./scripts/healthcheck.sh`

## Steps

### 1. Create empty project

```bash
mkdir -p ~/Projects/leo-smoke-empty
cd ~/Projects/leo-smoke-empty
git init
```

### 2. Install local Cursor overlay rule

```bash
~/ollama-profiles/scripts/install-local-workflow.sh ~/Projects/leo-smoke-empty
```

### 3. Open project in Cursor

Open `~/Projects/leo-smoke-empty` as workspace.

### 4. Run a tiny safe task

Example: create `README.md` with project name and run `git status`.

Cursor must write report to:

```txt
/Volumes/SSD/Leo/Bridge/cursor-report.md
```

### 5. Run Leo daily command

```bash
cd ~/ollama-profiles
python3 leo_cli.py /cevapla
```

Expected signature:

```txt
Komut: /cevapla
Mod: hizli (deterministik analiz, LLM kullanılmaz)
Sonraki prompt kaydedildi: /Volumes/SSD/Leo/Bridge/cursor-next-prompt.md
HARD VERIFY: PASS
```

### 6. Inspect next prompt

```bash
sed -n '1,40p' /Volumes/SSD/Leo/Bridge/cursor-next-prompt.md
```

### 7. Artifact gate

```bash
cd ~/ollama-profiles
python3 leo_cli.py /cevap-artifacts
```

## Pass criteria

- Bridge report updated with correct workspace path (smoke project, not hardcoded factory path)
- Bridge next prompt updated; legacy root untouched
- `/cevap-artifacts` returns PASS or CONDITIONAL PASS
- No secrets in Bridge files

## Do not

- Commit APP-FABRIKA core changes for this smoke
- Upload SSD reports/history to git
- Push without explicit user approval
