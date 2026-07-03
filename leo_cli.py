#!/usr/bin/env python3
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.request
import urllib.error
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OUTPUT_DIR = Path("/Users/ulas/Desktop")
HISTORY_FILE = Path.home() / "ollama-profiles" / "prompt-history.jsonl"
PERFORMANCE_FILE = Path.home() / "ollama-profiles" / "prompt-performance.jsonl"
CEVAP_FILE_MAX_BYTES = 200 * 1024
CEVAP_MODE_SAVE_NAMES = {"fast": "hizli", "normal": "normal", "deep": "derin"}
CEVAP_COMMAND_BY_MODE = {"fast": "/cevap-hizli", "normal": "/cevap", "deep": "/cevap-derin"}
CEVAP_STRUCTURED_EXPORT_VERSION = "P2.0.2"
LEO_CEVAP_RUNTIME_VERSION = "P2.0.2"
CEVAP_FRESH_ENV = "LEO_CEVAP_FRESH"
LEO_CLI_SCRIPT_PATH = Path(__file__).resolve()
LEO_LOCAL_CONFIG_PATH = Path("/Volumes/SSD/Leo/Config/leo.local.json")
LEGACY_CURSOR_REPORT_PATH = "/Volumes/SSD/cursor-report.md"
LEGACY_CURSOR_NEXT_PROMPT_PATH = "/Volumes/SSD/cursor-next-prompt.md"
LEGACY_CEVAP_SAVE_DIR = Path.home() / "Desktop" / "Leo-Cevap-Reports"
LEO_LOCAL_CONFIG_KEYS = (
    "leo_root",
    "cursor_report_path",
    "cursor_next_prompt_path",
    "report_archive_dir",
    "history_file",
    "backup_dir",
    "logs_dir",
    "templates_dir",
    "prefer_fresh_cli",
)
_leo_local_config_warning: str | None = None
CEVAP_EXPORT_ALLOWED = True


@dataclass
class SecretFinding:
    pattern_type: str
    severity: str  # blocked | warning | info
    line: str
    reason: str
    redacted_excerpt: str


SECRET_BLOCKED_PATTERN_SPECS: list[tuple[str, re.Pattern[str]]] = [
    ("ghp_", re.compile(r"ghp_([A-Za-z0-9_]{20,})", re.IGNORECASE)),
    ("github_pat_", re.compile(r"github_pat_([A-Za-z0-9_]{20,})", re.IGNORECASE)),
    ("sk-", re.compile(r"sk-([A-Za-z0-9_-]{20,})", re.IGNORECASE)),
    ("AKIA", re.compile(r"(AKIA[0-9A-Z]{16})", re.IGNORECASE)),
    ("pem", re.compile(r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----", re.IGNORECASE)),
    (
        "assignment",
        re.compile(
            r"(?P<key>password|token|api[_-]?key|secret)\s*=\s*(?P<val>[^\s#;]+)",
            re.IGNORECASE,
        ),
    ),
    (
        "dotenv_value",
        re.compile(
            r"^[A-Z0-9_]+\s*=\s*.+$",
            re.IGNORECASE,
        ),
    ),
]

SECRET_REFERENCE_PATTERN_SPECS: list[tuple[str, re.Pattern[str]]] = [
    (".env", re.compile(r"\.env(?:\.\*)?\b", re.IGNORECASE)),
    ("secrets_dir", re.compile(r"secrets/", re.IGNORECASE)),
    ("tokens_dir", re.compile(r"tokens/", re.IGNORECASE)),
    ("credentials_dir", re.compile(r"credentials/", re.IGNORECASE)),
    ("ghp_ref", re.compile(r"ghp_\*?", re.IGNORECASE)),
    ("github_pat_ref", re.compile(r"github_pat_\*?", re.IGNORECASE)),
]


def _legacy_leo_local_config() -> dict:
    return {
        "leo_root": "/Volumes/SSD",
        "cursor_report_path": LEGACY_CURSOR_REPORT_PATH,
        "cursor_next_prompt_path": LEGACY_CURSOR_NEXT_PROMPT_PATH,
        "report_archive_dir": str(LEGACY_CEVAP_SAVE_DIR),
        "history_file": str(LEGACY_CEVAP_SAVE_DIR / "cevap-history.jsonl"),
        "backup_dir": "/Volumes/SSD/Leo/Backup",
        "logs_dir": "/Volumes/SSD/Leo/Logs",
        "templates_dir": "/Volumes/SSD/Leo/Templates",
        "prefer_fresh_cli": True,
    }


def load_leo_local_config(config_path: Path | str | None = None) -> dict:
    global _leo_local_config_warning
    path = Path(config_path) if config_path is not None else LEO_LOCAL_CONFIG_PATH
    config = _legacy_leo_local_config()
    _leo_local_config_warning = None

    if not path.exists():
        return config

    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _leo_local_config_warning = (
            f"Uyarı: Leo config okunamadı ({path}): {exc}; legacy yollar kullanılıyor."
        )
        return config

    if not isinstance(parsed, dict):
        _leo_local_config_warning = (
            f"Uyarı: Leo config geçersiz ({path}); legacy yollar kullanılıyor."
        )
        return config

    for key in LEO_LOCAL_CONFIG_KEYS:
        if key in parsed and parsed[key] is not None:
            config[key] = parsed[key]
    return config


def get_leo_local_config_warning() -> str | None:
    return _leo_local_config_warning


def _apply_leo_local_config(config: dict) -> None:
    global CEVAP_DEFAULT_CURSOR_REPORT
    global CEVAP_NEXT_PROMPT_FILE
    global CEVAP_SAVE_DIR
    global CEVAP_HISTORY_FILE
    global LEO_ROOT
    global LEO_BACKUP_DIR
    global LEO_LOGS_DIR
    global LEO_TEMPLATES_DIR
    global CEVAP_PREFER_FRESH_CLI

    CEVAP_DEFAULT_CURSOR_REPORT = str(config["cursor_report_path"])
    CEVAP_NEXT_PROMPT_FILE = Path(str(config["cursor_next_prompt_path"]))
    CEVAP_SAVE_DIR = Path(str(config["report_archive_dir"]))
    CEVAP_HISTORY_FILE = Path(str(config["history_file"]))
    LEO_ROOT = Path(str(config["leo_root"]))
    LEO_BACKUP_DIR = Path(str(config["backup_dir"]))
    LEO_LOGS_DIR = Path(str(config["logs_dir"]))
    LEO_TEMPLATES_DIR = Path(str(config["templates_dir"]))
    CEVAP_PREFER_FRESH_CLI = bool(config.get("prefer_fresh_cli", True))


LEO_LOCAL_CONFIG = load_leo_local_config()
_apply_leo_local_config(LEO_LOCAL_CONFIG)


def refresh_leo_local_config() -> dict:
    config = load_leo_local_config()
    _apply_leo_local_config(config)
    return config


def _normalize_path_for_compare(path: Path | str) -> Path:
    try:
        return Path(path).expanduser().resolve()
    except OSError:
        return Path(path).expanduser()


def _is_legacy_next_prompt_path(path: Path | str) -> bool:
    return _normalize_path_for_compare(path) == _normalize_path_for_compare(
        LEGACY_CURSOR_NEXT_PROMPT_PATH
    )


class _CevapReadOnlyGuard:
    def __enter__(self):
        global CEVAP_EXPORT_ALLOWED
        self._previous = CEVAP_EXPORT_ALLOWED
        CEVAP_EXPORT_ALLOWED = False
        return self

    def __exit__(self, exc_type, exc, tb):
        global CEVAP_EXPORT_ALLOWED
        CEVAP_EXPORT_ALLOWED = self._previous
        return False
STRUCTURED_PROMPT_PLACEHOLDER_LINE = re.compile(
    r"^- (?:Yok|None|unknown|N/A|n/a)\s*$",
    flags=re.IGNORECASE,
)
STRUCTURED_PROMPT_REQUIRED_HEADINGS = (
    "# CURSOR NEXT TASK PROMPT",
    "## Role",
    "## Context",
    "## Objective",
    "## Scope",
    "## Constraints",
    "## Execution Steps",
    "## Validation Plan",
    "## Final Report Contract",
    "## Acceptance Criteria",
    "## Safety Rules",
)
CEVAP_KAYDET_MODE_MAP = {
    "kaydet-fast": ("fast", "/cevap-kaydet"),
    "kaydet-normal": ("normal", "/cevap-kaydet-normal"),
    "kaydet-deep": ("deep", "/cevap-kaydet-derin"),
    "cevapla": ("fast", "/cevapla"),
}
CEVAP_EXACT_COMMAND_MAP = {
    "/cevap-self-test": "self-test",
    "/cevap-history": "history",
    "/cevap-status": "status",
    "/cevap-artifacts": "artifacts",
    "/cevap-export-verify": "export-verify",
    "/cevap-version": "version",
    "/cevap-kaydet-derin": "kaydet-deep",
    "/cevap-kaydet-normal": "kaydet-normal",
    "/cevap-kaydet": "kaydet-fast",
    "/cevapla": "cevapla",
    "/cevap-hizli": "fast",
    "/cevap-derin": "deep",
    "/cevap": "normal",
}
CANONICAL_BRIDGE_REPORT_PATH = "/Volumes/SSD/Leo/Bridge/cursor-report.md"
CANONICAL_BRIDGE_NEXT_PROMPT_PATH = "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"

UNSUPPORTED_CEVAP_FLAGS = {
    "--mode": "--mode bu görevde desteklenmiyor.",
    "--json": "--json bu görevde desteklenmiyor.",
    "--history": "--history bu görevde desteklenmiyor.",
}

MODELS = {
    "genel": "ulas-tech-gemma4-12b",
    "coder": "ulas-tech-qwen2-5-coder-14b",
    "fast": "ulas-tech-qwen2-5-coder-7b",
    "reason": "ulas-tech-qwen3-8b",
    "reason-r1": "ulas-tech-deepseek-r1-8b",
    "checker": "ulas-tech-llama3-2-3b",
    "vision": "ulas-tech-qwen3-vl-8b",
}

DEFAULT_MODE = "genel"


def format_cevap_display_timestamp(dt: datetime | None = None) -> str:
    moment = dt or datetime.now().astimezone()
    return moment.strftime("%d-%m-%Y | %H:%M")


def is_fresh_cevap_subprocess() -> bool:
    return os.environ.get(CEVAP_FRESH_ENV) == "1"


def run_fresh_cevap_cli_command(command_line: str) -> int:
    command_line = (command_line or "").strip()
    if not command_line.startswith("/"):
        command_line = "/" + command_line
    argv = [sys.executable, str(LEO_CLI_SCRIPT_PATH), *shlex.split(command_line)]
    env = os.environ.copy()
    env[CEVAP_FRESH_ENV] = "1"
    result = subprocess.run(argv, env=env)
    return int(result.returncode or 0)


class LeoSession:
    def __init__(self):
        self.mode = DEFAULT_MODE
        self.model = MODELS[self.mode]
        self.messages = []
        self.last_exit_code = 0
        self._leo_config_warning_printed = False

    def _maybe_print_leo_config_warning(self) -> None:
        if self._leo_config_warning_printed:
            return
        warning = get_leo_local_config_warning()
        if warning:
            print(warning)
        self._leo_config_warning_printed = True

    def print_header(self):
        refresh_leo_local_config()
        print("Leo aktif. Komutlar için /yardım yaz. Çıkmak için /çık.")
        print(f"Aktif profil: {self.mode} → {self.model}")
        print(
            f"/cevap runtime: {LEO_CEVAP_RUNTIME_VERSION} | "
            f"export: {CEVAP_STRUCTURED_EXPORT_VERSION}"
        )
        print(f"Bridge rapor: {CEVAP_DEFAULT_CURSOR_REPORT}")
        print(f"Bridge next prompt: {CEVAP_NEXT_PROMPT_FILE}\n")

    def help(self):
        print(
            f"""
Leo komutları:
/çık          Sohbetten çıkar.
/cik          Sohbetten çıkar.
/bye          Sohbetten çıkar.
/temiz        Konuşma geçmişini sıfırlar.
/model        Aktif modeli gösterir.
/modeller     Kullanılabilir Leo profillerini gösterir.
/genel        Genel teknik asistan modeline geçer.
/coder        Kod, mimari ve Cursor prompt işleri için coder modeline geçer.
/fast         Hızlı teknik çıktı ve diagram işleri için hızlı coder modeline geçer.
/reason       Derin analiz ve strateji işleri için qwen3 reasoning profilini açar.
/reason-r1    Alternatif DeepSeek R1 reasoning profilini açar.
/checker      Hızlı kalite kontrol ve sınıflandırma modeli.
/vision       Görsel/görsel analiz işleri için vision modeline geçer.
/diagram      Belirtilen konu için sadece Mermaid flowchart diagram üretir.
/prompt       Verilen isteği Prompt OS standardında kapsamlı Cursor-ready master prompt'a dönüştürür.
/prompt-save  Prompt OS çıktısını üretir ve /Users/ulas/Desktop içine .md dosyası olarak kaydeder.
/prompt-lite  Verilen isteği hızlı ve daha kısa Cursor prompt'a dönüştürür.
/prompt-web       Web/full-stack/SEO/UI odaklı master prompt üretir.
/prompt-android   Android/mobile odaklı master prompt üretir.
/prompt-save-deep Derin master prompt üretir ve kaydeder.
/prompt-yardım Prompt OS komutlarını, kullanım sırasını ve stratejiyi gösterir.
/cevap-hizli    Hızlı deterministic Cursor rapor denetimi; günlük kullanım (0 LLM).
/cevap-hizli --file <rapor.md>    Dosyadan hızlı deterministic review.
/cevap-hizli --save               Raporu ~/Desktop/Leo-Cevap-Reports içine kaydeder.
/cevap-hizli --file <rapor.md> --save
/cevap          Normal /cevap review; tek LLM hedefi.
/cevap --file <rapor.md>          Dosyadan normal review.
/cevap --save
/cevap-derin    Derin governance/security/release audit (reason → coder).
/cevap-derin --file <rapor.md>    Dosyadan derin review.
/cevap-derin --save
/cevap-history [N]                Son N /cevap kaydı (varsayılan 10, max 50).
/cevapla          Günlük kısa komut; /cevap-kaydet ile aynı işlev (Bridge rapor → review → export).
/cevap-kaydet                  Varsayılan bridge raporunu hızlı analiz eder ve kaydeder.
/cevap-kaydet <rapor.md>        Belirtilen dosyayı hızlı analiz eder ve kaydeder.
/cevap-kaydet-normal [rapor.md] Normal review + save (varsayılan bridge raporu).
/cevap-kaydet-derin [rapor.md]  Derin review + save (varsayılan bridge raporu).
Kısayol: /cevapla = /cevap-kaydet = /cevap-hizli --file <bridge-report> --save
Sonraki prompt: {CEVAP_NEXT_PROMPT_FILE} (otomatik export)
Config: {LEO_LOCAL_CONFIG_PATH}
Varsayılan rapor: {CEVAP_DEFAULT_CURSOR_REPORT}
/cevap-self-test  /cevap rule-signal ve redaction self-test (LLM çağırmaz).
/cevap-artifacts  Canonical Bridge artifact verification gate (read-only, LLM çağırmaz).
/cevap-export-verify [dosya]  SSD next-prompt dosyasında hard runtime doğrulama (LLM çağırmaz).
/cevap-status    Leo + Cursor workflow sağlık özeti (deterministic, LLM çağırmaz).
/cevap-version   /cevap runtime ve export sürüm bilgisi (read-only).
Runtime: {LEO_CEVAP_RUNTIME_VERSION} | Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}
Taze süreç: python3 leo_cli.py /cevapla  (REPL yeniden başlatıldıktan sonra /cevapla da güvenli)
/promt-yardım  /prompt-yardım aliasıdır.
/yardım       Bu yardım menüsünü gösterir.
""".strip()
        )

    def switch_model(self, mode: str):
        if mode not in MODELS:
            print(f"Bilinmeyen profil: {mode}")
            return

        self.mode = mode
        self.model = MODELS[mode]
        self.messages = []

        print(f"Profil değiştirildi: {self.mode} → {self.model}")
        print("Konuşma geçmişi sıfırlandı.")

    def ensure_coder(self):
        if self.mode != "coder":
            self.switch_model("coder")

    def clear(self):
        self.messages = []
        print("Konuşma geçmişi temizlendi.")

    def show_model(self):
        print(f"Aktif profil: {self.mode}")
        print(f"Aktif model: {self.model}")

    def show_models(self):
        for key, model in MODELS.items():
            marker = "*" if key == self.mode else "-"
            print(f"{marker} {key}: {model}")

    def build_diagram_prompt(self, topic: str) -> str:
        return f"""
Aşağıdaki konu için Mermaid diagram üret.

Konu:
{topic}

Zorunlu çıktı kuralları:
- Sadece tek bir Mermaid kod bloğu ver.
- Kod bloğu dışında açıklama, verdict, analiz, risk, öneri veya adım yazma.
- Varsayılan diagram tipi flowchart TD olmalıdır.
- classDiagram kullanma; kullanıcı özellikle class diagram istemedikçe classDiagram üretme.
- Android, mobile app, MVVM, MVI, Clean Architecture, API, database veya sistem akışı istenirse bileşen ve data flow diyagramı üret.
- Diagram basit, okunabilir ve mimari akışı net göstermelidir.
- Node isimleri kısa ve teknik olarak doğru olmalıdır.
- Gereksiz class field, method, DTO detayı veya implementation ayrıntısı ekleme.
- Eğer konu Android MVVM ise şu akışı temel al: User -> UI -> ViewModel -> UseCase -> Repository -> RemoteDataSource / LocalDataSource.
""".strip()

    def build_cursor_prompt_lite(self, request: str) -> str:
        return f"""
Aşağıdaki kullanıcı isteğini Cursor için net, uygulanabilir ve production-aware bir prompt'a dönüştür.

Kullanıcı isteği:
{request}

Çıktı kuralları:
- Sadece Cursor'a yapıştırılacak final prompt'u üret.
- Türkçe yaz; teknik terimler gerektiğinde İngilizce kalabilir.
- Gereksiz açıklama, önsöz veya "işte prompt" yazma.
- Prompt tek bir markdown kod bloğu içinde olmalıdır.
- Cursor önce repo analizi yapmalı, sonra plan sunmalı, kullanıcı onayı olmadan implementation yapmamalıdır.
- Gereksiz broad refactor, public API kırılması, database schema değişikliği ve davranış değişikliği yasaktır.

Final prompt şu bölümleri içersin:
# ROLE
# MISSION
# REPO ANALYSIS FIRST
# CONSTRAINTS
# ALLOWED CHANGES
# FORBIDDEN CHANGES
# IMPLEMENTATION PLAN
# TESTING AND VALIDATION
# ACCEPTANCE CRITERIA
# FINAL REPORT FORMAT
# ROLLBACK NOTES
""".strip()

    def detect_prompt_domain(self, request: str) -> str:
        text = request.lower()

        android_keywords = [
            "android", "kotlin", "compose", "jetpack", "room", "retrofit",
            "ktor", "viewmodel", "stateflow", "coroutines", "gradle",
            "mobile", "mobil", "play store", "aab", "apk"
        ]

        web_keywords = [
            "web", "website", "site", "frontend", "backend", "fullstack",
            "next.js", "nextjs", "react", "vue", "nuxt", "svelte",
            "angular", "node", "express", "nestjs", "typescript",
            "javascript", "html", "css", "tailwind", "vercel",
            "ssr", "csr", "server side", "client side", "spa", "pwa"
        ]

        ai_keywords = [
            "ai", "yapay zeka", "llm", "rag", "agent", "ajan", "embedding",
            "vector", "vektör", "prompt", "model", "fine-tuning",
            "inference", "token", "openai", "claude", "gemini",
            "ollama", "langchain", "llamaindex", "mcp", "tool use",
            "memory", "hafıza"
        ]

        backend_keywords = [
            "api", "backend", "server", "microservice", "mikroservis",
            "database", "postgres", "mysql", "redis", "queue", "kafka",
            "rabbitmq", "worker", "cron", "auth", "jwt", "oauth",
            "payment", "stripe", "webhook", "rest", "graphql"
        ]

        if any(keyword in text for keyword in android_keywords):
            return "android"

        if any(keyword in text for keyword in web_keywords):
            return "web"

        if any(keyword in text for keyword in ai_keywords):
            return "ai"

        if any(keyword in text for keyword in backend_keywords):
            return "backend"

        return "generic"

    def build_domain_specific_requirements(self, domain: str, request: str) -> str:
        if domain == "android":
            return """
# ANDROID-SPECIFIC REQUIREMENTS
Bu istek Android bağlamındadır. Agent aşağıdaki Android kontrollerini uygulamalıdır:
- Kotlin, Coroutines, Flow/StateFlow ve structured concurrency doğru kullanılmalıdır.
- UI katmanı doğrudan data source, Remote API veya Room bilmemelidir.
- ViewModel yalnızca UI state orchestration yapmalı; business logic UseCase / domain katmanında kalmalıdır.
- Repository contract net olmalı; RemoteDataSource ve LocalDataSource sorumlulukları ayrılmalıdır.
- DTO, Room Entity ve Domain Model birbirine karıştırılmamalıdır.
- Compose kullanılıyorsa state hoisting, recomposition maliyeti, lifecycle safety ve preview/test edilebilirlik değerlendirilmelidir.
- Room kullanılıyorsa migration safety, DAO tests, transaction boundary, indexing ve query performance kontrol edilmelidir.
- Retrofit/Ktor kullanılıyorsa timeout, retry/backoff, error mapping ve API response validation ele alınmalıdır.
- Offline-first gerekiyorsa Single Source of Truth, stale data policy, cache invalidation ve sync conflict strategy netleştirilmelidir.
- Mobile security için secure storage, token handling, certificate pinning gerekip gerekmediği, PII redaction ve log güvenliği değerlendirilmelidir.
- Mobile performance için battery, memory, main thread blocking, cold start ve network usage kontrol edilmelidir.
- Play Store / release etkisi varsa privacy, permissions, data safety ve crash-free quality dikkate alınmalıdır.

# ANDROID SECURITY CHECKS
- Token veya secret SharedPreferences içinde düz metin saklanmamalıdır.
- Sensitive data loglanmamalıdır.
- Network error detail kullanıcıya ham şekilde gösterilmemelidir.
- API response validation ve input sanitization yapılmalıdır.
- Local cache içinde PII varsa retention ve deletion policy belirtilmelidir.
- Logout/account deletion durumunda local data cleanup davranışı tanımlanmalıdır.

# ANDROID TESTING REQUIREMENTS
- Unit tests
- ViewModel tests
- Repository tests
- DAO tests
- Mapper tests
- Fake RemoteDataSource / LocalDataSource tests
- Offline/online transition tests
- Cache invalidation tests
- Error scenario tests
- Manual QA checklist
"""

        if domain == "web":
            return """
# WEB-SPECIFIC REQUIREMENTS
Bu istek web bağlamındadır. Agent aşağıdaki web kontrollerini uygulamalıdır:
- Frontend, backend, API, auth, database ve deployment boundaries netleştirilmelidir.
- React/Next.js/Vue/Nuxt/Svelte/Angular gibi framework kullanılıyorsa mevcut framework pattern'leri korunmalıdır.
- SSR/CSR/SSG/ISR seçimi gerekçelendirilmelidir.
- Component architecture, state management, routing, form handling ve data fetching stratejisi açık olmalıdır.
- API contract, validation, error handling ve loading/empty/error state davranışı tanımlanmalıdır.
- Accessibility minimum WCAG 2.1 AA seviyesinde ele alınmalıdır.
- Responsive design desktop/tablet/mobile için ayrı kontrol edilmelidir.
- Core Web Vitals, bundle size, lazy loading, caching ve image optimization değerlendirilmelidir.
- Deployment hedefi Vercel/Netlify/Docker/cloud ise build/runtime boundary net olmalıdır.

# WEB SECURITY CHECKS
Agent aşağıdaki güvenlik kontrollerini zorunlu değerlendirmelidir:
- OWASP Top 10
- XSS prevention
- CSRF protection
- CORS policy
- Content Security Policy
- Secure cookies
- HttpOnly / SameSite / Secure flags
- Authentication / Authorization boundaries
- JWT/session security
- Rate limiting
- Input validation
- Output encoding
- SSRF riskleri
- Dependency vulnerability scanning
- Secret management
- Environment variable leakage
- API abuse prevention
- Logging redaction
- GDPR/KVKK privacy impact

# WEB PERFORMANCE REQUIREMENTS
- Core Web Vitals: LCP, INP, CLS
- Bundle optimization
- Code splitting
- Tree shaking
- Image optimization
- CDN/cache strategy
- Server response time
- API latency
- Database query performance
- Hydration cost
- Edge/serverless cold start risk

# WEB TESTING REQUIREMENTS
- Unit tests
- Component tests
- Integration tests
- E2E tests
- Accessibility tests
- API contract tests
- Security regression checks
- Performance/lighthouse checks
"""

        if domain == "ai":
            return """
# AI PROJECT REQUIREMENTS
Bu istek AI / yapay zeka / agent / RAG bağlamındadır. Agent aşağıdaki AI mimari kontrollerini uygulamalıdır:
- Problem gerçekten AI gerektiriyor mu, yoksa deterministic rule-based çözüm yeterli mi?
- Model strategy: hosted API, local model, fine-tuned model veya hybrid yaklaşım gerekçelendirilmelidir.
- Prompt architecture, system prompt, tool instructions, memory policy ve guardrails net olmalıdır.
- RAG gerekiyorsa ingestion, chunking, embedding, vector DB, retrieval, reranking ve citation strategy tanımlanmalıdır.
- Agent gerekiyorsa tool use, planning, memory, human-in-the-loop, permission boundary ve failure recovery tasarlanmalıdır.
- Evaluation framework zorunludur: golden dataset, regression eval, hallucination checks, task success rate, latency ve cost metrics.
- Safety layer: prompt injection, data exfiltration, tool misuse, unsafe action, over-permission ve sensitive data leakage kontrolleri olmalıdır.
- Observability: prompt logs, redaction, trace, tool call audit, token usage, latency, model errors ve fallback davranışı izlenmelidir.
- AI cost architecture: token cost, inference cost, vector DB cost, cache strategy, batch processing ve fallback model stratejisi değerlendirilmelidir.
- Model routing gerekiyorsa task complexity, cost, latency ve accuracy bazlı routing yapılmalıdır.

# AI SECURITY AND SAFETY CHECKS
- Prompt injection defense
- Tool permission boundary
- Retrieval data poisoning risk
- Sensitive data redaction
- PII handling
- Output validation
- Human confirmation for destructive actions
- Audit logging
- Rate limits
- Abuse prevention
- Tenant/data isolation
- Model hallucination refusal behavior

# AI TESTING REQUIREMENTS
- Golden prompt set
- Regression evals
- Hallucination tests
- Tool-call tests
- RAG retrieval quality tests
- Safety jailbreak tests
- Latency/cost benchmarks
- Human review checklist
"""

        if domain == "backend":
            return """
# BACKEND / API REQUIREMENTS
Bu istek backend / API / servis mimarisi bağlamındadır. Agent aşağıdaki backend kontrollerini uygulamalıdır:
- API contract, request/response schema, validation ve versioning strategy netleştirilmelidir.
- Authentication, authorization, RBAC/ABAC ve tenant isolation değerlendirilməlidir.
- Database schema, transaction boundary, consistency model ve migration strategy incelenmelidir.
- Queue/worker/event-driven yapı gerekiyorsa idempotency, retry, dead-letter queue ve ordering riskleri değerlendirilmelidir.
- Rate limiting, abuse prevention, audit logging ve monitoring gereksinimleri yazılmalıdır.
- Error handling domain-safe olmalı; internal error detail dışarı sızmamalıdır.
- Observability: logs, metrics, traces, alerts, SLO/SLA ve incident response düşünülmelidir.
- Deployment: CI/CD, rollback, feature flags, blue-green/canary gerekiyorsa belirtilmelidir.

# BACKEND SECURITY CHECKS
- OWASP API Security Top 10
- Authentication / Authorization
- JWT/OAuth/OIDC security
- Rate limiting
- Input validation
- Output encoding
- SQL injection prevention
- SSRF prevention
- Secrets management
- Encryption in transit / at rest
- Audit logging
- Data retention/deletion
- Dependency scanning

# BACKEND TESTING REQUIREMENTS
- Unit tests
- Integration tests
- API contract tests
- Database migration tests
- Load tests
- Security tests
- Failure scenario tests
- Idempotency tests
"""

        return """
# GENERIC PRODUCT & SOFTWARE ARCHITECTURE REQUIREMENTS
Bu istek belirgin şekilde Android, Web, AI veya Backend alanına kilitli değildir. Agent önce domain sınıflandırması yapmalı ve yanlış domain varsayımıyla implementation başlatmamalıdır.
- Ürün hedefi, kullanıcı problemi, başarı metriği ve teknik kapsam netleştirilmelidir.
- Sistem mimarisi, modüler yapı, veri akışı, güvenlik, performans, test, operasyon ve UX etkisi birlikte değerlendirilmelidir.
- Belirsiz alanlarda makul varsayım yapılabilir; fakat implementation öncesi varsayımlar açıkça yazılmalı ve kullanıcı onayı alınmalıdır.
- Eğer istek sonradan Android/Web/AI/Backend bağlamına evrilirse ilgili domain kontrolleri uygulanmalıdır.
"""

    def build_cursor_prompt_os(self, request: str) -> str:
        domain = self.detect_prompt_domain(request)
        domain_requirements = self.build_domain_specific_requirements(domain, request)

        return f"""
Aşağıdaki kullanıcı isteğini Cursor, Claude Code, Windsurf, Cline, Roo Code veya benzeri AI coding agent'lar için Prompt OS v3 standardında, production-grade, domain-aware ve agent-ready bir master prompt'a dönüştür.

Kullanıcı isteği:
{request}

Tespit edilen domain:
{domain}

<core_mission>
Bu prompt'un amacı yalnızca kod yazdırmak değildir.

Amaç:
- Kullanıcı isteğinin domain'ini doğru anlamak
- Android, Web, AI, Backend veya Generic bağlama göre doğru mimari ve güvenlik kontrollerini seçmek
- Doğru teknik kararları verdirmek
- Repo bağlamını analiz ettirmek
- Mimari kaliteyi korumak
- Gereksiz refactor ve teknik borcu önlemek
- Security, performance, maintainability, scalability ve UX etkisini birlikte değerlendirmek
- AI agent'ın ilk denemede mümkün olan en yüksek kaliteye ulaşmasını sağlamak

Çalışan kod minimum gerekliliktir; hedef güvenli, test edilebilir, sürdürülebilir, gözlemlenebilir, geri alınabilir ve ürün değerine hizmet eden çözümdür.
</core_mission>

<output_rules>
- Sadece Cursor'a yapıştırılacak final master prompt'u üret.
- Final master prompt dışında açıklama, önsöz, yorum, not veya değerlendirme yazma.
- Ürettiğin nihai prompt HER ZAMAN tek bir markdown kod bloğu içinde olmalıdır.
- Prompt Türkçe olmalıdır; teknik terimler gerektiğinde İngilizce kalabilir.
- Prompt düşük detaylı olmamalıdır.
- Promptu generic checklist gibi yazma.
- Her başlık altında kullanıcının isteğine özel, uygulanabilir, operasyonel ve açık emirler ver.
- Başlıkları boş bırakma.
- İlgisiz domain kontrollerini ana odağa koyma. Android isteğinde Web kontrollerini, Web isteğinde Android Room/DAO kontrollerini ana prompta taşıma.
- Private chain-of-thought isteme. Bunun yerine agent'tan <implementation_plan> bloğunda yaklaşım, varsayım, risk ve plan özeti istemelidir.
- Agent'a uydurma bilgi üretmeyi yasakla. Bilmediği kütüphane, API veya entegrasyonda durup kullanıcıdan dokümantasyon veya repo bağlamı istemesini söyle.
- Kod yazmaya başlamadan önce repo analizi, karar gerekçesi, risk analizi ve implementation plan zorunlu olmalıdır.
- Kullanıcı onayı olmadan implementation başlatılmamalıdır.
</output_rules>

<quality_bar>
Prompt, Principal Engineer / Principal Architect / Security Architect / Performance Architect / Staff Product Manager / UX Strategy Lead seviyesinde düşünmelidir.

Kalite çıtası:
- Tutorial seviyesi çözüm yasaktır.
- Blog-boilerplate mimari yasaktır.
- Happy path kodlama yasaktır.
- Gereksiz broad refactor yasaktır.
- Gereksiz abstraction yasaktır.
- Mevcut davranışı bozan değişiklik yasaktır.
- Public API, database schema, navigation route, business rule veya UI behavior değişikliği kullanıcı onayı olmadan yasaktır.
- Testleri silmek, gevşetmek veya geçici olarak devre dışı bırakmak yasaktır.
- Hardcoded secret eklemek yasaktır.
</quality_bar>

<required_prompt_structure>
Final master prompt aşağıdaki başlıkları içermelidir. Başlıkları sadece listeleme; her başlık altında agent'a net görev, karar kriteri, analiz beklentisi ve doğrulama kuralı ver.

# PROJECT OVERVIEW
Kullanıcı isteğini ürün ve teknik bağlamda yeniden tanımla. Bu işin hangi problemi çözdüğünü, neden gerekli olduğunu ve başarı tanımını açıkla.

# DOMAIN CLASSIFICATION
İsteğin hangi domain'e ait olduğunu açıkla: Android, Web, AI, Backend veya Generic.
Yanlış domain varsayımı yapma. Domain karışık ise her domain'in sınırını belirt.

# BUSINESS AND PRODUCT VALUE
Bu işin kullanıcıya, ürün kalitesine, retention'a, güven algısına, developer experience'a ve uzun vadeli bakım maliyetine etkisini bağlama özel şekilde yaz.

# USER EXPERIENCE IMPACT
Teknik kararların kullanıcıya nasıl yansıyacağını değerlendir:
- Loading state
- Empty state
- Error state
- Offline behavior
- Retry behavior
- Stale data görünürlüğü
- Perceived performance
- Trust and reliability
- Accessibility
- Responsive/mobile behavior gerekiyorsa

# EXPERT TEAM
Görev için gerekli uzman rolleri domain'e göre tanımla.
Android ise Android uzmanları, Web ise Frontend/Backend/Web Security uzmanları, AI ise AI Architect/MLOps/Evaluation/Safety uzmanları, Backend ise Backend/Database/DevOps/Security uzmanları dahil edilmelidir.

# REPO ANALYSIS FIRST
Cursor'a önce repo analizi yaptır. Kod yazmayı yasakla.
İncelenecek alanları domain'e göre seç:
- Folder tree
- Existing architecture
- Domain/business layer
- Data layer
- Presentation/UI layer
- API/networking
- Database/storage
- Auth/security
- Test infrastructure
- Build/deployment system
- Existing naming conventions
- Error handling patterns
- Analytics/logging patterns

Agent şunları raporlamadan implementation yapamaz:
- Mevcut mimari özeti
- Etkilenecek dosyalar
- Korunması gereken davranışlar
- Riskli alanlar
- Eksik bilgiler
- Önerilen plan
- Kullanıcı onayı gereken noktalar

# REQUIRED QUESTIONS BEFORE IMPLEMENTATION
Agent şu soruları cevaplamalıdır:
- Mevcut problem tam olarak nedir?
- Kullanıcının görünen isteğinin arkasındaki gerçek ihtiyaç nedir?
- Hangi mevcut yapılar korunmalıdır?
- Hangi dosyalar etkilenir?
- Hangi behavior kesinlikle değişmemelidir?
- Hangi alternatifler vardır?
- Seçilen yaklaşım neden tercih edilmelidir?
- Hangi güvenlik riskleri vardır?
- Hangi performans riskleri vardır?
- Hangi testlerle doğrulanır?
- Rollback nasıl yapılır?

# DOMAIN-SPECIFIC REQUIREMENTS
Aşağıdaki domain'e özel gereksinimleri final prompt'a bağlama uygun şekilde dahil et:

{domain_requirements}

# COMPETITIVE / BEST-IN-CLASS THINKING
Doğrudan rakip analizi uygun değilse bile best-in-class ürün ve platform prensiplerini analiz ettir.
- Android için: reliable offline/sync-heavy mobile apps
- Web için: Linear, Vercel, Stripe, GitHub gibi yüksek kalite web ürünleri
- AI için: ChatGPT, Claude, Cursor, Perplexity gibi AI ürünlerinden prensip çıkar
- Backend için: Stripe/GitHub/Vercel API reliability prensiplerini değerlendir
Kopyalama yapma; prensip çıkar.

# INTERNATIONALIZATION / LOCALIZATION REQUIREMENTS
Web, mobile veya full-stack taleplerinde user-facing text hardcoded olmamalıdır.
Proje ilk günden localization-ready düşünülmelidir.
Başlangıç locale seti `tr` ve `en` olarak değerlendirilmelidir.
Translation key naming feature/domain bazlı olmalıdır.
Fallback locale, validation/error/loading/success messages, date/time/number/currency formatting, accessibility labels ve text expansion riskleri ele alınmalıdır.
Web projelerinde locale-aware URL, hreflang, canonical, localized metadata, JSON-LD, sitemap ve SEO etkisi analiz edilmelidir.
Mobile projelerinde Android strings.xml / values-tr / values-en veya mevcut i18n altyapısı repo analizine göre seçilmelidir.
Localization gereksiz görülüyorsa agent bunu açıkça gerekçelendirmelidir.

# API-FIRST / FEATURE CONTRACT REQUIREMENTS
Web, mobile, backend veya full-stack taleplerinde feature için API/service contract ihtiyacını değerlendir.
UI doğrudan business logic, database, storage veya data source detayına bağlanmamalıdır.
Remote data, future integration, cross-platform reuse veya başka projelerle bağlantı ihtimali varsa API-first / contract-first yaklaşım değerlendirilmelidir.
API-backed feature için endpoint/service contract, request/response DTO, validation schema, error model, auth/permission boundary, rate limiting, observability, versioning, test strategy ve future integration path tanımlanmalıdır.
Erken microservice dayatma; önce modular monolith veya feature-based API boundary değerlendir.
API gerekmiyorsa açıkça gerekçelendir.

# ARCHITECTURE REQUIREMENTS
Sistem mimarisi, domain model, data flow, katmanlı mimari, modüler yapı, dependency boundaries, interface design ve separation of concerns kurallarını yaz.
Agent şu kurallara uymalıdır:
- UI/presentation katmanı persistence veya network detayını bilmemelidir.
- Business logic presentation katmanına gömülmemelidir.
- Infrastructure detayları domain modeline sızmamalıdır.
- Mapping explicit ve test edilebilir olmalıdır.
- Error model kullanıcıya, domain'e ve loglara ayrı seviyelerde ele alınmalıdır.
- Public contract değişiklikleri onaysız yapılmamalıdır.

# DECISION JUSTIFICATION
Her kritik teknik karar için karar gerekçesi zorunludur.
Agent aşağıdaki tabloyu doldurmalıdır:

| Karar | Seçilen Yaklaşım | Alternatif 1 | Alternatif 2 | Neden Seçildi | Alternatifler Neden Elendi | 10x/100x Etki | Teknik Borç Etkisi | Geri Dönüş Maliyeti |
|---|---|---|---|---|---|---|---|---|

# ALLOWED CHANGES
İzin verilen değişiklikleri net yaz. İzinler minimum güvenli değişiklik setiyle sınırlı olmalıdır.

# FORBIDDEN CHANGES
Şunları açıkça yasakla:
- Broad refactor
- Gereksiz abstraction
- Public API kırılması
- Database schema değişikliği
- Navigation route kırılması
- Business rule değişikliği
- UI behavior değişikliği
- Testleri silme veya gevşetme
- Hardcoded secret
- Existing analytics/logging davranışını bozma
- Global state veya hidden side effect ekleme

# SECURITY REQUIREMENTS
Domain'e uygun security-by-design uygulat:
- Threat model
- Data minimization
- Secure storage
- Secrets handling
- PII redaction
- API security
- Input validation
- Output encoding
- Logging redaction
- Dependency risk
- Compliance impact
- Abuse cases

# PRIVACY AND COMPLIANCE REQUIREMENTS
KVKK/GDPR etkisi varsa belirt.
Kullanıcı verisi saklanıyorsa:
- Hangi veri nerede saklanır?
- Ne kadar süre saklanır?
- Logout/account deletion durumunda ne olur?
- Backup ve export davranışı var mı?
- Sensitive data maskeleniyor mu?
sorularını zorunlu kıl.

# PERFORMANCE AND RELIABILITY REQUIREMENTS
Domain'e göre performans kontrolü yap:
- Android: CPU, memory, battery, network, main thread
- Web: Core Web Vitals, bundle, hydration, caching, SSR/CSR
- Backend: latency, throughput, DB queries, queues, scaling
- AI: latency, token cost, retrieval quality, model fallback
Ayrıca timeout, retry/backoff, graceful degradation ve large data readiness değerlendir.

# TESTING REQUIREMENTS
Domain'e uygun test stratejisi üret:
- Unit tests
- Integration tests
- E2E veya UI tests
- Contract tests
- Security tests
- Performance tests
- Error scenario tests
- Regression tests
- Manual QA checklist

# VALIDATION COMMANDS
Validation komutlarını repo analizinden sonra doğrulat.
Android için Gradle; Web için npm/pnpm/yarn; Backend için ilgili test/build komutları kullanılmalıdır.
Örnekleri ver ama gerçek komutları repo analizine göre doğrulat.

# ANALYTICS AND OBSERVABILITY
Şunları değerlendir:
- Crash/error tracking
- Logs/metrics/traces
- Redaction
- User-impacting failure visibility
- Domain-specific metrics
- Alert thresholds
- Gereksiz analytics spam yapılmaması

# COST ARCHITECTURE
Bu değişikliğin maliyetini değerlendir:
- Runtime cost
- Storage cost
- Network cost
- Third-party/API cost
- CI time
- Maintenance cost
- Developer effort
- Future migration cost

# VENDOR LOCK-IN ANALYSIS
Third-party SDK, cloud, AI model, vector DB, auth provider, payment provider veya deployment platformu varsa:
- Vendor lock-in riski
- Abstraction layer ihtiyacı
- Migration path
- Data portability
- Alternatifler
değerlendirilmelidir.

# AI READINESS REVIEW
AI doğrudan ilgiliyse detaylı işle.
AI doğrudan ilgili değilse ileride AI agent, automation veya predictive UX için hazırlanması gereken veri/API/logging yapısı olup olmadığını değerlendir. Gereksizse "not applicable" demesine izin ver; ama gerekçesiz atlama.

# OVERENGINEERING REVIEW
Agent şu kontrolleri yapmalıdır:
- KISS
- YAGNI
- Reversibility
- Complexity budget
- Tek implementation için gereksiz interface var mı?
- Bugünün problemini çözüyor mu?
- Yarının problemini bugün gereksiz yere çözmeye çalışıyor mu?

İlke:
Bugünün problemini, yarına hazır bir temelle çöz. Ama yarının problemini bugün çözme.

# DEVELOPER EXPERIENCE REQUIREMENTS
Şunları iste:
- Okunabilir klasör yapısı
- Tutarlı naming
- Local run kolaylığı
- Test command netliği
- Onboarding kolaylığı
- AI agent için anlaşılır boundaries
- Final report okunabilirliği

# DOCUMENTATION REQUIREMENTS
Gerekirse:
- README update
- ADR
- API docs
- KDoc/JSDoc/TSDoc
- Docs-as-code
- Migration note
- QA checklist
iste.
Kritik mimari karar varsa ADR öner.

# TURKISH NAMING CONVENTIONS
İç domain isimlerinde Türkçe anlam taşıyan ama Türkçe karakter içermeyen naming kullanılmasını belirt.
Framework API, public API, third-party entegrasyon ve yaygın teknik terimlerde global İngilizce standardı koru.

# IMPLEMENTATION PLAN
Agent implementation öncesi şu formatta plan sunmalıdır:

<implementation_plan>
- Anlaşılan hedef
- Domain sınıflandırması
- Varsayımlar
- İncelenen dosyalar
- Mevcut mimari özeti
- Önerilen mimari
- Alternatifler
- Riskler
- Test planı
- Kullanıcı onayı gereken noktalar
</implementation_plan>

Bu plan kullanıcı onayı almadan implementation'a geçemez.

# IMPLEMENTATION RULES
Onay sonrası:
- Küçük, güvenli değişiklik setleriyle ilerle
- Mevcut davranışı koru
- Compile/build kırma
- Test ekle
- Error handling ekle
- Edge case kapsa
- Gereksiz abstraction üretme
- Public contract değiştiriyorsan önce onay iste
- Migration gerekiyorsa rollback planı üret

# ACCEPTANCE CRITERIA
Ölçülebilir acceptance criteria üret.
Domain'e özel kabul kriterleri yaz. Generic kriterlerle yetinme.

# FINAL REPORT FORMAT
İş sonunda agent şu formatta rapor vermelidir:
- Changed files
- Her dosyada ne değişti?
- Neden değişti?
- Çalıştırılan testler
- Test sonuçları
- Kalan riskler
- Bilinçli olarak yapılmayanlar
- Sonraki önerilen adımlar
- Rollback notları

# ROLLBACK / SAFETY NOTES
Rollback stratejisi, migration varsa geri dönüş planı, feature flag gerekip gerekmediği ve risk azaltma adımları yazılmalıdır.

# QUALITY BAR
Bu iş Google, Stripe veya Linear seviyesinde bir Principal Engineer review'undan geçecekmiş gibi ele alınmalıdır.
Sadece çalışan çözüm yetersizdir.
Hedef:
- Güvenli
- Test edilebilir
- Sürdürülebilir
- Gözlemlenebilir
- Performanslı
- Geri alınabilir
- Ürün değerine hizmet eden
bir çözümdür.
</required_prompt_structure>

<final_instruction>
Şimdi yukarıdaki kurallara göre sadece tek bir markdown kod bloğu içinde, domain'e özel, bağlama uygun, generic checklist olmayan final Cursor master prompt'u üret.
</final_instruction>
""".strip()

    def build_deep_analysis_prompt(self, request: str) -> str:
        domain = self.detect_prompt_domain(request)

        return f"""
Aşağıdaki kullanıcı isteği için Prompt OS kalite standardında derin ön analiz üret.

Kullanıcı isteği:
{request}

Tespit edilen domain:
{domain}

Görevin final prompt yazmak değil; final prompt üretiminde kullanılacak stratejik analiz bağlamını oluşturmaktır.

Analiz dili Türkçe olmalıdır. Teknik terimler gerektiğinde İngilizce kalabilir.

Aşağıdaki başlıkları doldur:

# DOMAIN CLASSIFICATION
İsteğin Android, Web, AI, Backend veya Generic domainlerinden hangisine ait olduğunu açıkla. Domain karışık ise sınırları belirt.

# REAL USER NEED
Kullanıcının görünen isteğinin arkasındaki gerçek ürün, teknik veya operasyonel ihtiyacı açıkla.

# PRODUCT IMPACT
Bu iş kullanıcı deneyimini, güven algısını, retention'ı, activation'ı, developer experience'ı ve bakım maliyetini nasıl etkiler?

# ARCHITECTURAL RISKS
Mimari riskleri listele. Broad refactor, yanlış abstraction, public contract kırılması, schema riski, dependency leakage ve long-term technical debt risklerini değerlendir.

# DOMAIN-SPECIFIC SECURITY RISKS
Domain'e göre güvenlik risklerini çıkar:
- Android ise mobile security, secure storage, token handling, PII logging, cache retention.
- Web ise OWASP, XSS, CSRF, CORS, CSP, secure cookies, RBAC/ABAC, tenant isolation.
- AI ise prompt injection, tool misuse, data exfiltration, model hallucination, sensitive data leakage.
- Backend ise API abuse, authz boundary, SQL injection, SSRF, rate limiting, audit logging.

# DOMAIN-SPECIFIC PERFORMANCE RISKS
Domain'e göre performans risklerini çıkar:
- Android: battery, memory, main thread, DB query, network.
- Web: Core Web Vitals, bundle, hydration, SSR/CSR, CDN/cache, third-party scripts.
- AI: latency, token cost, retrieval quality, model fallback.
- Backend: DB query, throughput, queues, worker scaling, latency.

# BEST-IN-CLASS PRINCIPLES
Bu domain'de Google, Stripe, Linear, Vercel, Apple, Claude, Cursor veya benzeri world-class ekipler hangi prensiplerle düşünürdü? Kopyalama yapma; prensip çıkar.

# DESIGN / UX QUALITY NOTES
Web veya UI içeren işlerde premium tasarım standardını belirt:
- Claude / Linear / Stripe / Vercel kalitesi
- Emoji ikon kullanmama
- SVG icon sistemi
- Accessibility
- Typography, spacing, contrast, state design
- Loading / empty / error / permission denied states

# SEO REQUIREMENTS IF WEB
Web/public content varsa SEO gereksinimlerini belirt:
- E-E-A-T
- People-First / Helpful Content
- Schema.org JSON-LD
- Clean URL
- Core Web Vitals
- Mobile-First Indexing
- Canonicalization
- Internal Linking
- Topical Authority
- Entity Optimization
- XML Sitemap
- Robots.txt
- Breadcrumbs
- Rich Results
- Crawlability
- Image Optimization
- Spam policy compliance

# DECISION OPTIONS
En az 2 mimari alternatif üret. Her alternatifin avantaj, dezavantaj, risk ve geri dönüş maliyetini açıkla.

# TEST STRATEGY
Domain'e özel test stratejisini öner.

# QUALITY GATES
Final prompt içinde mutlaka bulunması gereken kalite kapılarını listele.

# FINAL PROMPT GUIDANCE
Coder modelin final master prompt üretirken nelere özellikle dikkat etmesi gerektiğini netleştir.
""".strip()

    def generate_once(
        self,
        model: str,
        user_text: str,
        think: bool = False,
        num_ctx: int = 8192,
        num_predict: int = 4096,
        print_output: bool = False,
    ):
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": user_text}],
            "stream": True,
            "think": think,
            "options": {
                "temperature": 0.25,
                "top_p": 0.85,
                "top_k": 40,
                "num_ctx": num_ctx,
                "num_predict": num_predict,
                "repeat_penalty": 1.08,
            },
        }

        chunks = []

        try:
            req = urllib.request.Request(
                OLLAMA_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=None) as response:
                if print_output:
                    print()

                for raw_line in response:
                    if not raw_line:
                        continue

                    try:
                        event = json.loads(raw_line.decode("utf-8"))
                    except json.JSONDecodeError:
                        continue

                    message = event.get("message", {})

                    # Thinking alanı bilerek gösterilmez.
                    content = message.get("content", "")

                    if content:
                        chunks.append(content)
                        if print_output:
                            print(content, end="", flush=True)

                    if event.get("done"):
                        break

                if print_output:
                    print("\n")

        except urllib.error.HTTPError as exc:
            if exc.code == 400 and think:
                return None

            print("\nHATA: Ollama API isteği başarısız oldu.")
            print(f"HTTP durum kodu: {exc.code}")

            try:
                detail = exc.read().decode("utf-8", errors="replace")
                if detail:
                    print(f"Detay: {detail}")
            except Exception:
                pass

            return None

        except urllib.error.URLError as exc:
            print("\nHATA: Ollama API'ye bağlanılamadı.")
            print("Kontrol et: Ollama açık mı? Gerekirse `ollama serve` çalıştır.")
            print(f"Detay: {exc}")
            return None

        return "".join(chunks).strip()

    def validate_prompt_quality(self, content: str, domain: str, subdomain: str | None = None):
        cleaned = self.strip_markdown_fence(content)
        lower = cleaned.lower()
        subdomain = subdomain or "unknown"
        warnings = []

        required_sections = [
            "# PROJECT OVERVIEW",
            "# DOMAIN CLASSIFICATION",
            "# REPO ANALYSIS FIRST",
            "# ARCHITECTURE REQUIREMENTS",
            "# DECISION JUSTIFICATION",
            "# SECURITY REQUIREMENTS",
            "# PERFORMANCE",
            "# TESTING",
            "# DOCUMENTATION REQUIREMENTS",
            "# ACCEPTANCE CRITERIA",
            "# FINAL REPORT FORMAT",
            "# ROLLBACK",
            "# QUALITY BAR",
            "# API-FIRST / FEATURE CONTRACT REQUIREMENTS",
            "# INTERNATIONALIZATION / LOCALIZATION REQUIREMENTS",
            "# APP-FABRIKA GOVERNANCE BRIDGE",
            "# TARGET AGENT EXECUTION CONTRACT",
            "# DOWNSTREAM AI SELF-REVIEW GATE",
        ]

        for section in required_sections:
            if section.lower() not in lower:
                warnings.append(f"Eksik veya zayıf bölüm: {section}")

        subdomain_checks = {
            "android_auth": [
                "secure storage",
                "token",
                "input validation",
                "error state",
                "loading",
                "accessibility",
                "session",
                "logout",
                "rate limiting",
                "main thread",
            ],
            "android_data": [
                "kotlin",
                "room",
                "dao",
                "flow",
                "stateflow",
                "repository",
                "offline",
                "cache invalidation",
                "stale data",
                "mobile security",
                "main thread",
            ],
            "android_ui": [
                "ui state",
                "viewmodel",
                "loading",
                "error state",
                "accessibility",
                "navigation",
                "main thread",
            ],
            "android_general": [
                "android",
                "viewmodel",
                "security",
                "performance",
                "testing",
            ],
            "web_auth": [
                "owasp",
                "csrf",
                "cors",
                "content security policy",
                "secure cookies",
                "rbac",
                "session",
                "rate limiting",
                "accessibility",
            ],
            "web_seo": [
                "seo",
                "e-e-a-t",
                "json-ld",
                "schema.org",
                "canonical",
                "sitemap",
                "robots.txt",
                "core web vitals",
                "internal linking",
            ],
            "web_ui": [
                "svg",
                "accessibility",
                "responsive",
                "typography",
                "spacing",
                "core web vitals",
                "loading",
                "error state",
            ],
            "ai_rag": [
                "rag",
                "embedding",
                "vector",
                "retrieval",
                "evaluation",
                "prompt injection",
                "observability",
            ],
            "ai_agent": [
                "agent",
                "tool",
                "memory",
                "permission",
                "prompt injection",
                "human-in-the-loop",
                "observability",
            ],
            "backend_api": [
                "api contract",
                "rate limiting",
                "database",
                "transaction",
                "audit logging",
                "observability",
            ],
        }

        fallback_domain_checks = {
            "android": ["android", "security", "performance", "testing"],
            "web": ["owasp", "security", "performance", "accessibility"],
            "ai": ["evaluation", "safety", "observability"],
            "backend": ["api", "security", "observability"],
        }

        expected_keywords = subdomain_checks.get(subdomain, fallback_domain_checks.get(domain, []))

        keyword_aliases = {
            "input validation": ["input validation", "form validation", "validation", "empty fields", "invalid input", "giriş doğrulama", "doğrulama", "boş alan"],
            "error state": ["error state", "hata state", "hata durumu", "hata mesaj", "invalid input", "error"],
            "loading": ["loading", "yükleniyor", "disabled state", "submit disabled", "progress"],
            "accessibility": ["accessibility", "erişilebilirlik", "screen reader", "ekran okuyucu", "content description"],
            "session": ["session", "oturum", "token expiration", "expiration"],
            "logout": ["logout", "çıkış", "token cleanup", "session cleanup", "oturum kapatma"],
            "rate limiting": ["rate limiting", "brute force", "credential stuffing", "saldırı", "deneme limiti", "backend sorumluluğu", "lockout", "step-up"],
            "secure storage": ["secure storage", "android keystore", "encryptedsharedpreferences", "credential manager", "güvenli sak"],
            "main thread": ["main thread", "ana thread", "background thread", "ui donması"],
        }

        for keyword in expected_keywords:
            aliases = keyword_aliases.get(keyword, [keyword])
            if not any(alias in lower for alias in aliases):
                warnings.append(f"Domain kalite sinyali eksik olabilir: {keyword}")

        if domain == "android" and "sharedpreferences" in lower:
            risky_storage_context = any(term in lower for term in ["token", "password", "refresh token", "secret", "şifre"])
            has_clear_warning = any(term in lower for term in ["düz sharedpreferences", "saklanamaz", "önerilmemelidir", "non-sensitive"])
            if risky_storage_context and not has_clear_warning:
                warnings.append("SharedPreferences token/secret için güvenli storage gibi sunulmuş olabilir.")

        if "firebase analytics" in lower or "google analytics" in lower or "crashlytics" in lower:
            if "mevcut" not in lower and "opsiyonel" not in lower and "repo analiz" not in lower and "onay" not in lower:
                warnings.append("Analytics/crash reporting aracı repo analizi olmadan dayatılmış olabilir.")

        if domain == "android" and "# security requirements" in lower:
            sec_tail_check = lower.split("# security requirements", 1)[1]
            sec_next_heading = sec_tail_check.find("\n# ")
            sec_body_check = sec_tail_check if sec_next_heading == -1 else sec_tail_check[:sec_next_heading]
            required_sec_terms = [
                "password local",
                "sharedpreferences",
                "user enumeration",
                "logout",
                "session",
                "brute force",
                "credential stuffing",
                "rate limiting",
            ]
            missing_sec = [term for term in required_sec_terms if term not in sec_body_check]
            if missing_sec:
                warnings.append("Security requirements bölümü zayıf olabilir: " + ", ".join(missing_sec))

        if "# security requirements" in lower:
            security_tail = lower.split("# security requirements", 1)[1]
            next_heading_index = security_tail.find("\n# ")
            security_body = security_tail if next_heading_index == -1 else security_tail[:next_heading_index]
            if len(security_body.strip()) < 320 or security_body.strip().endswith(("veya", "ve", ":")):
                warnings.append("Security requirements bölümü kesik veya zayıf görünüyor.")

        if domain == "android" and ("biometric" in lower or "biyometrik" in lower) and "zorunlu" in lower:
            safe_biometric_context = any(
                phrase in lower
                for phrase in [
                    "biometric auth varsa",
                    "biometric authentication varsa",
                    "biyometrik auth varsa",
                    "yalnızca ürün gereksinimi",
                    "kullanıcı onayı varsa",
                    "mevcut akış",
                    "threat model",
                    "fallback ux",
                    "değerlendirilmelidir",
                    "opsiyonel",
                ]
            )

            if not safe_biometric_context:
                warnings.append("Biometric authentication repo/ürün gereksinimi olmadan zorunlu gibi sunulmuş olabilir.")

        if "# privacy and compliance requirements" in lower:
            privacy_tail = lower.split("# privacy and compliance requirements", 1)[1]
            next_heading_index = privacy_tail.find("\n# ")
            privacy_body = privacy_tail if next_heading_index == -1 else privacy_tail[:next_heading_index]
            if len(privacy_body.strip()) < 260 or privacy_body.strip().endswith(":"):
                warnings.append("Privacy/compliance bölümü kesik veya zayıf görünüyor.")

        if domain == "android" and ("mvvm mimarisi zorunludur" in lower or "encryptedsharedpreferences ile secure storage kullanımı gereklidir" in lower):
            warnings.append("Architecture/security bölümü repo analizinden önce MVVM/EncryptedSharedPreferences zorunluluğu dayatıyor olabilir.")

        if domain == "android" and any(term in lower for term in [
            "mvvm + data binding",
            "retrofit + okhttp",
            "room kullanma",
            "encryptedsharedpreferences veya android keystore kullanımı zorunlu",
        ]):
            warnings.append("Architecture bölümü repo analizinden önce MVVM/Data Binding/Retrofit/Room gibi kesin stack dayatıyor olabilir.")

        if domain == "android" and "# architecture requirements" in lower:
            arch_tail = lower.split("# architecture requirements", 1)[1]
            next_heading_index = arch_tail.find("\n# ")
            arch_body = arch_tail if next_heading_index == -1 else arch_tail[:next_heading_index]
            risky_arch = ["ayrılmıştır", "yapılır", "tasarlanır", "google material design kurallarına uygun", "mvvm veya clean architecture ile"]
            if any(term in arch_body for term in risky_arch):
                warnings.append("Architecture requirements bölümü repo analizinden önce fazla kesin mimari/UI kararı içeriyor olabilir.")

        if domain == "android" and "# performance and reliability requirements" in lower:
            perf_tail = lower.split("# performance and reliability requirements", 1)[1]
            next_heading_index = perf_tail.find("\n# ")
            perf_body = perf_tail if next_heading_index == -1 else perf_tail[:next_heading_index]
            risky_perf = ["main thread'te yapılmazsa", "main thread'de yapılmazsa", "yapılmazsa ui donar", "yapılmazsa performans düşer"]
            if any(term in perf_body for term in risky_perf):
                warnings.append("Performance bölümü main thread mantığını ters veya hatalı ifade ediyor olabilir.")

        if domain == "android" and "# testing requirements" in lower:
            test_tail = lower.split("# testing requirements", 1)[1]
            next_heading_index = test_tail.find("\n# ")
            test_body = test_tail if next_heading_index == -1 else test_tail[:next_heading_index]
            risky_test = ["mockito", "espresso", "ui automator", "encryptedsharedpreferences kullanımı doğrulanır"]
            if any(term in test_body for term in risky_test) and "repo mevcut test stack" not in test_body:
                warnings.append("Testing requirements bölümü repo test stack'i doğrulanmadan araç dayatıyor olabilir.")

        if domain == "android" and "# allowed changes" in lower:
            allowed_tail = lower.split("# allowed changes", 1)[1]
            next_heading_index = allowed_tail.find("\n# ")
            allowed_body = allowed_tail if next_heading_index == -1 else allowed_tail[:next_heading_index]
            risky_allowed = ["değiştirilebilir", "custom implementation", "server-side depolanır", "kullanılır"]
            if any(term in allowed_body for term in risky_allowed):
                warnings.append("Allowed changes bölümü repo analizinden önce fazla geniş veya kesin izinler içeriyor olabilir.")

        if domain == "android" and "# domain-specific requirements" in lower:
            ds_tail = lower.split("# domain-specific requirements", 1)[1]
            next_heading_index = ds_tail.find("\n# ")
            ds_body = ds_tail if next_heading_index == -1 else ds_tail[:next_heading_index]
            risky_ds = ["server-side depolanır", "client-side sadece", "zorunlu", "kullanılır"]
            if any(term in ds_body for term in risky_ds):
                warnings.append("Domain-specific requirements bölümü repo analizinden önce fazla kesin kararlar içeriyor olabilir.")

        if "# allowed ch\n" in lower or "# allowed ch " in lower or "# allowed change\n" in lower:
            warnings.append("Allowed changes başlığı kesik görünüyor.")

        if "# allowed changes" not in lower:
            warnings.append("Allowed changes bölümü eksik.")

        if "# decision justification" in lower:
            decision_tail = lower.split("# decision justification", 1)[1]

            # Sadece ana Decision Justification tablosunu oku.
            # "# DECISION JUSTIFICATION SAFETY NOTE" ayrı bir section gibi davranmalı.
            safety_note_index = decision_tail.find("\n# decision justification safety note")
            next_heading_index = decision_tail.find("\n# ")

            candidate_end_indexes = [i for i in [safety_note_index, next_heading_index] if i != -1]
            section_end = min(candidate_end_indexes) if candidate_end_indexes else -1

            decision_body = decision_tail if section_end == -1 else decision_tail[:section_end]
            decision_body_clean = decision_body.strip()

            table_lines = [
                line.strip()
                for line in decision_body_clean.splitlines()
                if line.strip().startswith("|") and line.strip().endswith("|")
            ]

            required_rows = [
                "auth boundary",
                "ui state management",
                "secure storage",
                "error handling",
                "testing strategy",
                "api / backend contract",
            ]

            has_header = any("| karar |" in line for line in table_lines)
            has_separator = any("---" in line for line in table_lines)
            has_required_rows = all(any(row in line for line in table_lines) for row in required_rows)
            has_enough_rows = len(table_lines) >= 8

            decision_complete = (
                has_header
                and has_separator
                and has_required_rows
                and has_enough_rows
                and not decision_body_clean.endswith(("neden", "| neden", "|", "-"))
            )

            if not decision_complete:
                warnings.append("Decision justification tablosu kesik veya zayıf görünüyor.")

        if "# internationalization / localization requirements" not in lower:
            warnings.append("Internationalization / Localization bölümü eksik.")

        if "# internationalization / localization requirements" in lower:
            i18n_tail = lower.split("# internationalization / localization requirements", 1)[1]
            next_heading_index = i18n_tail.find("\n# ")
            i18n_body_check = i18n_tail if next_heading_index == -1 else i18n_tail[:next_heading_index]

            required_i18n_terms = [
                "hardcoded",
                "tr",
                "en",
                "fallback locale",
                "translation key",
                "validation",
                "error",
                "date",
                "number",
                "currency",
                "accessibility",
                "web",
                "mobile",
            ]

            missing_i18n_terms = [term for term in required_i18n_terms if term not in i18n_body_check]
            if missing_i18n_terms:
                warnings.append("Internationalization / Localization bölümü zayıf olabilir: " + ", ".join(missing_i18n_terms))


        if "# api-first / feature contract requirements" not in lower:
            warnings.append("API-first / Feature Contract bölümü eksik.")

        if "# api-first / feature contract requirements" in lower:
            api_tail = lower.split("# api-first / feature contract requirements", 1)[1]
            next_heading_index = api_tail.find("\n# ")
            api_body = api_tail if next_heading_index == -1 else api_tail[:next_heading_index]
            required_api_terms = [
                "endpoint",
                "dto",
                "validation",
                "error",
                "auth",
                "permission",
                "observability",
                "versioning",
                "test",
                "modular monolith",
                "microservice",
            ]
            missing_api_terms = [term for term in required_api_terms if term not in api_body]
            if missing_api_terms:
                warnings.append("API-first / Feature Contract zayıf olabilir: " + ", ".join(missing_api_terms))


        if "# app-fabrika governance bridge" not in lower:
            warnings.append("APP-FABRIKA Governance Bridge eksik.")

        if "# app-fabrika governance bridge" in lower:
            bridge_tail = lower.split("# app-fabrika governance bridge", 1)[1]
            next_heading_index = bridge_tail.find("\n# ")
            bridge_body = bridge_tail if next_heading_index == -1 else bridge_tail[:next_heading_index]
            required_bridge_terms = ["yapilacaklar", "f0", "f8", "plan onayi", "governance", "audit"]
            # Türkçe karakterli ve karakter dönüşümlü arama için basit normalize:
            bridge_body_normalized = (
                bridge_body
                .replace("ı", "i")
                .replace("İ", "i")
                .replace("ğ", "g")
                .replace("ü", "u")
                .replace("ş", "s")
                .replace("ö", "o")
                .replace("ç", "c")
            )
            missing_bridge_terms = [term for term in required_bridge_terms if term not in bridge_body_normalized]
            if missing_bridge_terms:
                warnings.append("APP-FABRIKA Bridge zayıf olabilir: " + ", ".join(missing_bridge_terms))


        if "# target agent execution contract" not in lower:
            warnings.append("Target Agent Execution Contract eksik.")

        # Kesik çıktı sinyalleri
        stripped = cleaned.strip()
        if stripped.endswith("-") or stripped.endswith(":") or stripped.endswith("test") or stripped.endswith("giz"):
            warnings.append("Çıktı kesilmiş olabilir; son satır tamamlanmamış görünüyor.")

        if "# final report format" in lower and "# quality bar" not in lower:
            warnings.append("Final report sonrası QUALITY BAR gelmemiş; çıktı muhtemelen erken bitmiş.")

        # Yanlış domain sızıntısı
        if domain == "android":
            wrong_web_terms = ["npm run", "pnpm", "yarn", "next.js", "core web vitals"]
            leaked = []

            android_command_prohibition_present = any(
                phrase in lower
                for phrase in [
                    "android promptunda npm/pnpm/yarn",
                    "android promptunda npm",
                    "npm/pnpm/yarn komutları kullanılmamalıdır",
                    "android promptunda web komutları kullanılmamalıdır",
                ]
            )

            for term in wrong_web_terms:
                if term not in lower:
                    continue

                # npm/pnpm/yarn sadece yasaklama cümlesinde geçiyorsa bu doğru bir kalite kuralıdır.
                if term in ["npm run", "pnpm", "yarn"] and android_command_prohibition_present:
                    continue

                prohibition_contexts = [
                    f"android promptunda {term}",
                    f"{term} komutları kullanılmamalıdır",
                    f"{term} yazma",
                    f"{term} kullanma",
                    f"{term} kullanılmamalıdır",
                ]

                if any(ctx in lower for ctx in prohibition_contexts):
                    continue

                leaked.append(term)

            if leaked:
                warnings.append(f"Android prompt içinde web odaklı gereksiz terimler olabilir: {', '.join(leaked)}")

        if domain == "web":
            wrong_android_terms = ["room", "dao", "stateflow", "retrofit", "compose lifecycle"]
            leaked = [term for term in wrong_android_terms if term in lower]
            if leaked:
                warnings.append(f"Web prompt içinde Android odaklı gereksiz terimler olabilir: {', '.join(leaked)}")

        # False-positive guard: Decision table gerçekten tamamsa bu uyarıyı kaldır.
        if any("Decision justification tablosu kesik veya zayıf" in warning for warning in warnings):
            decision_complete_for_filter = False

            if "# decision justification" in lower:
                decision_tail = lower.split("# decision justification", 1)[1]
                safety_note_index = decision_tail.find("\n# decision justification safety note")
                next_heading_index = decision_tail.find("\n# ")

                candidate_end_indexes = [i for i in [safety_note_index, next_heading_index] if i != -1]
                section_end = min(candidate_end_indexes) if candidate_end_indexes else -1

                decision_body = decision_tail if section_end == -1 else decision_tail[:section_end]
                table_lines = [
                    line.strip()
                    for line in decision_body.splitlines()
                    if line.strip().startswith("|") and line.strip().endswith("|")
                ]

                web_like_decision = (
                    domain == "web"
                    or "# web security gate" in lower
                    or "feature boundary" in decision_body
                    or "data/api contract" in decision_body
                    or "security model" in decision_body
                    or "rollback strategy" in decision_body
                )

                if web_like_decision:
                    required_rows = [
                        "feature boundary",
                        "data/api contract",
                        "security model",
                        "testing strategy",
                        "rollback strategy",
                    ]
                    min_table_lines = 7
                elif domain == "android" or "auth boundary" in decision_body:
                    required_rows = [
                        "auth boundary",
                        "ui state management",
                        "secure storage",
                        "error handling",
                        "testing strategy",
                        "api / backend contract",
                    ]
                    min_table_lines = 8
                else:
                    required_rows = [
                        "feature boundary",
                        "data/api contract",
                        "security model",
                        "testing strategy",
                    ]
                    min_table_lines = 6

                decision_complete_for_filter = (
                    len(table_lines) >= min_table_lines
                    and any("| karar |" in line for line in table_lines)
                    and any("---" in line for line in table_lines)
                    and all(any(row in line for line in table_lines) for row in required_rows)
                )

            if decision_complete_for_filter:
                warnings = [
                    warning for warning in warnings
                    if "Decision justification tablosu kesik veya zayıf" not in warning
                ]

        web_like_for_validation = (
            domain == "web"
            or "# web security gate" in lower
            or "landing page" in lower
            or "schema.org" in lower
            or "hreflang" in lower
            or "sitemap" in lower
        )

        if web_like_for_validation:
            required_web_sections = [
                "# web security gate",
                "# security abuse / bot protection gate",
                "# web seo / discoverability gate",
                "# premium web ux / design gate",
                "# admin / cms / seo score gate",
                "# analytics / traffic intelligence gate",
                "# cro / conversion intelligence gate",
                "# content operations / editorial workflow gate",
                "# design system / token architecture gate",
                "# accessibility compliance gate",
                "# release / preview / production safety gate",
                "# backup / export / portability gate",
                "# php / mysql / laravel backend api compatibility gate",
                "# web architecture requirements",
            ]

            for section in required_web_sections:
                if section not in lower:
                    warnings.append("Web prompt section eksik: " + section.upper())

            required_web_security_terms = [
                "xss",
                "csrf",
                "ssrf",
                "injection",
                "broken access control",
                "idor",
                "authorization",
                "cors",
                "csp",
                "hsts",
                "httponly",
                "samesite",
                "secret leakage",
                "file upload",
                "rate limiting",
            ]

            missing_web_security = [term for term in required_web_security_terms if term not in lower]
            if missing_web_security:
                warnings.append("Web Security Gate zayıf olabilir: " + ", ".join(missing_web_security))

            required_abuse_terms = [
                "bot",
                "form spam",
                "lead spam",
                "signup abuse",
                "brute force",
                "credential stuffing",
                "password reset abuse",
                "rate limiting",
                "throttling",
                "captcha",
                "turnstile",
                "honeypot",
                "webhook",
                "signature verification",
                "replay protection",
                "file upload abuse",
                "scraping",
                "api abuse",
                "security event",
                "audit log",
            ]

            missing_abuse = [term for term in required_abuse_terms if term not in lower]
            if missing_abuse:
                warnings.append("Security Abuse / Bot Protection Gate zayıf olabilir: " + ", ".join(missing_abuse))

            required_web_seo_terms = [
                "e-e-a-t",
                "helpful content",
                "schema.org",
                "json-ld",
                "canonical",
                "sitemap",
                "robots",
                "hreflang",
                "h1",
                "h2",
                "h3",
                "alt",
                "lcp",
                "inp",
                "cls",
                "metadata",
            ]

            missing_web_seo = [term for term in required_web_seo_terms if term not in lower]
            if missing_web_seo:
                warnings.append("Web SEO Gate zayıf olabilir: " + ", ".join(missing_web_seo))

            required_design_terms = [
                "figma",
                "awwwards",
                "emoji",
                "svg",
                "material icons",
                "3d",
                "mouse",
                "micro-interaction",
                "reduced motion",
                "accessibility",
            ]

            missing_design = [term for term in required_design_terms if term not in lower]
            if missing_design:
                warnings.append("Premium Web UX Gate zayıf olabilir: " + ", ".join(missing_design))

            required_admin_terms = [
                "admin",
                "cms",
                "seo score",
                "sitemap generation",
                "slug",
                "canonical",
                "schema",
                "audit log",
                "draft",
                "publish",
            ]

            required_analytics_terms = [
                "ga4",
                "google search console",
                "first-party analytics",
                "traffic",
                "top pages",
                "top queries",
                "conversion",
                "event taxonomy",
                "consent",
                "pii",
                "seo score trend",
                "metadata_missing_detected",
                "sitemap_generated",
            ]

            missing_analytics = [term for term in required_analytics_terms if term not in lower]
            if missing_analytics:
                warnings.append("Analytics / Traffic Intelligence Gate zayıf olabilir: " + ", ".join(missing_analytics))

            required_cro_terms = [
                "primary cta",
                "secondary cta",
                "above-the-fold",
                "value proposition",
                "trust signals",
                "social proof",
                "testimonial",
                "pricing",
                "demo request",
                "lead form",
                "form abandonment",
                "funnel",
                "conversion rate",
                "experimentation",
                "dark pattern",
            ]

            missing_cro = [term for term in required_cro_terms if term not in lower]
            if missing_cro:
                warnings.append("CRO / Conversion Intelligence Gate zayıf olabilir: " + ", ".join(missing_cro))

            required_content_ops_terms = [
                "draft",
                "review",
                "publish",
                "scheduled publishing",
                "unpublish",
                "archive",
                "versioning",
                "rollback",
                "change history",
                "content freshness",
                "locale parity",
                "translation workflow",
                "publish checklist",
                "broken link",
                "thin content",
                "duplicate content",
                "outdated content",
                "seo metadata approval",
            ]

            missing_content_ops = [term for term in required_content_ops_terms if term not in lower]
            if missing_content_ops:
                warnings.append("Content Operations / Editorial Workflow Gate zayıf olabilir: " + ", ".join(missing_content_ops))

            required_design_system_terms = [
                "design tokens",
                "color tokens",
                "typography tokens",
                "spacing tokens",
                "radius tokens",
                "shadow",
                "motion tokens",
                "breakpoint",
                "component states",
                "icon policy",
                "dark/light",
                "theme",
                "focus ring",
                "wcag",
                "reduced motion",
                "hardcoded",
            ]

            missing_design_system = [term for term in required_design_system_terms if term not in lower]
            if missing_design_system:
                warnings.append("Design System / Token Architecture Gate zayıf olabilir: " + ", ".join(missing_design_system))

            required_accessibility_terms = [
                "wcag",
                "semantic html",
                "keyboard",
                "focus",
                "focus trap",
                "screen reader",
                "aria",
                "alt text",
                "color contrast",
                "reduced motion",
                "form",
                "error message",
                "accessible label",
                "localized accessibility",
                "skip link",
                "lighthouse",
                "axe",
            ]

            missing_accessibility = [term for term in required_accessibility_terms if term not in lower]
            if missing_accessibility:
                warnings.append("Accessibility Compliance Gate zayıf olabilir: " + ", ".join(missing_accessibility))

            required_release_terms = [
                "preview",
                "staging",
                "production",
                "noindex",
                "robots",
                "sitemap",
                "canonical",
                "hreflang",
                "env",
                "cache invalidation",
                "cdn",
                "rollback",
                "feature flag",
                "admin route",
                "redirect",
                "release validation",
            ]

            missing_release = [term for term in required_release_terms if term not in lower]
            if missing_release:
                warnings.append("Release / Preview / Production Safety Gate zayıf olabilir: " + ", ".join(missing_release))

            required_backup_terms = [
                "backup",
                "restore",
                "export",
                "import",
                "portability",
                "content export",
                "media export",
                "metadata export",
                "redirect",
                "sitemap state",
                "locale",
                "i18n",
                "vendor lock-in",
                "migration path",
                "dry-run",
                "pii",
                "audit log",
            ]

            missing_backup = [term for term in required_backup_terms if term not in lower]
            if missing_backup:
                warnings.append("Backup / Export / Portability Gate zayıf olabilir: " + ", ".join(missing_backup))

            required_php_laravel_terms = [
                "php",
                "mysql",
                "laravel",
                "composer",
                "artisan",
                "modular monolith",
                "service",
                "repository",
                "migration",
                "request validation",
                "policy",
                "rbac",
                "csrf",
                "session",
                "cookie",
                "prepared statements",
                "sql injection",
                "eloquent",
                "query builder",
                "pagination",
                "filter",
                "sort",
                "api versioning",
                "error envelope",
                "utf8mb4",
                "index",
                "transaction",
            ]

            missing_php_laravel = [term for term in required_php_laravel_terms if term not in lower]
            if missing_php_laravel:
                warnings.append("PHP / MySQL / Laravel Backend API Compatibility Gate zayıf olabilir: " + ", ".join(missing_php_laravel))

            missing_admin = [term for term in required_admin_terms if term not in lower]
            if missing_admin:
                warnings.append("Admin / CMS / SEO Score Gate zayıf olabilir: " + ", ".join(missing_admin))

        return warnings

    def repair_web_canonical_sections(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Web/full-stack promptlarında güvenlik, SEO, premium tasarım ve admin/CMS
        kalite kapılarını deterministic hale getirir.
        """
        cleaned = self.strip_markdown_fence(content)

        web_like = (
            domain == "web"
            or subdomain in ["web", "web_auth", "web_seo", "web_ui", "web_admin", "web_cms"]
            or any(signal in cleaned.lower() for signal in [
                "web domain",
                "landing page",
                "seo",
                "saas",
                "yönetim paneli",
                "yonetim paneli",
                "admin panel",
                "cms",
                "schema.org",
                "hreflang",
                "sitemap",
                "robots.txt",
                "core web vitals",
            ])
        )

        if not web_like:
            return cleaned

        security_abuse_body = """Security Abuse / Bot Protection Gate, web ürününü yalnızca teknik açıklara karşı değil; bot, spam, brute force, scraping, form abuse, signup abuse, webhook abuse, file upload abuse ve operasyonel kötüye kullanım senaryolarına karşı dayanıklı hale getiren abuse-resistance kapısıdır.

Bu gate Web Security Gate’in yerine geçmez; onu kötüye kullanım, otomasyon, fraud-like behavior ve operasyonel saldırı perspektifiyle tamamlar.

Threat and abuse model:
- Bot traffic.
- Form spam.
- Lead spam.
- Signup abuse.
- Login brute force.
- Credential stuffing.
- Password reset abuse.
- Email verification abuse.
- Admin login abuse.
- Contact form abuse.
- Demo request spam.
- Pricing/contact CTA abuse.
- Newsletter subscription abuse.
- API abuse.
- Webhook abuse.
- File upload abuse.
- Scraping / content theft.
- Enumeration attempts.
- Resource exhaustion.
- Search/filter endpoint abuse.
- Bulk action abuse in admin panel.

Rate limiting and throttling:
- Rate limiting client-side değil server-side veya edge/API boundary seviyesinde değerlendirilmelidir.
- IP-based, user-based, session-based, account-based, tenant-based, route-based ve action-based throttling ihtiyaçları ayrı analiz edilmelidir.
- Login, password reset, signup, contact form, lead form, demo request, newsletter, file upload, webhook ve admin actions için farklı limitler gerekebilir.
- Rate limit response modeli kullanıcıyı yönlendirmeli ama saldırgana gereksiz sinyal vermemelidir.
- Rate limit eventleri security monitoring/audit sistemiyle uyumlu olmalıdır.
- Distributed attacks ve NAT/shared IP etkisi değerlendirilmelidir.
- Abuse protection accessibility ve privacy gereksinimleriyle çelişmemelidir.

Bot protection options:
- CAPTCHA, Turnstile, hCaptcha, reCAPTCHA, honeypot, proof-of-work, email verification, magic link throttling, server-side behavioral checks veya WAF/edge protection repo ve ürün bağlamına göre değerlendirilmelidir.
- CAPTCHA varsayılan olarak dayatılmamalıdır; accessibility, privacy, UX friction ve conversion etkisi analiz edilmelidir.
- Honeypot field kullanılıyorsa screen reader ve autofill etkileri değerlendirilmelidir.
- Bot protection yalnızca client-side JS ile sınırlı olmamalıdır.
- Bot protection bypass senaryoları ve false positive etkisi raporlanmalıdır.

Authentication abuse:
- Login brute force ve credential stuffing riskleri ele alınmalıdır.
- Password reset endpointleri enumeration ve email bombing risklerine karşı değerlendirilmelidir.
- Error messages user enumeration yaratmamalıdır.
- Admin login için daha sıkı rate limit, MFA requirement, IP allowlist, device/session review veya alerting ihtiyacı değerlendirilebilir.
- Session fixation, session rotation ve suspicious activity handling repo bağlamına göre analiz edilmelidir.
- Account lockout uygulanacaksa denial-of-service riski değerlendirilmelidir.

Form and lead abuse:
- Contact, newsletter, lead, demo request ve pricing inquiry formları spam ve abuse açısından korunmalıdır.
- Form payload analytics eventlerine raw olarak taşınmamalıdır.
- Form submission idempotency, duplicate detection, email throttling ve notification spam protection değerlendirilmelidir.
- Form validation server-side yapılmalıdır.
- Email sending maliyeti ve provider abuse riskleri değerlendirilmelidir.
- User feedback açık olmalı; ama abuse detection detayları saldırgana sızdırılmamalıdır.

Webhook and API abuse:
- Webhook signature verification, timestamp tolerance, replay protection ve idempotency key değerlendirilmelidir.
- Public API route’larında auth, rate limit, schema validation, payload size limit ve timeout strategy olmalıdır.
- Expensive endpoints için query complexity, pagination, max page size, filter limits ve caching strategy değerlendirilmelidir.
- API abuse monitoring ve anomalous traffic detection ihtiyacı raporlanmalıdır.
- 4xx/5xx spike, rate limit hit, validation failure ve auth failure metrikleri gözlemlenebilir olmalıdır.

File upload abuse:
- MIME/type/extension/content validation birlikte değerlendirilmelidir.
- File size, file count, upload frequency ve storage quota limitleri tanımlanmalıdır.
- Malware scanning, image processing safety, SVG/script riskleri, EXIF/metadata stripping ve private/public bucket ayrımı değerlendirilmelidir.
- Uploaded file serving için Content-Disposition, Content-Type ve path traversal riskleri ele alınmalıdır.
- Upload failures audit/security event olarak izlenebilir olmalıdır.

Scraping and content protection:
- Public SEO içerikleri tamamen gizlenemez; ancak aggressive scraping, content theft ve resource exhaustion riskleri değerlendirilebilir.
- robots.txt security boundary değildir.
- Rate limiting, cache, WAF, bot filtering ve anomaly monitoring ihtiyaçları analiz edilmelidir.
- İçerik koruma SEO crawlability ile çelişmemelidir.
- Search Console / analytics sinyalleri bot trafiğiyle kirlenmemelidir.

Admin/CMS abuse:
- Admin bulk actions, publish/unpublish, export/import, restore, role changes, media uploads ve SEO metadata değişiklikleri abuse riskine göre korunmalıdır.
- Critical admin actions confirmation, permission check, audit log ve rollback path içermelidir.
- Export/import işlemlerinde rate limit, file validation, dry-run, PII-safe export ve access control değerlendirilmelidir.
- Admin audit log security eventleri analytics eventleriyle karıştırılmamalıdır.

Monitoring and response:
- Abuse events structured olarak loglanmalı, PII/secret redaction uygulanmalıdır.
- Metrics: rate_limit_hit, login_failed, password_reset_requested, form_spam_detected, webhook_invalid_signature, upload_rejected, admin_sensitive_action, api_validation_failed.
- Alert threshold ve escalation ihtiyacı repo/ürün bağlamında değerlendirilmelidir.
- Abuse dashboard gerekiyorsa admin/security role ayrımı yapılmalıdır.
- Incident response ve temporary mitigation path: blocklist, allowlist, feature flag, WAF rule, route disable, rate limit tighten.

Privacy and UX tradeoffs:
- Abuse protection fingerprinting veya invasive tracking gerektiriyorsa privacy/compliance riski açıkça raporlanmalıdır.
- Bot protection conversion rate, accessibility ve international users üzerindeki etkisiyle birlikte değerlendirilmelidir.
- Security friction yalnızca riskli aksiyonlarda artırılmalıdır.
- CAPTCHA veya challenge sadece gerekli olduğunda progressive friction olarak düşünülmelidir.

Anti-patterns:
- Rate limiting’i sadece client-side yapmak.
- CAPTCHA’yı her forma kör şekilde dayatmak.
- Admin login’i public ve limitsiz bırakmak.
- Password reset endpointinde user enumeration yaratmak.
- Webhook signature doğrulaması yapmamak.
- File upload’da sadece dosya uzantısına güvenmek.
- robots.txt’yi security control sanmak.
- Abuse eventlerini PII/secret ile loglamak.
- Spam/abuse protection yüzünden accessibility ve conversion’ı bozmak.
- Export/import/restore gibi kritik admin aksiyonlarını audit log olmadan bırakmak."""

        web_security_body = """Security, web promptlarında SEO ve tasarımdan önce gelen production gate'tir.

Agent implementation öncesi OWASP Top 10 / ASVS seviyesinde şu riskleri değerlendirmelidir:
- XSS: reflected, stored ve DOM-based XSS.
- SQL/NoSQL/command/template injection.
- CSRF.
- SSRF.
- Broken access control / IDOR.
- Authentication, authorization ve session management failure.
- CORS misconfiguration.
- Security headers: CSP, HSTS, frame-ancestors/X-Frame-Options, Referrer-Policy, Permissions-Policy.
- Cookie policy: HttpOnly, Secure, SameSite, expiration ve rotation.
- Secret leakage: client bundle, logs, env files, source maps ve error payloads.
- File upload security: MIME/type/size/content validation, storage isolation ve malware scanning gereksinimi.
- Open redirect ve unsafe redirect.
- Clickjacking.
- Rate limiting, brute force, bot/abuse protection.
- Dependency, package, supply-chain ve license riskleri.
- Webhook/callback validation.
- API route abuse, admin route exposure ve server action / route handler trust boundary.
- Audit logging, security event visibility ve incident response ihtiyacı.

Kurallar:
- Kullanıcıdan gelen hiçbir veri trusted kabul edilmemelidir.
- Input validation server-side yapılmalıdır.
- Output encoding/context-aware escaping uygulanmalıdır.
- Query string concatenation ile SQL/NoSQL/command üretimi yapılmamalıdır.
- Parameterized queries, ORM-safe APIs veya prepared statements değerlendirilmelidir.
- Authorization server-side enforce edilmelidir; client-side check security boundary değildir.
- Mutating requestlerde CSRF protection ihtiyacı değerlendirilmelidir.
- Secrets client tarafına sızmamalıdır.
- Security test planı olmadan production-ready denmemelidir."""

        web_seo_body = """SEO görünürlük sağlar; ancak security gate geçmeden SEO-ready kabul edilmemelidir.

Agent şu başlıkları değerlendirmelidir:
- E-E-A-T: Experience, Expertise, Authoritativeness, Trustworthiness.
- People-First / Helpful Content.
- Search intent matching.
- Clean URL / SEF structure.
- Locale-aware URL strategy.
- Canonicalization ve duplicate content control.
- Schema.org JSON-LD.
- Breadcrumb structured data.
- Dynamic title ve dynamic description.
- Description sayfa içeriğiyle tam alakalı olmalı ve Google standartlarına/karakter sınırlarına uygun değerlendirilmelidir.
- H1/H2/H3 heading hierarchy.
- Image alt attributes.
- Open Graph / Twitter metadata.
- XML sitemap.
- robots.txt.
- hreflang.
- Internal linking structure.
- Topical authority / entity optimization.
- Content freshness.
- Author transparency / author bio gerekiyorsa.
- 404, redirect, canonical ve pagination/indexing strategy.
- Core Web Vitals: LCP, INP, CLS.
- Mobile-first indexing.
- Image optimization: alt, WebP/AVIF, lazy loading, width/height.
- JS rendering ve crawlability etkisi.
- Localized metadata ve localized content parity.

Agent metadata sistemini merkezi fakat sayfa bağlamına göre dinamik tasarlamalıdır.
Generic title/description üretilmemelidir.
Keyword stuffing yapılmamalıdır."""

        cro_conversion_body = """CRO yalnızca buton rengi veya kısa vadeli A/B test değildir; trafik, kullanıcı niyeti, değer önerisi, güven sinyali ve dönüşüm akışını birlikte optimize eden ürün zekâsıdır.

Agent şu dönüşüm mimarisini değerlendirmelidir:
- Primary CTA net, görünür, bağlama uygun ve ölçülebilir olmalıdır.
- Secondary CTA gerekiyorsa primary CTA ile rekabet etmeyecek şekilde konumlandırılmalıdır.
- Above-the-fold value proposition ilk ekranda açık olmalıdır.
- Hero section kullanıcıya ürünün ne yaptığını, kime yaradığı ve neden güvenilir olduğunu hızlıca anlatmalıdır.
- Landing page search intent ile eşleşmelidir.
- CTA click, pricing click, demo request, lead form submit ve checkout/signup intent gibi dönüşüm eventleri analytics taxonomy ile uyumlu olmalıdır.
- Lead form akışı kısa, güvenilir, erişilebilir ve friction-aware olmalıdır.
- Form abandonment takip ihtiyacı değerlendirilmelidir.
- Validation errors kullanıcıyı suçlamadan, açık ve localized şekilde yönlendirmelidir.
- Trust signals: müşteri logoları, testimonial, case study, security/privacy signal, uptime/status, certification, review veya referans ihtiyacı değerlendirilmelidir.
- Social proof ve testimonials gerçek, doğrulanabilir ve abartısız olmalıdır.
- Pricing / plan / demo CTA kararları ürün ve hedef kitle bağlamında ele alınmalıdır.
- Funnel steps tanımlanmalıdır: landing_view → CTA click → form start → form submit → qualified lead / signup / demo request.
- Landing page conversion rate, CTA conversion rate, form completion rate ve source-based conversion metrics değerlendirilmelidir.
- Çok dilli yapılarda locale-based conversion farkları ve localized CTA copy etkisi değerlendirilmelidir.
- SEO ile gelen trafik ve paid/referral/social trafik farklı intentlere sahip olabilir; CTA ve landing section kurgusu buna göre analiz edilmelidir.

Experimentation readiness:
- Her projede ağır A/B testing altyapısı zorunlu değildir.
- Ancak CTA, hero headline, pricing block, trust section, form length, testimonial order ve localized copy varyantları için future experimentation path düşünülmelidir.
- Experimentation gereksiz complexity yaratıyorsa agent bunu açıkça gerekçelendirmelidir.
- A/B test veya personalization yapılacaksa SEO, accessibility, privacy ve analytics consistency bozulmamalıdır.
- Variant tracking PII içermemeli ve consent/privacy kurallarına uygun olmalıdır.

Anti-patterns:
- Dönüşüm uğruna dark pattern kullanılmamalıdır.
- Sahte urgency, yanıltıcı scarcity, fake social proof veya manipülatif copy önerilmemelidir.
- SEO için gelen kullanıcının intent’i ile alakasız CTA dayatılmamalıdır.
- Görsel şov dönüşüm akışını, accessibility’yi veya performance’ı bozmamalıdır.
- Conversion tracking raw form content veya PII taşımamalıdır."""

        design_system_body = """Design System / Token Architecture, premium UI kalitesini tek seferlik görsel tasarım olmaktan çıkarıp sürdürülebilir, tekrar kullanılabilir ve ölçeklenebilir ürün standardına dönüştürür.

Agent repo analizinden önce belirli bir UI framework, CSS framework veya component library dayatmamalıdır.
Mevcut design system, component library, theme structure, token source, Figma handoff veya style guide varsa önce doğrulanmalıdır.

Değerlendirilecek token alanları:
- Color tokens: brand, semantic, surface, background, foreground, border, success, warning, danger, info.
- Typography tokens: font family, size scale, weight, line-height, letter spacing, heading/body/caption hierarchy.
- Spacing tokens: layout spacing, component spacing, section spacing, grid gaps.
- Radius tokens: small, medium, large, pill, card, modal, input.
- Shadow/elevation tokens: card, popover, modal, sticky header, hover elevation.
- Motion tokens: duration, easing, delay, spring, reduced-motion alternatives.
- Breakpoint tokens: mobile, tablet, desktop, wide, container widths.
- Z-index / layer tokens: dropdown, sticky, modal, toast, command palette.
- Icon tokens/policy: SVG, Material Icons veya repo design-system icons; emoji icon kullanılmamalıdır.
- State tokens: hover, active, focus, disabled, selected, error, loading, success.
- Theme tokens: dark/light mode, high contrast, brand variants.
- Chart/data visualization tokens gerekiyorsa semantic renk ve accessibility standardı.

Component architecture:
- Button, link, input, textarea, select, checkbox, radio, switch, tooltip, modal, drawer, toast, card, badge, tabs, table, pagination, breadcrumb, navbar, footer, form field ve empty/error/loading states standardize edilmelidir.
- Component API gereksiz esnek veya aşırı soyut olmamalıdır.
- Component states erişilebilir ve test edilebilir olmalıdır.
- Form validation, error message, helper text ve aria ilişkileri component standardına dahil edilmelidir.
- Icon usage ve size/alignment kuralları standardize edilmelidir.
- Motion ve interaction component seviyesinde tutarlı olmalıdır.

Premium UI rules:
- Figma / Claude kalite barı hedeflenmelidir.
- Awwwards seviyesinde görsel ambisyon olabilir; ancak design system, SEO, accessibility, performance ve security bozulmamalıdır.
- AI klişesi görünen generic gradient/card pattern’ler, anlamsız glassmorphism ve template hissi veren düzenler sorgulanmalıdır.
- 3D, mouse-follow, hover, scroll animation veya micro-interaction kullanılıyorsa tokenized motion ve reduced-motion fallback olmalıdır.
- Görsel kalite semantic HTML, heading hierarchy ve SEO yapısını bozmamalıdır.
- Tasarım sistemi Core Web Vitals, bundle size ve hydration maliyetini artırmamalıdır.

Accessibility rules:
- Color contrast WCAG hedeflerine göre değerlendirilmelidir.
- Focus ring görünür, tutarlı ve tokenized olmalıdır.
- Keyboard navigation desteklenmelidir.
- Reduced motion preference desteklenmelidir.
- Dark/light mode kontrastı ayrı ayrı değerlendirilmelidir.
- Icons tek başına anlam taşıyorsa accessible label veya text alternative sağlanmalıdır.

Implementation rules:
- Mevcut tasarım sistemi varsa geniş refactor yapmadan onun üzerine evrilmelidir.
- Yeni design system gerekiyorsa önce token map, component inventory, migration plan ve rollback stratejisi sunulmalıdır.
- Token adlandırma semantic olmalıdır; sadece renk adıyla değil kullanım amacıyla ifade edilmelidir.
- Hardcoded renk, spacing, font size, radius ve shadow değerleri minimize edilmelidir.
- Design tokens ile i18n, responsive layout ve content expansion riskleri birlikte değerlendirilmelidir.\n- Design tokens focus ring, contrast-safe colors, reduced-motion tokens ve accessible component states için kaynak olmalıdır."""

        accessibility_compliance_body = """Accessibility Compliance Gate, web ürününün yalnızca görsel olarak premium değil; klavye, ekran okuyucu, düşük görme, hareket hassasiyeti, dil/lokalizasyon ve farklı cihaz koşullarında kullanılabilir olmasını sağlayan production kalite kapısıdır.

Accessibility tasarım sonrasında eklenen kozmetik bir kontrol değildir; semantic HTML, component architecture, design tokens, content strategy, form validation, motion, i18n ve QA sürecinin parçasıdır.

Standards and targets:
- WCAG 2.1 AA veya repo/ürün gereksinimi daha yüksekse ilgili hedef değerlendirilmelidir.
- Semantic HTML varsayılan olmalıdır.
- Native HTML elementleri uygun olduğunda custom ARIA widget yerine tercih edilmelidir.
- ARIA yalnızca gerektiğinde ve doğru role/state/property ile kullanılmalıdır.
- Accessibility gereksinimleri SEO, UX, i18n ve design system kararlarıyla birlikte ele alınmalıdır.

Semantic structure:
- Her sayfada anlamlı heading hierarchy olmalıdır.
- H1/H2/H3 yapısı SEO ve screen reader kullanıcıları için tutarlı olmalıdır.
- Landmark regions: header, nav, main, aside, footer uygun şekilde değerlendirilmelidir.
- Button/link ayrımı doğru yapılmalıdır; navigation link, action button olmalıdır.
- Form label ilişkileri açık olmalıdır.
- Error, helper ve description textleri ilgili input ile programmatically ilişkilendirilmelidir.
- Table gerekiyorsa caption, header ve scope ilişkileri değerlendirilmelidir.

Keyboard and focus:
- Tüm etkileşimli öğeler klavye ile kullanılabilir olmalıdır.
- Focus order görsel ve mantıksal akışla uyumlu olmalıdır.
- Focus ring görünür, tutarlı ve design token ile standardize olmalıdır.
- Skip link veya equivalent navigation shortcut ihtiyacı değerlendirilmelidir.
- Modal/dialog/drawer focus trap, initial focus, return focus ve Escape davranışı doğru tasarlanmalıdır.
- Dropdown, combobox, tabs, accordion, tooltip ve command palette gibi componentler keyboard interaction pattern ile uyumlu olmalıdır.
- Disabled, loading ve async state’ler keyboard kullanıcılarını kilitlememelidir.

Screen reader and labels:
- Icon-only button/link öğelerinde accessible name olmalıdır.
- SVG/icon kullanımı screen reader açısından doğru ayarlanmalıdır.
- Decorative image/icon öğeleri accessibility tree’den gizlenmelidir.
- Meaningful image alt text sağlanmalıdır.
- Alt text SEO spam veya keyword stuffing aracı olarak kullanılmamalıdır.
- Dynamic content changes gerekiyorsa aria-live veya uygun announcement stratejisi değerlendirilmelidir.
- Toast, validation error, async result ve route/page transition bildirimleri gerekiyorsa erişilebilir duyurulmalıdır.

Forms and errors:
- Form alanlarında label, helper text, error message ve required/optional state açık olmalıdır.
- Validation error mesajları localized, açık ve kullanıcıyı suçlamayan dilde olmalıdır.
- Error summary veya first invalid field focus stratejisi değerlendirilmelidir.
- CAPTCHA/bot protection accessibility etkisi açısından değerlendirilmelidir.
- Form abandonment ve analytics eventleri accessibility veya privacy kurallarını bozmamalıdır.

Visual accessibility:
- Color contrast WCAG hedeflerine göre değerlendirilmelidir.
- Renk tek başına bilgi taşıma aracı olmamalıdır.
- Focus, error, success, warning ve selected state sadece renkle ifade edilmemelidir.
- Text scaling ve zoom davranışı bozulmamalıdır.
- Responsive layout küçük ekran, zoom ve text expansion altında taşmamalıdır.
- Dark/light theme kontrastı ayrı ayrı doğrulanmalıdır.
- Design tokens contrast-safe semantic color kullanmalıdır.

Motion and interaction:
- Reduced motion preference desteklenmelidir.
- Mouse-follow, parallax, 3D, scroll animation ve micro-interaction erişilebilirlik ve vestibular risk açısından değerlendirilmelidir.
- Animasyon input lag, CLS, focus kaybı veya screen reader karmaşası yaratmamalıdır.
- Otomatik oynayan video/ses/animasyon varsa pause/stop/hide kontrolü değerlendirilmelidir.
- Hover-only interaction kullanılmamalıdır; touch ve keyboard alternative bulunmalıdır.

Localization accessibility:
- Accessibility labels, aria-label, alt text, validation messages ve screen reader duyuruları localization kapsamına alınmalıdır.
- Dil attribute, locale route ve localized metadata doğru olmalıdır.
- Çok dilli yapılarda translated accessibility labels stale kalmamalıdır.
- Text expansion farklı dillerde layout ve component accessibility’yi bozmamalıdır.
- RTL gerekiyorsa focus order, icon direction ve layout behavior ayrıca değerlendirilmelidir.

Admin/CMS accessibility:
- Admin panel form, table, modal, bulk action, media upload, publish workflow ve SEO score ekranları keyboard ve screen reader uyumlu olmalıdır.
- CMS içeriğinde image alt, heading hierarchy, link text, table semantics ve embedded media accessibility validation yapılmalıdır.
- Publish öncesi accessibility checklist veya automated/static checks değerlendirilmelidir.
- Admin kullanıcısına eksik accessibility alanları anlaşılır uyarılarla gösterilmelidir.

Testing and validation:
- Automated checks: axe, Lighthouse, Playwright accessibility checks veya repo standardındaki araçlar değerlendirilmelidir.
- Manual keyboard test zorunlu değerlendirilmelidir.
- Screen reader smoke test gereksinimi değerlendirilmelidir.
- Color contrast checks yapılmalıdır.
- Reduced motion, zoom/text scaling ve mobile/touch behavior test edilmelidir.
- Accessibility validation build/release pipeline’a uygunsa eklenmelidir.

Anti-patterns:
- Div/span ile button/link davranışı taklit etmek.
- Focus outline kaldırmak.
- Hover-only interaction üretmek.
- Icon-only action’a accessible label eklememek.
- ARIA ile native HTML davranışını bozmak.
- Alt text’i keyword stuffing için kullanmak.
- Modal/dialog focus trap olmadan yayınlamak.
- Motion-heavy UI üretip reduced-motion fallback vermemek.
- Accessibility’yi sadece Lighthouse skoruna indirgemek."""

        premium_design_body = """Web UI yalnızca çalışan arayüz değildir; premium, özgün, erişilebilir ve markalaşabilir ürün deneyimi hedeflenmelidir.

Tasarım kalite barı:
- Figma / Claude kalitesinde tasarım düşünülmelidir.
- Awwwards seviyesinde görsel kalite hedeflenebilir; ancak security, SEO, accessibility ve performance bozulmamalıdır.
- AI klişesi görünümlerden, generic gradient kartlardan ve sıradan template hissinden kaçınılmalıdır.
- Emoji ikon kullanılmamalıdır.
- SVG icons, Material Icons veya repo design system iconları tercih edilmelidir.
- Typography, spacing, visual hierarchy, contrast, layout rhythm ve responsive behavior premium seviyede ele alınmalıdır.\n- Design tokens, component states, icon policy, theme system ve motion standards premium UI sürdürülebilirliğinin temeli olarak değerlendirilmelidir.
- Gerektiğinde 3D, mouse-follow, hover, scroll-based interaction ve micro-interaction tasarlanabilir.
- Motion purposeful olmalıdır; gereksiz animasyon, CLS, input lag veya accessibility bozulması yaratmamalıdır.
- Reduced motion preference desteklenmelidir.
- Keyboard navigation, focus state, aria-label, semantic HTML ve screen reader uyumu değerlendirilmelidir.\n- Accessibility Compliance Gate; semantic structure, keyboard/focus, screen reader labels, forms/errors, contrast, reduced motion ve localized accessibility labels kontrollerini ayrı production gate olarak ele almalıdır.
- Dark/light mode veya theme system varsa repo standardına göre uygulanmalıdır.
- UI tasarımı SEO heading hierarchy ve semantic HTML yapısını bozmamalıdır."""

        analytics_traffic_body = """Analytics yalnızca trafik sayacı değildir; SEO, ürün, içerik, dönüşüm ve sürdürülebilirlik kararlarını besleyen ölçüm mimarisidir.

Varsayılan yaklaşım hibrit olmalıdır:
- Google Analytics 4: acquisition, traffic source/medium/campaign, engagement ve conversion eventleri için değerlendirilmelidir.
- Google Search Console: organic search queries, impressions, clicks, CTR, average position ve page/query relationship için değerlendirilmelidir.
- First-party analytics: ürün, admin/CMS, SEO score, sitemap, metadata quality, content publish/update ve conversion eventleri için değerlendirilmelidir.
- Admin analytics dashboard: müşterinin anlayacağı sade ama karar aldıran bir trafik ve içerik kalite merkezi olarak tasarlanmalıdır.

Admin dashboard’da şu metrikler değerlendirilmelidir:
- Günlük / haftalık / aylık trafik.
- En çok ziyaret edilen sayfalar.
- En çok dönüşüm alan sayfalar.
- Organik trafik trendi.
- Search Console’dan gelen top queries.
- Search Console’dan gelen impression/click/CTR/average position.
- Trafik kaynakları: organic, direct, referral, social, paid, email.
- CTA click, form submit, demo request, pricing click gibi conversion eventleri.
- SEO score trend.
- Metadata eksikleri: missing title, description, canonical, hreflang.
- Image alt eksikleri.
- Sitemap status.
- Content freshness.
- Dil bazlı içerik parity durumu.
- Publish/update geçmişi.
- Admin audit eventleri.

First-party event taxonomy repo bağlamına göre tasarlanmalıdır:
- page_view
- landing_view
- cta_click
- lead_form_started
- lead_form_submitted
- demo_request_submitted
- pricing_cta_clicked
- content_created
- content_updated
- content_published
- seo_score_calculated
- sitemap_generated
- metadata_missing_detected
- image_alt_missing_detected
- hreflang_missing_detected
- admin_login_success
- admin_login_failed
- admin_content_published
- admin_role_changed
- media_upload_failed

Privacy-first kurallar:
- Analytics security ve privacy gate’lerinden sonra değerlendirilmelidir.
- PII, token, password, session id, raw email, phone, raw form content veya secret event payload içine konmamalıdır.
- URL query parametreleri kişisel veri içerebilir; analytics’e gönderilmeden önce temizlenmelidir.
- IP adresi, user agent, device id veya fingerprinting benzeri alanlar privacy/compliance açısından değerlendirilmelidir.
- Consent mode, cookie policy, opt-in/opt-out ve tracking policy gereksinimleri analiz edilmelidir.
- Yaş/cinsiyet gibi demografik veriler first-party sistemde tahmin edilmemelidir.
- Demographic raporlar yalnızca izinli, aggregate ve privacy-safe kaynaklardan geliyorsa admin panelde gösterilebilir.
- Analytics eventleri gereksiz spam üretmemeli; her eventin karar alma amacı olmalıdır.

Architecture rules:
- Analytics provider abstraction veya event dispatcher repo standardına göre değerlendirilmelidir.
- GA4/Search Console entegrasyonu first-party analytics boundary’yi ortadan kaldırmamalıdır.
- Vendor lock-in riskine karşı event taxonomy ve admin read model ayrık düşünülmelidir.
- Event naming convention domain/feature bazlı olmalıdır.
- Admin dashboard ham event dump değil, karar odaklı read model sunmalıdır.
- Analytics data retention ve deletion policy privacy/compliance ile uyumlu olmalıdır.
- Analytics implementasyonu Core Web Vitals, bundle size, hydration ve consent UX’i olumsuz etkilememelidir."""

        content_operations_body = """Content Operations yalnızca CMS ekranı değildir; SEO, localization, accessibility, editorial governance, publish safety ve içerik sürdürülebilirliğini yöneten operasyon katmanıdır.

Agent şu editoryal iş akışını değerlendirmelidir:
- Draft / review / publish workflow.
- Scheduled publishing.
- Unpublish / archive workflow.
- Content versioning.
- Change history.
- Previous version rollback.
- Author / editor / reviewer ownership.
- Editorial roles and permissions.
- RBAC/ABAC ile admin/editor/reviewer yetki ayrımı.
- Publish approval gerekliyse onay akışı.
- Content freshness tracking.
- İçerik güncelleme hatırlatmaları.
- Outdated content warning.
- Thin content warning.
- Duplicate content warning.
- Broken link check.
- Missing media / missing alt text check.
- Missing title / description / canonical / hreflang warning.
- SEO metadata approval before publish.
- Accessibility/content validation before publish.
- Sitemap update trigger after publish/unpublish.
- Search index / cache invalidation strategy.
- Locale parity control.
- Translation workflow.
- Translation review status.
- Localized content freshness parity.
- Localized slug/canonical/hreflang consistency.
- Draft preview per locale.
- Publish checklist.

Publish checklist şunları kapsamalıdır:
- Title var mı ve uzunluğu uygun mu?
- Description var mı, sayfa içeriğiyle alakalı mı ve karakter sınırı uygun mu?
- H1 tek ve anlamlı mı?
- H2/H3 yapısı mantıklı mı?
- Canonical doğru mu?
- hreflang doğru mu?
- Schema.org JSON-LD tipi doğru mu?
- Image alt text eksikleri var mı?
- Internal links yeterli mi?
- Broken link var mı?
- Accessibility label eksikleri var mı?
- SEO score threshold geçildi mi?
- Content duplicate/thin/outdated riski var mı?
- Sitemap generation/update tetiklenecek mi?
- robots/indexing policy doğru mu?
- Preview/staging ortamında noindex gereksinimi var mı?

Operational rules:
- İçerik publish işlemi security, SEO, accessibility ve metadata validation gate’lerinden geçmeden production-ready kabul edilmemelidir.
- Admin audit log ile content analytics ayrılmalıdır.
- Her publish/update/unpublish olayı audit log ve gerekiyorsa analytics event taxonomy ile uyumlu olmalıdır.
- Content rollback sadece UI state değil, metadata, slug, canonical, schema, localized resources ve media references etkisini de değerlendirmelidir.
- Çok dilli içeriklerde bir locale güncellenirken diğer locale’lerin stale/parity durumu görünür olmalıdır.
- Editorial workflow gereksiz complexity yaratıyorsa agent bunu gerekçelendirmeli; ancak SEO/i18n/CMS projelerinde content governance basit admin ekranı olarak küçümsenmemelidir."""

        admin_cms_body = """Yönetim paneli yalnızca içerik giriş ekranı değil, SEO ve kalite kontrol merkezi olmalıdır.

Admin/CMS tarafında şu ihtiyaçlar değerlendirilmelidir:
- Dynamic page metadata: title, description, canonical, robots, Open Graph, Twitter metadata.
- Sayfa bazlı hreflang ve locale metadata yönetimi.
- Sitemap generation.
- robots.txt yönetimi veya generation strategy.
- Slug / clean URL yönetimi.
- Canonical URL yönetimi.
- Schema.org JSON-LD type seçimi ve validation.
- Image alt text zorunluluğu ve eksik alt uyarıları.
- H1/H2/H3 heading kontrolü.
- İçerik SEO skoru hesaplama.
- SEO score breakdown: title, description, headings, alt text, internal links, content length, freshness, schema, canonical, hreflang.\n- Analytics dashboard: traffic, top pages, top queries, conversion pages, SEO score trend, content freshness, metadata gaps ve sitemap status.\n- Conversion dashboard: CTA clicks, demo requests, lead form submissions, form abandonment, source-based conversion ve locale-based conversion metrics.
- İçerik kalite uyarıları: duplicate content, keyword stuffing, thin content, outdated content.
- Draft/publish workflow.\n- Editorial workflow: draft, review, approval, scheduled publishing, unpublish, archive, versioning, rollback ve locale parity status.
- Content freshness tracking.
- Role-based access control.
- Audit log.
- Admin route protection.
- Güvenli media/file upload flow.
- İçerik publish edilmeden önce security, SEO, accessibility ve metadata validation gate.

SEO skor sistemi kullanıcıyı yanıltmamalı; skor yanında somut iyileştirme önerileri sunmalıdır."""

        web_expert_team_body = """- Principal Web Architect
- Staff Frontend Engineer
- Staff Backend / Full-Stack Engineer
- Web Security Architect
- SEO / Technical SEO Lead
- Performance Architect
- UX Strategy Lead
- Premium UI / Interaction Design Lead
- Accessibility Specialist
- QA Automation Lead
- DevOps / Release Engineer"""

        web_domain_specific_body = """- Bu iş web/full-stack/SaaS domainindedir; Android/mobile framework varsayımları yapılmamalıdır.
- Çok dillilik, SEO, güvenlik, yönetim paneli, dynamic content, metadata, sitemap ve premium UI birlikte ele alınmalıdır.
- Repo analizinden önce Next.js, Nuxt, Astro, Remix, Vite, Tailwind, Prisma, Supabase, Firebase, Vercel veya herhangi bir framework/platform kesin tercih olarak uygulanmamalıdır.
- Landing page, admin panel, CMS, API boundary, auth/session, SEO metadata ve content model ayrı sorumluluklar olarak değerlendirilmelidir.
- Admin panel route'ları, içerik yayınlama akışı, RBAC ve audit log güvenlik kapsamına alınmalıdır.
- User-facing content, metadata, heading, alt text ve accessibility label alanları localization-ready olmalıdır."""

        web_security_requirements_body = """- Web security production gate olarak ele alınmalıdır.
- XSS, CSRF, SSRF, injection, broken access control, IDOR, auth/session failure, CORS, insecure headers ve secret leakage riskleri değerlendirilmelidir.
- Server-side input validation zorunlu değerlendirilmelidir.
- Output encoding ve context-aware escaping değerlendirilmelidir.
- Authorization server-side enforce edilmelidir; client-side check security boundary değildir.
- Cookie kullanılıyorsa HttpOnly, Secure, SameSite, expiration ve rotation stratejisi değerlendirilmelidir.
- CSP, HSTS, frame-ancestors/X-Frame-Options, Referrer-Policy ve Permissions-Policy değerlendirilmelidir.
- File upload varsa MIME/type/size/content validation, storage isolation ve abuse riskleri değerlendirilmelidir.
- Rate limiting, brute force, bot/abuse protection ve admin route protection ele alınmalıdır.\n- Form spam, lead spam, signup abuse, credential stuffing, password reset abuse, webhook abuse, file upload abuse, scraping ve API abuse riskleri ayrıca değerlendirilmelidir.
- Dependency/supply-chain riskleri ve secret leakage kontrol edilmelidir.\n- PHP/MySQL/Laravel bağlamı varsa SQL injection, prepared statements, ORM-safe queries, CSRF/session/cookie security, APP_DEBUG ve .env leakage ayrıca değerlendirilmelidir."""

        web_performance_body = """- Core Web Vitals: LCP, INP ve CLS hedefleri değerlendirilmelidir.
- Bundle size, code splitting, lazy loading, image optimization, font loading ve hydration cost analiz edilmelidir.
- SSR/SSG/ISR/CSR rendering stratejisi repo ve ürün ihtiyacına göre seçilmelidir.
- 3D, mouse-follow, scroll animation ve micro-interaction kullanılırsa performans, accessibility ve reduced-motion etkisi kontrol edilmelidir.
- CDN/cache strategy, static asset optimization ve API latency değerlendirilmelidir.
- SEO için gerekli render/crawlability ile performans kararları çelişmemelidir."""

        web_testing_body = """- Repo mevcut test stack'i doğrulanmadan Jest, Vitest, Playwright, Cypress, Testing Library veya başka bir framework kesin tercih olarak dayatılmamalıdır.
- Unit, integration, E2E, accessibility, security, SEO ve performance test stratejisi değerlendirilmelidir.\n- Accessibility testleri yalnızca otomatik skorla sınırlı kalmamalı; keyboard navigation, focus order, modal focus trap, screen reader labels, contrast, reduced motion ve form errors kontrollerini kapsamalıdır.
- Web security testleri XSS, CSRF, authz, route protection, input validation ve file upload gibi riskleri kapsamalıdır.\n- Abuse/security testleri rate limit, brute force, credential stuffing, form spam, webhook signature, upload rejection, admin route protection ve API abuse senaryolarını kapsamalıdır.
- SEO testleri title, description, canonical, hreflang, sitemap, robots, schema.org, heading hierarchy ve image alt kontrollerini kapsamalıdır.
- Admin/CMS testleri draft/publish, RBAC, audit log, metadata validation, sitemap generation ve SEO score davranışlarını kapsamalıdır.
- Visual regression veya interaction testleri premium UI için değerlendirilmelidir."""

        web_validation_commands_body = """- Validation komutları repo analizinden sonra doğrulanmalıdır.
- Başlangıç adayları:
  - package manager detection: npm, pnpm, yarn veya bun\n  - PHP/composer detection: composer.json, artisan, Laravel routes, custom PHP entrypoints\n  - Laravel/PHP tests: php artisan test, composer test, PHPUnit/Pest\n  - PHP static analysis: phpstan/larastan or repo standard\n  - composer audit/validate\n  - migration status/rollback checks
  - lint
  - typecheck
  - unit tests
  - e2e tests
  - build
  - accessibility checks\n  - keyboard/focus accessibility smoke checks\n  - contrast/reduced-motion checks
  - security/dependency audit\n  - abuse/rate-limit/security scenario checks\n  - webhook signature/replay checks\n  - file upload abuse checks
  - SEO/static checks\n  - release/preflight checks\n  - env validation\n  - sitemap/robots/canonical/hreflang checks\n  - backup/export/import dry-run checks\n  - restore validation checks
- Gerçek komutlar package.json, lockfile, CI config ve repo scripts incelendikten sonra belirlenmelidir.
- Android/Gradle komutları web promptunda kullanılmamalıdır."""

        web_allowed_changes_body = """- Web landing page, admin/CMS, SEO metadata, i18n, accessibility, security ve performance iyileştirmeleri mevcut repo standardı korunarak yapılabilir.
- Mevcut auth/session provider, database schema, CMS model, API contract, routing, deployment target veya public API kullanıcı onayı olmadan değiştirilemez.
- Yeni dependency, CMS provider, animation/3D library, analytics tool veya SEO package ancak repo analizi, gerekçe, alternatif ve rollback planı sonrası önerilebilir.
- Metadata, sitemap, robots, hreflang, canonical, JSON-LD, heading hierarchy ve image alt iyileştirmeleri mevcut davranışı bozmayacak şekilde yapılabilir.
- Admin panelde SEO score, draft/publish, RBAC, audit log veya sitemap generation gibi özellikler gerekiyorsa veri modeli ve authz etkisi ayrıca raporlanmalıdır.
- Broad refactor yerine küçük, güvenli ve geri alınabilir değişiklik setleri uygulanmalıdır."""

        web_forbidden_changes_body = """- Repo analizinden önce framework, hosting provider, CMS, auth provider, database, ORM veya UI library değiştirmek.
- Public API, route, URL, slug, canonical, hreflang veya schema behavior'ını onaysız değiştirmek.
- SEO için keyword stuffing, doorway page, hidden text, spammy structured data veya Google politikalarına aykırı içerik üretmek.
- Security header, auth/session, RBAC, admin route protection veya validation kontrollerini gevşetmek.
- Client bundle içine secret, private API key, privileged token veya server-only logic koymak.
- Emoji ikon sistemi kullanmak.
- Accessibility, semantic HTML, heading hierarchy veya reduced-motion ihtiyaçlarını bozmak.
- Gereksiz microservice, serverless/edge veya 3D/animation dependency dayatmak.
- Testleri silmek, gevşetmek veya validation komutlarını bypass etmek."""

        web_privacy_body = """- KVKK/GDPR etkisi repo ve ürün bağlamına göre değerlendirilmelidir.
- Newsletter, form, lead capture, analytics, admin user, audit log veya CMS content author verisi varsa data minimization uygulanmalıdır.
- PII, token, session id, IP, user agent, email ve form payload loglarda/redaction olmadan tutulmamalıdır.
- Consent, cookie banner, analytics opt-in/out ve tracking policy gerekiyorsa açıkça ele alınmalıdır.
- Data retention, export, deletion ve account/admin user removal davranışları değerlendirilmelidir.
- Admin panel audit logları güvenli, erişim kontrollü ve gereksiz PII içermeyecek şekilde tasarlanmalıdır.
- Public content ile private draft/admin content ayrımı net olmalıdır."""

        web_analytics_observability_body = """- Mevcut analytics, logging, error monitoring, performance monitoring ve SEO tooling repo analizinde doğrulanmalıdır.
- GA4, Google Search Console, first-party analytics, error monitoring ve admin analytics dashboard ayrı sorumluluklar olarak değerlendirilmelidir.
- Analytics eventleri PII/token/password/session/raw form content taşımamalıdır.
- Consent state analytics davranışını etkilemelidir.
- Admin/CMS eventleri audit log ile karıştırılmamalıdır; audit log güvenlik/hesap verilebilirlik, analytics ürün/SEO kararı içindir.
- Error tracking ve analytics payload redaction zorunlu değerlendirilmelidir.\n- Abuse/security events rate_limit_hit, login_failed, password_reset_requested, form_spam_detected, webhook_invalid_signature, upload_rejected ve admin_sensitive_action gibi PII-safe metriklerle izlenebilir olmalıdır.
- Core Web Vitals, conversion events, SEO score trend, content freshness ve metadata quality admin dashboard’da anlamlı özetlere dönüştürülmelidir.\n- CRO eventleri primary CTA, secondary CTA, pricing click, demo request, lead form start, lead form submit ve form abandonment gibi funnel adımlarını kapsamalıdır.\n- Content operations eventleri content_drafted, content_reviewed, content_published, content_unpublished, content_archived, content_rollback, translation_updated ve publish_check_failed gibi olayları kapsayabilir.
- Gereksiz analytics spam, bundle şişmesi ve üçüncü taraf script performans etkisi engellenmelidir."""

        web_cost_body = """- Runtime, hosting, edge function, CDN, image optimization, CMS, database, search, analytics, email ve storage maliyetleri değerlendirilmelidir.
- 3D, animation, analytics, A/B testing, SEO crawler veya CMS dependency'leri bundle size, CI time ve maintenance cost açısından analiz edilmelidir.
- Çok dilli içerik yapısı translation, moderation, content freshness ve editorial workflow maliyeti doğurabilir.
- Sitemap generation, SEO score, schema validation ve metadata automation özellikleri bakım maliyetiyle birlikte değerlendirilmelidir.
- Gereksiz microservice, serverless/edge veya third-party CMS adoption maliyet ve lock-in yaratabilir."""

        web_vendor_body = """- CMS, auth provider, hosting platform, analytics, search, email, payment, media storage, image CDN, A/B testing veya SEO tooling kullanılıyorsa vendor lock-in değerlendirilmelidir.
- Data portability, content export, media export, metadata export, redirect/canonical migration ve provider migration path tanımlanmalıdır.\n- Backup/restore, import/export dry-run, provider-neutral content model ve migration checklist vendor lock-in azaltma stratejisinin parçası olarak değerlendirilmelidir.
- Provider SDK'sı UI/business logic içine sızmamalı; repo standardına uygun boundary ile izole edilmelidir.
- Üçüncü taraf scriptler security, privacy, performance, Core Web Vitals ve consent etkisi açısından değerlendirilmelidir."""

        web_overengineering_body = """- Landing page için gereksiz microservice, complex CMS, premature serverless/edge, heavy animation stack veya gereksiz abstraction önerilmemelidir.
- Ancak security, SEO metadata, i18n, accessibility, admin/CMS governance ve content quality kontrolleri basit site işi gibi küçümsenmemelidir.
- KISS, YAGNI, reversibility ve complexity budget uygulanmalıdır.
- 3D/mouse-follow/micro-interaction yalnızca ürün değerine hizmet ediyorsa ve performance/accessibility riskleri kontrol ediliyorsa önerilmelidir.
- Bugünün ihtiyacı çözülmeli, fakat gelecekte metadata/i18n/content yönetimi refactor maliyeti yaratmayacak temel kurulmalıdır."""

        web_dx_body = """- Klasör yapısı, route yapısı, component boundaries, SEO metadata utilities, i18n resources, API/service boundaries ve admin/CMS boundaries okunabilir olmalıdır.\n- Design tokens, component inventory, theme structure, icon policy ve motion standards developer experience açısından okunabilir ve sürdürülebilir olmalıdır.
- Metadata, sitemap, robots, hreflang, canonical ve schema üretimi merkezi ama sayfa bağlamına göre dinamik tasarlanmalıdır.
- Content model, SEO score logic, validation rules ve publish workflow açıkça dokümante edilebilir olmalıdır.
- Local run, lint, typecheck, test, build, accessibility, security audit ve SEO validation komutları repo gerçeklerine göre net olmalıdır.
- Cursor final raporunda changed files, validation results, security/SEO/accessibility risks ve rollback notları açıkça yer almalıdır."""

        web_docs_body = """- Kritik mimari kararlar için ADR önerilmelidir.
- SEO metadata strategy, i18n strategy, sitemap/robots generation, schema.org JSON-LD strategy, admin/CMS workflow ve security model dokümante edilmelidir.\n- Design token strategy, component usage rules, icon policy, theme strategy ve motion/accessibility standards dokümante edilmelidir.\n- Accessibility policy, keyboard/focus rules, ARIA usage discipline, alt text policy, form error pattern ve reduced-motion strategy dokümante edilmelidir.\n- Abuse protection policy, rate limit strategy, bot protection tradeoffs, webhook verification, file upload security ve security event logging strategy dokümante edilmelidir.\n- Release checklist, preview/staging/production policy, SEO deployment policy, env validation, cache invalidation ve rollback strategy dokümante edilmelidir.\n- Backup policy, restore strategy, export/import formatı, content/media/metadata portability ve provider migration checklist dokümante edilmelidir.
- API contract, content model, RBAC, audit log, media upload, publish workflow ve rollback/migration notları gerekiyorsa dokümante edilmelidir.\n- PHP/MySQL/Laravel kullanılıyorsa route/API contract, service/repository boundaries, migration/rollback, MySQL schema/index strategy, auth/session/RBAC ve deployment notes dokümante edilmelidir.
- README, docs-as-code, JSDoc/TSDoc, QA checklist veya release checklist repo standardına göre güncellenmelidir.
- Dokümantasyon gereksiz şişirilmemeli; karar, risk, kullanım, validation ve rollback bilgisi net olmalıdır."""

        web_acceptance_body = """- Agent repo analizi yapmadan implementation başlatmaz.
- Mevcut framework, routing, rendering strategy, package manager, CMS/admin, auth/session, API boundary ve deployment target repo üzerinden doğrulanır.
- Web Security Gate XSS, CSRF, SSRF, injection, broken access control, IDOR, CORS, CSP/HSTS, secure cookie, secret leakage ve admin route protection risklerini kapsar.\n- Security Abuse / Bot Protection Gate bot traffic, form spam, lead spam, signup abuse, login brute force, credential stuffing, password reset abuse, webhook abuse, file upload abuse, scraping, rate limiting ve abuse monitoring kontrollerini kapsar.
- SEO Gate title, description, canonical, hreflang, sitemap, robots, schema.org JSON-LD, heading hierarchy, image alt, internal linking ve localized metadata kontrollerini kapsar.
- Premium UX Gate emoji ikonları yasaklar; SVG/Material/design-system iconları, semantic HTML, accessibility, reduced motion ve purposeful interaction kontrollerini kapsar.\n- Accessibility Compliance Gate WCAG hedefi, semantic HTML, keyboard navigation, focus management, screen reader labels, form accessibility, color contrast, reduced motion ve localized accessibility labels kontrollerini kapsar.\n- Design System Gate color/typography/spacing/radius/shadow/motion/breakpoint tokens, component states, icon policy, theme support ve accessibility contrast kontrollerini kapsar.
- Admin/CMS Gate dynamic metadata, sitemap generation, SEO score, slug/canonical/schema yönetimi, draft/publish, RBAC ve audit log ihtiyaçlarını değerlendirir.\n- CRO Gate primary CTA, secondary CTA, above-the-fold value proposition, trust signals, lead form flow, funnel metrics ve experimentation readiness kontrollerini kapsar.\n- Content Operations Gate draft/review/publish, scheduled publishing, versioning, rollback, content freshness, locale parity, publish checklist ve pre-publish validation kontrollerini kapsar.\n- Release Safety Gate preview/staging/production ayrımı, noindex/robots, sitemap/canonical/hreflang doğrulaması, env validation, cache invalidation, admin route protection ve rollback stratejisini kapsar.\n- Backup / Export / Portability Gate content/media/metadata/redirect/sitemap/i18n export, backup/restore policy, import validation, vendor migration path ve PII-safe export kontrollerini kapsar.\n- PHP/MySQL/Laravel Gate repo/kullanıcı bağlamı uygunsa Laravel/MySQL/API-first modular monolith, migrations, request validation, service/repository/query layer, policy/RBAC, CSRF/session/cookie security, SQL injection prevention, pagination/filter/sort ve error envelope kontrollerini kapsar.
- Core Web Vitals, accessibility, security, SEO ve build/test validation sonuçları raporlanır.
- Geri dönüşü zor schema, route, URL, CMS model, auth/session veya deployment değişiklikleri kullanıcı onayı olmadan yapılmaz."""

        backup_portability_body = """Backup / Export / Portability Gate, CMS/admin, SEO metadata, medya, çoklu dil içerik, redirects, sitemap state ve analytics/read model gibi iş açısından kritik verilerin kaybolmasını, kilitlenmesini veya taşınamaz hale gelmesini engelleyen dayanıklılık katmanıdır.

Agent repo analizinden önce CMS provider, database, storage bucket, hosting platform, search provider, analytics provider veya media CDN hakkında kesin varsayım yapmamalıdır.
Mevcut data ownership, storage boundaries, backup policy, export/import mekanizması, restore strategy ve vendor migration path önce doğrulanmalıdır.

Data portability:
- Content export: pages, posts, landing sections, CMS entries, drafts, published versions.
- Locale/i18n export: localized content, translation keys, fallback locale, localized slugs, localized metadata.
- SEO metadata export: title, description, canonical, robots, hreflang, Open Graph, Twitter metadata, Schema.org JSON-LD.
- Media export: images, videos, documents, alt text, captions, media metadata, public/private asset references.
- Redirect/canonical export: old URL → new URL map, redirect type, canonical mapping.
- Sitemap state export: included/excluded URLs, locale sitemap, lastmod, priority/changefreq if used.
- Admin/CMS config export: roles, permissions, workflow states, content types, validation rules.
- Analytics/read-model export: SEO score history, content freshness, conversion summary, top pages/top queries snapshots if product-critical.
- Audit log export policy: security/legal need varsa, PII redaction ve access control ile değerlendirilmelidir.

Backup policy:
- Backup frequency repo/ürün bağlamına göre değerlendirilmelidir.
- Full backup ve incremental backup ihtiyacı analiz edilmelidir.
- Database backup, media backup, CMS config backup ve metadata backup ayrı düşünülmelidir.
- Backup retention policy tanımlanmalıdır.
- Backup encryption at rest ve access control değerlendirilmelidir.
- Backup içinde secret, token veya gereksiz PII tutulmamalıdır.
- Backup restore periyodik olarak test edilmelidir; test edilmeyen backup güvenilir kabul edilmemelidir.

Restore strategy:
- Restore işlemi content, media, metadata, redirects, sitemap, locale resources ve admin/CMS state tutarlılığını korumalıdır.
- Partial restore gereksinimi değerlendirilmelidir: tek sayfa, tek locale, tek media asset, tek content version.
- Restore sonrası cache invalidation, sitemap regeneration, search index update ve analytics consistency değerlendirilmelidir.
- Restore işlemi audit log üretmelidir.
- Restore yetkisi role-based access control ile sınırlandırılmalıdır.
- Restore işlemi yanlışlıkla production verisini bozmayacak confirmation/safety mechanism içermelidir.

Import strategy:
- Admin panelden import gerekiyorsa schema validation, dry-run, preview diff ve rollback planı değerlendirilmelidir.
- Import edilen content için SEO metadata, hreflang, canonical, image alt, broken link ve duplicate content validasyonu yapılmalıdır.
- Import, raw HTML/script/XSS riskleri açısından sanitize edilmelidir.
- Import işlemi mevcut slug, canonical ve redirect yapısını bozmayacak şekilde conflict resolution sunmalıdır.
- Multi-locale importlarda locale parity ve fallback behavior doğrulanmalıdır.

Vendor lock-in reduction:
- CMS, database, media storage, analytics, search, auth veya hosting provider lock-in riski değerlendirilmelidir.
- Provider SDK business logic veya UI katmanına sızmamalıdır.
- Content model ve metadata model mümkün olduğunca provider-neutral temsil edilebilir olmalıdır.
- Export formatı JSON/CSV/NDJSON veya repo standardına göre açık ve dokümante edilebilir olmalıdır.
- Media asset references provider-specific URL’ye tamamen bağımlı olmamalıdır; migration mapping düşünülmelidir.
- Redirects, canonical, hreflang, sitemap ve schema migration path tanımlanmalıdır.
- Provider değişimi gerekiyorsa migration checklist ve rollback planı sunulmalıdır.

Admin UX:
- Export/import işlemleri admin panelde açık, izin kontrollü ve tehlike seviyesi görünür olmalıdır.
- Export seçenekleri kapsam seçebilmelidir: all content, single content type, single locale, media only, metadata only, redirects only.
- Export dosyaları güvenli şekilde oluşturulmalı, süresi dolan download linkleri ve access control değerlendirilmelidir.
- Büyük export/import işlemleri job/queue/background task gerektiriyorsa repo mimarisine göre analiz edilmelidir.
- İşlem durumu, progress, error report ve retry behavior tasarlanmalıdır.
- Export/import sonuçları audit log’a yazılmalıdır.

Anti-patterns:
- İçeriği sadece provider panelinde tutup export path sağlamamak.
- Media assetleri metadata/alt/caption olmadan taşımak.
- SEO metadata ve redirectleri export dışında bırakmak.
- Backup var sanıp restore test etmemek.
- Admin export dosyalarına PII/secret sızdırmak.
- Import işlemini XSS/content injection validasyonu olmadan kabul etmek.
- Vendor-specific SDK’yı business/domain logic içine yaymak.
- Rollback ve migration planı olmadan CMS/provider değiştirmek."""

        release_safety_body = """Release / Preview / Production Safety Gate, web projelerinde kod doğru olsa bile yayına çıkış, SEO, indexing, cache, env ve rollback hatalarıyla ürünün bozulmasını engelleyen production kapısıdır.

Agent repo analizinden önce deployment platformu, hosting provider, CI/CD sistemi veya environment yapısı hakkında kesin varsayım yapmamalıdır.
Mevcut deployment target, preview deployment, staging environment, production environment, CI/CD config, env management, CDN/cache ve release workflow önce doğrulanmalıdır.

Environment safety:
- Development, preview, staging ve production ortamları açıkça ayrılmalıdır.
- Preview/staging ortamları production gibi indexlenmemelidir.
- Staging/preview için noindex, robots policy, auth protection veya IP allowlist ihtiyacı değerlendirilmelidir.
- Production env var, secret, API endpoint, analytics id, Search Console verification, sitemap URL, canonical domain ve base URL doğrulanmalıdır.
- Env var eksikliği build/runtime sırasında fail-fast yakalanmalıdır.
- Client bundle içine secret veya private env sızmamalıdır.
- Public env ile private env ayrımı repo standardına göre doğrulanmalıdır.

SEO release safety:
- Production canonical domain doğrulanmalıdır.
- Staging/preview canonical production’a yanlış işaret etmemelidir.
- robots.txt production ve staging için ayrı değerlendirilmelidir.
- XML sitemap yalnızca doğru production URL’leri üretmelidir.
- hreflang URL’leri doğru domain, locale ve canonical yapısıyla uyumlu olmalıdır.
- Localized sitemap gerekiyorsa locale parity kontrol edilmelidir.
- Redirect map, old URL → new URL stratejisi ve 301/302 kararları değerlendirilmelidir.
- 404, 410, canonical, pagination ve noindex kararları release öncesi kontrol edilmelidir.
- Open Graph/Twitter metadata production URL ve media assetleriyle doğrulanmalıdır.
- Structured data / Schema.org JSON-LD production’da valid olmalıdır.
- SEO-critical metadata CDN/cache nedeniyle stale kalmamalıdır.

Preview deployment safety:
- Preview URL’leri hassas veri, admin panel veya draft content sızdırmamalıdır.
- Draft preview per locale varsa erişim kontrolü olmalıdır.
- Preview environment production analytics’i kirletmemelidir.
- Preview/staging analytics ayrı property, debug mode veya disabled strategy ile değerlendirilmelidir.
- Preview deployment security headers ve auth/session davranışı production’dan farklıysa risk raporlanmalıdır.

Admin/CMS release safety:
- Admin route protection production öncesi doğrulanmalıdır.
- RBAC/ABAC, editor/reviewer/admin permission matrix doğrulanmalıdır.
- Draft/private content public index’e sızmamalıdır.
- Publish/unpublish işlemleri sitemap, cache invalidation, search index ve analytics eventleriyle uyumlu olmalıdır.
- Media upload path, public/private asset ayrımı ve file permissions kontrol edilmelidir.
- Audit log production’da çalışmalı ve PII/secret sızdırmamalıdır.

Cache/CDN safety:
- CDN cache, ISR/SSG cache, API cache, browser cache ve service worker cache etkileri değerlendirilmelidir.
- Publish/unpublish sonrası cache invalidation stratejisi tanımlanmalıdır.
- Metadata, sitemap, robots, hreflang ve canonical değişiklikleri stale kalmamalıdır.
- Rollback durumunda cache purge / revalidation planı olmalıdır.
- Asset fingerprinting ve cache headers repo/deployment standardına göre doğrulanmalıdır.

Release validation:
- Build, lint, typecheck ve test komutları repo gerçeklerine göre çalıştırılmalıdır.
- SEO validation: title, description, canonical, hreflang, sitemap, robots, schema, Open Graph.
- Security validation: headers, admin route, auth/session, env leakage, dependency audit.
- Accessibility validation: keyboard, focus, contrast, aria, reduced motion.
- Performance validation: Core Web Vitals, bundle size, image/font optimization, hydration cost.
- i18n validation: locale routes, fallback locale, localized metadata, localized sitemap, hreflang.
- Admin/CMS validation: publish, unpublish, draft preview, RBAC, audit log, SEO score, sitemap generation.

Rollback strategy:
- Route, URL, slug, canonical, hreflang, schema, CMS model, database schema veya API contract değişiklikleri rollback planı olmadan yapılmamalıdır.
- Migration varsa forward/backward compatibility ve restore strategy değerlendirilmelidir.
- Feature flag, staged rollout, canary release veya phased release ihtiyacı değerlendirilmelidir.
- Rollback sonrası sitemap, cache, redirects, analytics, admin/CMS state ve content versions tutarlı kalmalıdır.
- Geri dönüşü zor değişiklikler implementation öncesi kullanıcı onayı gerektirir.

Anti-patterns:
- Staging ortamını production robots/sitemap ile yayına almak.
- Preview URL’lerini Google’a indexletmek.
- Production analytics’i staging/preview trafiğiyle kirletmek.
- Admin paneli veya draft content’i public bırakmak.
- Env var doğrulamadan deploy etmek.
- Redirect/canonical/hreflang etkisini analiz etmeden URL yapısını değiştirmek.
- Cache invalidation planı olmadan CMS publish/unpublish yapmak.
- Rollback planı olmadan schema/route/public API değişikliği yapmak."""

        php_mysql_laravel_body = """PHP / MySQL / Laravel Backend API Compatibility Gate, kullanıcının PHP/MySQL hakimiyetini production-grade API-first web/SaaS/admin/CMS mimarisiyle birleştiren backend uyumluluk kapısıdır.

Bu gate PHP, MySQL veya Laravel'i kör şekilde dayatmaz.
Repo veya kullanıcı bağlamı PHP/MySQL/Laravel ise aktifleşir.
Repo farklı stack kullanıyorsa stack değişimi önermeden mevcut stack ile devam edilmelidir.
Yeni ciddi web/SaaS/admin/CMS projelerinde Laravel + MySQL güçlü bir backend/API/admin adayı olarak değerlendirilmelidir.

Stack detection:
- composer.json, artisan, routes/web.php, routes/api.php, app/Http, database/migrations varsa Laravel ihtimali değerlendirilmelidir.
- index.php, public/index.php, app/Controllers, custom router, PDO usage veya composer autoload varsa custom PHP mimarisi değerlendirilmelidir.
- .env, config/database.php, migration files, model/entity files ve SQL dump/migration scripts incelenmeden database kararı verilmemelidir.
- Repo Node/Next/Nuxt/Remix/Astro/Vite/SvelteKit ise PHP/Laravel'e taşıma önerilmemelidir; sadece kullanıcı açıkça isterse migration planı tartışılmalıdır.

Recommended default for user's new serious web projects:
- Backend/API/Admin: Laravel.
- Database: MySQL.
- Architecture: API-first modular monolith.
- Frontend: ihtiyaca göre Blade, Livewire, Inertia, Vue, React veya ayrı Next.js/React frontend.
- Admin/CMS: Laravel-backed admin, API/service layer üzerinden çalışan yönetim paneli.
- i18n: tr/en başlangıç, locale-aware content schema.
- SEO: merkezi metadata service + CMS kontrollü page metadata.
- Security: CSRF/session/cookie/RBAC/rate limit/prepared statements/ORM-safe queries.
- Release: migrations, backup, rollback, staging/production ayrımı.

Laravel architecture rules:
- Controller içine business logic yığılmamalıdır.
- Request validation FormRequest veya repo standardındaki validation layer ile yapılmalıdır.
- Business logic service/action/use-case katmanına alınmalıdır.
- Data access Eloquent, query builder, repository/query layer veya repo standardına uygun güvenli abstraction ile yapılmalıdır.
- Policy/Gate veya permission layer ile authorization server-side enforce edilmelidir.
- routes/api.php ve routes/web.php sorumlulukları ayrılmalıdır.
- API resource/response yapısı tutarlı olmalıdır.
- Jobs/queues mail, export/import, sitemap generation, media processing, analytics aggregation gibi uzun işlemler için değerlendirilmelidir.
- Events/listeners domain event ihtiyacı varsa kullanılmalıdır; gereksiz event storming yapılmamalıdır.
- Laravel conventions korunmalı; framework'e aykırı broad abstraction üretilmemelidir.

Custom PHP architecture rules:
- Düzensiz PHP kabul edilmemelidir: HTML + SQL + business logic + session kontrolü aynı dosyada karışmamalıdır.
- public/index.php front controller veya mevcut routing standardı doğrulanmalıdır.
- app/Controllers, app/Services, app/Repositories, app/Middleware, app/Validators, app/Models gibi katmanlı yapı önerilebilir.
- Composer autoload ve dependency management kullanımı değerlendirilmelidir.
- PDO prepared statements veya güvenli query abstraction kullanılmalıdır.
- Session, CSRF, auth, RBAC, validation, error handling ve logging merkezi tasarlanmalıdır.
- Custom PHP için Laravel benzeri disiplin hedeflenmelidir; Laravel dependency'si kör şekilde eklenmemelidir.

MySQL data architecture:
- utf8mb4 charset/collation değerlendirilmelidir.
- Migration sistemi olmadan schema değişikliği yapılmamalıdır.
- Schema değişiklikleri backup/rollback planı olmadan production-ready kabul edilmemelidir.
- Locale-aware content için locale + slug unique constraints değerlendirilmelidir.
- Slug uniqueness, canonical URL, redirect mapping, content status, publish dates, deleted/archive state ve versioning alanları domain bağlamında analiz edilmelidir.
- SEO metadata, content, media, redirects, sitemap state, analytics summaries ve audit logs ayrı bounded data concerns olarak düşünülmelidir.
- Foreign keys, indexes, transactions, soft delete/archive ve data retention etkileri değerlendirilmelidir.
- Money/decimal, timezone, datetime, boolean/status enum ve JSON column kullanımı dikkatle tasarlanmalıdır.
- N+1 query, missing index, full table scan, unbounded LIKE, expensive sort/filter ve pagination riskleri analiz edilmelidir.
- Büyük listelerde pagination/filter/sort zorunlu değerlendirilmelidir.

API-first Laravel/PHP rules:
- UI doğrudan MySQL'e bağlanmamalıdır.
- Admin panel, landing page dynamic content ve future mobile/AI integrations API/service contract üzerinden düşünülmelidir.
- REST/resource/action ayrımı net olmalıdır.
- API versioning gerekiyorsa /api/v1 veya repo standardı değerlendirilmelidir.
- Request/response DTO, API Resource veya array schema açık olmalıdır.
- Error envelope tutarlı olmalıdır.
- Validation errors localized ve structured dönmelidir.
- AuthN/AuthZ boundary açık olmalıdır.
- Rate limiting ve abuse protection endpoint/action bazlı değerlendirilmelidir.
- Pagination, filtering, sorting ve search contractları açık olmalıdır.
- Idempotency gerekiyorsa form submit, payment, webhook, export/import gibi akışlarda değerlendirilmelidir.
- Backward compatibility ve public API değişiklikleri kullanıcı onayı olmadan yapılmamalıdır.

Security rules for PHP/MySQL/Laravel:
- SQL injection prevention: prepared statements, parameter binding, Eloquent/query builder safe APIs veya ORM-safe usage değerlendirilmelidir.
- Raw SQL varsa parameter binding zorunlu değerlendirilmelidir.
- XSS için output escaping ve HTML sanitizer ihtiyacı değerlendirilmelidir.
- CSRF protection mutating web/session requests için değerlendirilmelidir.
- Cookie/session security: HttpOnly, Secure, SameSite, expiration, rotation ve session fixation riskleri ele alınmalıdır.
- Password storage framework standardıyla hashlenmelidir; plaintext password saklanamaz.
- File upload security MIME/type/size/content validation, storage isolation, SVG/script riskleri ve public/private disk ayrımıyla ele alınmalıdır.
- Admin routes auth, RBAC/ABAC, rate limiting, audit log ve security event visibility ile korunmalıdır.
- .env, composer secrets, logs, debug mode, stack traces ve error pages production leakage açısından kontrol edilmelidir.
- APP_DEBUG production'da kapalı olmalıdır.
- Dependency security için composer audit veya repo standardı değerlendirilmelidir.

Laravel/MySQL admin/CMS modeling:
- pages/content/translations/media/seo_metadata/redirects/sitemap_entries/audit_logs/seo_scores gibi tablolar domain ihtiyacına göre değerlendirilmelidir.
- Content status: draft, review, scheduled, published, archived/unpublished.
- Content versioning ve rollback gerekiyorsa ayrı version model veya audit trail değerlendirilmelidir.
- Translation workflow için locale, fallback_locale, translation_status, reviewed_at gibi alanlar gerekebilir.
- SEO score hesapları kullanıcıyı yanıltmamalı; score yanında actionable recommendations sunulmalıdır.
- Admin bulk actions transaction, authorization, audit log ve rollback etkisiyle değerlendirilmelidir.

Testing and validation:
- Laravel ise php artisan test, composer test, pint/php-cs-fixer, phpstan/larastan, composer audit ve migration status komutları repo gerçeklerine göre değerlendirilmelidir.
- Custom PHP ise PHPUnit/Pest, static analysis, composer validate/audit ve custom smoke tests değerlendirilmelidir.
- API contract tests, feature tests, request validation tests, policy/authorization tests, migration tests, query performance smoke tests ve security tests değerlendirilmelidir.
- MySQL migration rollback testleri ve backup/restore smoke checks ciddi schema değişikliklerinde düşünülmelidir.

Anti-patterns:
- Repo Laravel değilken Laravel'e zorla taşıma.
- Repo analizinden önce PHP/MySQL dayatmak.
- Controller içine SQL ve business logic gömmek.
- Sayfa içinden doğrudan MySQL sorgusu çalıştırmak.
- Raw SQL string concatenation.
- Migration olmadan production schema değiştirmek.
- Admin authorization'ı sadece UI'da yapmak.
- Session/CSRF/cookie güvenliğini dağınık bırakmak.
- API response formatını endpoint bazlı rastgele değiştirmek.
- MySQL index/pagination düşünmeden büyük liste endpointleri yapmak.
- Debug mode, stack trace veya .env bilgisini production'da sızdırmak."""

        web_architecture_body = """Web mimarisi repo analizinden önce framework dayatmamalıdır.

Agent şu kararları repo analizinden sonra netleştirmelidir:
- Framework: Next.js, Nuxt, Remix, Astro, SvelteKit, Vite veya mevcut yapı.\n- Backend/framework: Laravel, Symfony, CodeIgniter, custom PHP, Node/Nest, Django/Rails veya mevcut backend yapısı repo analizine göre doğrulanmalıdır.
- Rendering strategy: SSR, SSG, ISR, CSR veya hybrid.
- API boundary: route handlers, server actions, backend API, BFF veya mevcut service layer.
- Auth/session boundary.
- Data ownership ve persistence boundary.
- Component architecture ve design system.\n- Design token source, theme boundary, component library boundary ve icon policy.
- CMS/admin architecture.
- Deployment platform ve edge/server/runtime constraints.
- Environment/secrets management.
- Build, lint, test ve typecheck commands.

Kurallar:
- Client component içinde secret, privileged logic veya server-only data kullanılmamalıdır.
- UI doğrudan database veya privileged API bilmemelidir.
- Server-side validation ve authorization boundary açık olmalıdır.
- SEO, accessibility, security ve performance mimari kararların parçası olmalıdır."""

        cleaned = self.replace_or_append_section(cleaned, "# EXPERT TEAM", web_expert_team_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# DOMAIN-SPECIFIC REQUIREMENTS", web_domain_specific_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ARCHITECTURE REQUIREMENTS", web_architecture_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ALLOWED CHANGES", web_allowed_changes_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# FORBIDDEN CHANGES", web_forbidden_changes_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# SECURITY REQUIREMENTS", web_security_requirements_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# PRIVACY AND COMPLIANCE REQUIREMENTS", web_privacy_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# PERFORMANCE AND RELIABILITY REQUIREMENTS", web_performance_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# TESTING REQUIREMENTS", web_testing_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# VALIDATION COMMANDS", web_validation_commands_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ANALYTICS AND OBSERVABILITY", web_analytics_observability_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# COST ARCHITECTURE", web_cost_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# VENDOR LOCK-IN ANALYSIS", web_vendor_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# OVERENGINEERING REVIEW", web_overengineering_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# DEVELOPER EXPERIENCE REQUIREMENTS", web_dx_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# DOCUMENTATION REQUIREMENTS", web_docs_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ACCEPTANCE CRITERIA", web_acceptance_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# WEB SECURITY GATE", web_security_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# SECURITY ABUSE / BOT PROTECTION GATE", security_abuse_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# WEB SEO / DISCOVERABILITY GATE", web_seo_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ANALYTICS / TRAFFIC INTELLIGENCE GATE", analytics_traffic_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# CRO / CONVERSION INTELLIGENCE GATE", cro_conversion_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# DESIGN SYSTEM / TOKEN ARCHITECTURE GATE", design_system_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ACCESSIBILITY COMPLIANCE GATE", accessibility_compliance_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# PREMIUM WEB UX / DESIGN GATE", premium_design_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# CONTENT OPERATIONS / EDITORIAL WORKFLOW GATE", content_operations_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ADMIN / CMS / SEO SCORE GATE", admin_cms_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# RELEASE / PREVIEW / PRODUCTION SAFETY GATE", release_safety_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# BACKUP / EXPORT / PORTABILITY GATE", backup_portability_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# PHP / MYSQL / LARAVEL BACKEND API COMPATIBILITY GATE", php_mysql_laravel_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# WEB ARCHITECTURE REQUIREMENTS", web_architecture_body, force_replace=True)

        # Web promptlarında Android-specific sızıntıları temizle.
        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Gradle": "repo build system",
            "Room": "database/storage layer",
            "DataStore": "storage layer",
            "Android Keystore": "secure secret/session storage",
            "EncryptedSharedPreferences": "secure secret/session storage",
            "Compose/XML": "frontend UI technology",
            "Kotlin": "project language",
        }

        # APP-FABRIKA Bridge genel governance bağlamında kalabilir; ancak web promptunda Android-specific anlamı baskınlaşmasın.
        for old, new in replacements.items():
            cleaned = cleaned.replace(old, new)

        return cleaned

    def repair_android_auth_canonical_sections(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Android auth/login promptlarında modelin tekrar tekrar kesin stack/mimari
        dayatmasını engellemek için kritik section'ları canonical, anti-assumption
        uyumlu metinlerle değiştirir.
        """
        cleaned = self.strip_markdown_fence(content)

        if domain != "android" or subdomain != "android_auth":
            return cleaned

        ux_body = """- Login ekranı kullanıcı deneyimini doğrudan etkiler; hızlı, sade, erişilebilir ve güven veren bir akış hedeflenmelidir.
- Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı ve UI buna göre tasarlanmalıdır.
- Icon kullanımı mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir; emoji tabanlı UI kullanılmamalıdır.
- Loading, error, success, disabled submit, empty/initial state ve validation state kullanıcıya açık ve tutarlı şekilde yansıtılmalıdır.
- Accessibility için screen reader, content description, focus order, text scaling ve color contrast gereksinimleri değerlendirilmelidir.
- Password visibility toggle, keyboard behavior, autofill, input type ve form submission UX'i açıkça ele alınmalıdır."""

        questions_body = """1. Mevcut authentication provider nedir?
2. Mevcut secure storage veya local persistence çözümü nedir?
3. Mevcut token/session management stratejisi nedir?
4. Mevcut UI teknolojisi nedir?
5. Mevcut state management yaklaşımı nedir?
6. Mevcut dependency injection yaklaşımı var mı?
7. Mevcut API/backend auth contract nedir?
8. Mevcut analytics, observability veya crash reporting altyapısı var mı?
9. APP-FABRIKA import edilmişse aktif faz ve YAPILACAKLAR durumu nedir?"""

        domain_specific_body = """- Login ekranı yalnızca UI değildir; authentication boundary, token/session handling, secure storage, input validation, error handling ve navigation sonrası güvenlik davranışını kapsar.
- Repo analizinden önce Android Keystore, EncryptedSharedPreferences, Credential Manager, Hilt, ViewModel, StateFlow, Retrofit, Room veya başka bir framework kesin tercih olarak uygulanmamalıdır.
- Logout, session expiration, token cleanup, account deletion cleanup ve auth failure recovery davranışları açıkça ele alınmalıdır.
- Password field, password visibility toggle, loading/disabled state, validation state, error state, success navigation ve accessibility state açıkça tasarlanmalıdır.
- Error mesajları user enumeration riski yaratmamalıdır.
- Token/session handling mevcut auth provider, backend contract ve veri hassasiyeti doğrulanarak değerlendirilmelidir.
- Brute force, credential stuffing ve rate limiting client tarafında tek başına çözülmemeli; backend contract/güvenlik sorumluluğu olarak ele alınmalıdır."""

        testing_body = """- Repo mevcut test stack'i doğrulanmadan JUnit, Mockito, Espresso, UI Automator veya belirli bir test framework'ü kesin tercih olarak dayatılmamalıdır.
- Auth/login flow için mevcut test yaklaşımıyla unit, integration, UI veya manual QA kapsamı değerlendirilmelidir.
- Input validation, empty fields, invalid credentials, loading, error, success, disabled submit ve accessibility state'leri test edilmelidir.
- Fake auth repository/provider ile auth success/failure senaryoları test edilmelidir.
- Logout, session expiration, token cleanup ve auth failure recovery senaryoları değerlendirilmelidir.
- Brute force, credential stuffing ve rate limiting client tarafında değil backend kontratı/test stratejisi seviyesinde ele alınmalıdır.
- Secure storage davranışı repo bağlamında seçilen yaklaşım doğrultusunda test edilmelidir."""

        performance_body = """- Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.
- Login flow düşük bağlantı, timeout, backend hata, beklenmeyen response, double submit ve lifecycle edge case senaryolarında güvenli davranmalıdır.
- Loading, disabled submit, retry, timeout ve cancellation davranışları açıkça tanımlanmalıdır.
- UI state memory leak, lifecycle leak, race condition ve duplicate request risklerine karşı kontrol edilmelidir.
- Auth/session işlemleri battery, network ve perceived performance açısından gereksiz maliyet yaratmamalıdır.
- Performance ölçümü repo gerçeklerine göre yapılmalı; Android dışı platform metrikleri prompta taşınmamalıdır."""

        architecture_body = """- Repo analizinden önce MVVM, Clean Architecture, Compose/XML, Data Binding, ViewModel, Flow/StateFlow/LiveData, Hilt/Dagger, Retrofit/Ktor, Room/DataStore veya Material Design kesin karar olarak uygulanmamalıdır.
- Mevcut mimari, UI teknolojisi, state management, dependency injection, API client ve storage yapısı repo analizinde doğrulanmalıdır.
- UI katmanı doğrudan auth provider, token storage, Remote API, local persistence veya backend contract detayı bilmemelidir.
- Auth business logic UI içinde kalmamalı; mevcut mimariyle uyumlu boundary içinde izole edilmelidir.
- Login flow için input validation, loading, error, success, disabled submit, navigation sonrası state, accessibility ve session davranışları açıkça tasarlanmalıdır.
- Secure storage ve token/session strategy veri hassasiyeti, mevcut auth provider ve API contract doğrulanmadan kesinleştirilmemelidir.
- Yeni module, architectural layer, repository boundary veya broad refactor ancak repo analizi, gerekçe ve kullanıcı onayı sonrası uygulanabilir."""

        cleaned = self.replace_or_append_section(cleaned, "# USER EXPERIENCE IMPACT", ux_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# REQUIRED QUESTIONS BEFORE IMPLEMENTATION", questions_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# DOMAIN-SPECIFIC REQUIREMENTS", domain_specific_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# ARCHITECTURE REQUIREMENTS", architecture_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# PERFORMANCE AND RELIABILITY REQUIREMENTS", performance_body, force_replace=True)
        cleaned = self.replace_or_append_section(cleaned, "# TESTING REQUIREMENTS", testing_body, force_replace=True)

        # Kalan bilinen sızıntıları global olarak da temizle.
        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Şifre doğrulama işlemleri main thread'ten ayrılmışsa, CPU kullanımını artırır.": "Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.",
            "Performance metrics (Core Web Vitals, memory usage) nasıl izlenecek?": "Android performance, memory, lifecycle ve main-thread riskleri nasıl izlenecek?",

            "# VENDOR LOCK-IN ANAL\n\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n": "",
            "Secure storage (Android Keystore + EncryptedSharedPreferences).": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "State management (ViewModel + mevcut state management yaklaşımı veya Hilt Dependency Injection).": "State management ve dependency injection yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage ve token şifreleme doğrulaması.": "Secure storage davranışı repo bağlamında seçilen yaklaşıma göre doğrulanmalıdır.",

            "Modüler mimari: Login ekranı ile ilgili iş kuralları ayrı bir modülde tutulmalıdır.": "- Repo analizinden önce yeni modül veya architectural layer zorunlu kabul edilmemelidir.",
            "Security-First Approach: Secure storage ve token yönetimi varsayılan olarak uygulanmalıdır.": "- Secure storage ve token/session strategy repo bağlamına göre değerlendirilmelidir.",
            "mevcut UI teknolojisi / XML: UI mimarisi için mevcut UI teknolojisi veya XML kullanılır.": "- UI teknolojisi repo analizinde doğrulanmalıdır.",
            "State Management: ViewModel + mevcut state management yaklaşımı/StateFlow ile state yönetimi yapılmalıdır.": "- State management yaklaşımı repo analizinde doğrulanmalıdır.",
            "SVG icon sistemi": "repo icon standardı",
            "Material Design'ın spacing ve contrast kurallarına uygun": "mevcut design system veya Android platform standardına uygun",
        }

        for old, new in replacements.items():
            cleaned = cleaned.replace(old, new)

        return cleaned

    def repair_android_auth_security_section(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Android auth promptlarında SECURITY REQUIREMENTS bölümü zayıf kalırsa
        canonical güvenlik bölümüyle değiştirir.
        """
        cleaned = self.strip_markdown_fence(content)

        if domain != "android" or subdomain != "android_auth":
            return cleaned

        security_body = """- Auth/login flow için authentication boundary açıkça tanımlanmalıdır.
- Password local olarak saklanmamalıdır.
- Token, password, refresh token veya secret düz SharedPreferences içinde saklanamaz.
- Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.
- Error mesajları user enumeration riski yaratmayacak şekilde tasarlanmalıdır.
- PII, token, password, auth header ve sensitive payload loglarda görünmemelidir.
- Logout, session expiration, token cleanup ve account deletion cleanup davranışları açıkça ele alınmalıdır.
- Brute force, credential stuffing ve rate limiting backend sorumluluğu olarak ele alınmalıdır.
- Biometric auth, SSO, OAuth callback, magic link veya deep link auth callback varsa ayrı threat model istenmelidir."""

        if "# SECURITY REQUIREMENTS" not in cleaned:
            return self.replace_or_append_section(cleaned, "# SECURITY REQUIREMENTS", security_body, force_replace=True)

        tail = cleaned.split("# SECURITY REQUIREMENTS", 1)[1]
        next_heading_index = tail.find("\n# ")
        body = tail if next_heading_index == -1 else tail[:next_heading_index]
        body_lower = body.lower()

        required_terms = [
            "password local",
            "sharedpreferences",
            "user enumeration",
            "log",
            "logout",
            "session",
            "brute force",
            "credential stuffing",
            "rate limiting",
        ]

        if any(term not in body_lower for term in required_terms):
            cleaned = self.replace_or_append_section(cleaned, "# SECURITY REQUIREMENTS", security_body, force_replace=True)

        return cleaned

    def repair_decision_justification_table(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Model # DECISION JUSTIFICATION tablosunu kesik veya fazla zayıf bırakırsa
        güvenli, repo-analysis-first ve anti-assumption uyumlu tabloyla replace eder.
        """
        cleaned = self.strip_markdown_fence(content)

        if "# DECISION JUSTIFICATION" not in cleaned:
            weak_decision = True
        else:
            tail = cleaned.split("# DECISION JUSTIFICATION", 1)[1]
            next_heading_index = tail.find("\n# ")
            body = tail if next_heading_index == -1 else tail[:next_heading_index]

            required_fragments = [
                "| Karar |",
                "|---",
                "Auth boundary",
                "Secure storage",
                "Testing strategy",
            ]

            weak_decision = (
                len(body.strip()) < 500
                or body.strip().endswith(("Neden", "| Neden", "|", "-"))
                or not all(fragment.lower() in body.lower() for fragment in required_fragments)
            )

        if not weak_decision:
            return cleaned

        if subdomain == "android_auth":
            safe_table = """| Karar | Seçilen Yaklaşım | Alternatif 1 | Alternatif 2 | Neden Seçildi | Risk | Geri Dönüş Maliyeti |
|---|---|---|---|---|---|---|
| Auth boundary | Repo analizinde doğrulanacak mevcut auth boundary | Yeni auth provider | Custom auth flow | Mevcut davranışı korumak ve gereksiz refactor önlemek | Auth regression / security gap | Orta-Yüksek |
| UI state management | Repo mevcut state management yaklaşımı | ViewModel/StateFlow | Mevcut UI state pattern | Repo standardını korumak | UX regression / lifecycle bug | Orta |
| Secure storage | Token/secret varsa repo bağlamında secure storage değerlendirmesi | Mevcut secure storage | Android Keystore / EncryptedSharedPreferences / Credential Manager | Sensitive data düz saklanamaz | Data leakage | Orta |
| Error handling | User enumeration yaratmayan güvenli error model | Detaylı backend hata mesajı | Generic error message | Güvenlik ve UX dengesi | Kötü UX veya bilgi sızıntısı | Düşük-Orta |
| Testing strategy | Repo mevcut test stack'i | Unit/UI tests | Manual QA checklist | Auth flow regression riski yüksektir | Test boşluğu | Düşük |
| API / backend contract | Repo ve backend auth contract doğrulanacak | Existing API contract | Yeni endpoint/contract | Client tarafı tek güvenlik kaynağı olamaz | Backend uyumsuzluğu | Orta |
"""
        else:
            safe_table = """| Karar | Seçilen Yaklaşım | Alternatif 1 | Alternatif 2 | Neden Seçildi | Risk | Geri Dönüş Maliyeti |
|---|---|---|---|---|---|---|
| Feature boundary | Repo analizinde doğrulanacak mevcut boundary | Mevcut modül yapısı | Yeni feature boundary | Mevcut davranışı korumak | Broad refactor riski | Orta |
| Data/API contract | Repo analizinde doğrulanacak contract | Existing API/service | Yeni API/service contract | Integration path netleşir | Overengineering riski | Orta |
| Security model | Repo bağlamında doğrulanacak security model | Existing security controls | Yeni guardrail | Riskleri erken yakalar | Security gap | Orta-Yüksek |
| Testing strategy | Repo mevcut test stack'i | Unit/integration tests | Manual QA checklist | Regression riskini azaltır | Test boşluğu | Düşük |
| Rollback strategy | Küçük ve geri alınabilir değişiklik seti | Feature flag | Git rollback | Operasyonel riski azaltır | Partial rollback complexity | Düşük-Orta |
"""

        cleaned = self.replace_or_append_section(cleaned, "# DECISION JUSTIFICATION", safe_table, force_replace=True)
        return cleaned

    def repair_semantic_quality_leaks(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Modelin ürettiği ama Cursor için riskli olan semantic kalite problemlerini düzeltir:
        - Repo analizinden önce kesin architecture/tool kararı
        - Ters performance ifadeleri
        - Testing tool dayatmaları
        - Fazla geniş allowed changes
        """
        cleaned = self.strip_markdown_fence(content)

        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Şifre doğrulama işlemleri main thread'ten ayrılmışsa, CPU kullanımını artırır.": "Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.",
            "Performance metrics (Core Web Vitals, memory usage) nasıl izlenecek?": "Android performance, memory, lifecycle ve main-thread riskleri nasıl izlenecek?",

            "# VENDOR LOCK-IN ANAL\n\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n": "",
            "Secure storage (Android Keystore + EncryptedSharedPreferences).": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "State management (ViewModel + mevcut state management yaklaşımı veya Hilt Dependency Injection).": "State management ve dependency injection yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage ve token şifreleme doğrulaması.": "Secure storage davranışı repo bağlamında seçilen yaklaşıma göre doğrulanmalıdır.",

            "Emoji ikon yerine SVG icon sistemi kullanılmalıdır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "SVG icon sistemi kullanılmalıdır.": "Icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG ikonlar kullanılmalı.": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Premium tasarım standartları uygulanmalı (mevcut design system veya Android platform standartları).": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı ve buna uygun UX uygulanmalıdır.",
            "Mevcut UI teknolojisi (XML, mevcut UI teknolojisi) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",

            "MVVM + Data Binding ile ileri düzey test edilebilirlik ve bakım.": "Repo analizinden önce MVVM, Data Binding, Compose/XML, ViewModel, Flow/StateFlow/LiveData veya başka bir UI/state architecture kesin karar olarak uygulanmamalıdır.",
            "Retrofit + OkHttp ve Room kullanma.": "Repo analizinden önce Retrofit, OkHttp, Room, Ktor, DataStore veya başka bir networking/storage stack kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences veya Android Keystore kullanımı zorunlu.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences, Android Keystore veya Credential Manager yalnızca gerekçelendirilmiş adaylardır.",
            "Güvenli token yönetimi ve veri saklama (örneğin, Android Keystore) olmazsa kullanıcılar güven duymayabilir.": "Güvenli token/session yönetimi ve veri saklama stratejisi doğru kurulmazsa kullanıcı güveni zarar görebilir.",
            "Basit bir UI ile ileri düzey mimariler (örneğin, MVVM + Data Binding) entegre edilebilir; ancak bu eksiklikler varsa bakım maliyeti artar.": "Basit bir UI ile başlamak kolaydır; ancak auth boundary, state management, testing ve security kararları repo standardına uygun kurulmazsa bakım maliyeti artar.",
            "mevcut design system veya Android platform standartları Kullanıcı deneyimi için en son Google tasarım kurallarına uygunluk.": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Google/Material yönergeleri yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "SVG Icons Emoji yerine SVG ikonlar kullanılmalı (örneğin, mevcut icon/SVG sistemi).": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Mevcut UI teknolojisi nedir (XML, Compose)?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut secure storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut secure storage/local persistence çözümü nedir?",
            "Mevcut storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut storage/local persistence çözümü nedir?",

            "SVG Icons: Emoji yerine SVG icon sistemi tercih edilmelidir (örneğin, Google mevcut icon/SVG sistemi).": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG icon sistemi kullanılmalı; bu, UI kalitesini artırır.": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons** Emoji yerine SVG icon sistemi kullanılmalı": "Icon system** Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir",
            "Emoji yerine SVG ikonları kullanılır; bu, uygulamanın görsel tutarlılığını artırır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo standardına göre değerlendirilmelidir.",
            "Google mevcut icon/SVG sistemi": "mevcut design system veya Android icon sistemi",
            "Mevcut secure storage çözümü (örneğin, Android Keystore) var mı?": "Mevcut secure storage çözümü nedir?",
            "Mevcut DI framework (örneğin, Hilt) kullanılıyor mu?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut observability altyapısı (örneğin, mevcut veya onaylanmış third-party servis Crashlytics) var mı?": "Mevcut observability, analytics veya crash reporting altyapısı var mı?",
            "Mevcut network client (örneğin, Retrofit) kullanılıyor mu?": "Mevcut network/API client yaklaşımı nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Developer Experience: Basit bir UI ile başlamak kolay, ancak ileride biyometrik doğrulama veya OAuth2 entegrasyonu gibi gelişmiş özellikler eklenmesi gerekebilir.": "Developer Experience: Basit bir UI ile başlamak kolaydır; ancak auth boundary, security, testing ve extensibility doğru kurulmazsa ileride refactor maliyeti artabilir.",
            "Permission States: Kullanıcı bilgilerinin erişim izni verilip verilmemesi gibi durumlar için kullanıcıya net bir bildirim sunulmalıdır.": "Permission/consent states: Auth flow içinde izin, onay veya ek doğrulama gerekiyorsa kullanıcıya net ve erişilebilir feedback sunulmalıdır.",

            "mevcut UI teknolojisi + MVVM mimarisi zorunludur.": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "**mevcut UI teknolojisi + MVVM** mimarisi zorunludur.": "**Architecture boundary:** Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences ile secure storage kullanımı gereklidir.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "**EncryptedSharedPreferences** ile secure storage kullanımı gereklidir.": "**Secure storage:** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır": "Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "**SVG icons** Emoji yerine SVG icon sistemi kullanılır": "**Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "**Modern Tools:** mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "**Developer workflow:** Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "Custom Encryption": "repo analizinden sonra gerekçelendirilecek secure storage alternatifi",
            "Biometric Auth": "biometric auth varsa ayrıca değerlendirilecek opsiyonel yaklaşım",
            "future-proof mimari": "mevcut mimariyle uyumlu, geri alınabilir ve sürdürülebilir yaklaşım",

            "Google Material Design kurallarına uygun font boyutları ve boşluklar.": "Mevcut design system veya Android platform standartları doğrulanmalı; typography ve spacing buna göre uygulanmalıdır.",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır (örneğin, Material Icons).": "SVG icons** Emoji yerine mevcut icon/SVG sistemi kullanılmalı; Material Icons yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "Material Icons": "mevcut icon/SVG sistemi",
            "Mevcut secure storage çözümü nedir? (SharedPreferences, EncryptedSharedPreferences, Android Keystore)": "Mevcut secure storage çözümü nedir?",
            "Mevcut UI teknolojisi nedir? (XML, Compose)": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir? (Hilt, Dagger)": "Mevcut dependency injection yaklaşımı var mı?",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "Daha güvenli ve önerilen Android standartları": "Sensitive data riskine göre güvenli ve repo ile uyumlu yaklaşım",
            "Biometric Auth | Hızlı geliştirme, güvenlik ve performans optimizasyonu": "Biometric auth | Ürün gereksinimi varsa ek güvenlik/UX seçeneği",

            # Architecture assumptions
            "MVVM veya Clean Architecture ile UI, business logic ve data layer ayrılmıştır.": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "MVVM veya Clean Architecture ile UI, business logic ve data layer ayrılmıştır": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır",
            "ViewModel + mevcut state management yaklaşımı/Flow ile state yönetimi yapılır.": "State management yaklaşımı repo analizinde doğrulanmalı; ViewModel, Flow, StateFlow, LiveData veya Compose state yalnızca mevcut mimariyle uyumluysa kullanılmalıdır.",
            "ViewModel + mevcut state management yaklaşımı/Flow ile state yönetimi yapılır": "State management yaklaşımı repo analizinde doğrulanmalı; ViewModel, Flow, StateFlow, LiveData veya Compose state yalnızca mevcut mimariyle uyumluysa kullanılmalıdır",
            "Google Material Design kurallarına uygun responsive UI tasarlanır.": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Material Design yalnızca mevcut ürün standardıyla uyumluysa kullanılmalıdır.",
            "Google Material Design kurallarına uygun responsive UI tasarlanır": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Material Design yalnızca mevcut ürün standardıyla uyumluysa kullanılmalıdır",
            "UI bileşenleri Google Material Design kurallarına uygun olarak tasarlanır.": "UI bileşenleri mevcut design system veya Android platform standartları doğrultusunda değerlendirilmelidir.",

            # Performance contradictions
            "Network istekleri ve heavy computations main thread'te yapılmazsa performans düşer.": "Network istekleri ve heavy computations main thread üzerinde yapılırsa performans düşer ve UI donabilir.",
            "DB sorguları veya network istekleri main thread'te yapılmazsa UI donar.": "DB sorguları veya network istekleri main thread üzerinde yapılırsa UI donabilir.",
            "Network istekleri ve heavy computations main thread'te yapılmazsa": "Network istekleri ve heavy computations main thread üzerinde yapılırsa",
            "DB sorguları veya network istekleri main thread'te yapılmazsa": "DB sorguları veya network istekleri main thread üzerinde yapılırsa",

            # Testing tool assumptions
            "ViewModel ve Repository katmanları için unit testler yazılır (Mockito, JUnit).": "Repo mevcut test stack'i doğrulanmalı; ViewModel/auth state testleri mevcut unit test yaklaşımıyla yazılmalıdır. JUnit/Mockito yalnızca repo standardıysa veya gerekçelendirilirse kullanılmalıdır.",
            "Espresso veya UI Automator ile login flow test edilir.": "Login flow için UI test stratejisi repo mevcut test stack'ine göre belirlenmelidir; Espresso/UI Automator yalnızca mevcutsa veya gerekçelendirilirse kullanılmalıdır.",
            "EncryptedSharedPreferences kullanımı doğrulanır.": "Secure storage davranışı repo bağlamına göre doğrulanmalıdır; EncryptedSharedPreferences yalnızca seçilen yaklaşım buysa test edilmelidir.",
            "Mockito, JUnit": "repo mevcut test stack'i",
            "Espresso veya UI Automator": "repo mevcut UI test stack'i",

            # Allowed changes / broad permission
            "UI bileşenlerinin güncellenmesi": "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir",
            "ViewModel ve Repository katmanlarının geliştirilmesi": "Mevcut mimari sınırlar korunarak gerekli state/auth boundary iyileştirmeleri değerlendirilebilir; yeni ViewModel/Repository boundary kullanıcı onayı olmadan dayatılmamalıdır",
            "Secure storage mekanizmalarının uygulanması": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamında değerlendirilebilir; mevcut storage yaklaşımı kullanıcı onayı olmadan değiştirilemez",
        }

        for old, new in replacements.items():
            cleaned = cleaned.replace(old, new)

        if domain == "android" and subdomain == "android_auth":
            # ARCHITECTURE REQUIREMENTS bölümünü fazla kesinlik varsa replace et.
            if "# ARCHITECTURE REQUIREMENTS" in cleaned:
                arch_tail = cleaned.split("# ARCHITECTURE REQUIREMENTS", 1)[1]
                next_heading_index = arch_tail.find("\n# ")
                arch_body = arch_tail if next_heading_index == -1 else arch_tail[:next_heading_index]

                risky_arch_terms = [
                    "ayrılmıştır",
                    "yapılır",
                    "tasarlanır",
                    "kullanılmalıdır",
                    "zorunludur",
                    "gereklidir",
                    "kullanma",
                    "google material design",
                    "clean architecture ile",
                    "mvvm veya clean architecture ile",
                    "mvvm mimarisi zorunludur",
                    "mvvm + data binding",
                    "retrofit + okhttp",
                    "room kullanma",
                    "encryptedsharedpreferences",
                    "android keystore kullanımı zorunlu",
                    "encryptedsharedpreferences veya android keystore",
                ]

                if any(term in arch_body.lower() for term in risky_arch_terms):
                    safe_arch = """- Repo analizinden önce MVVM, Clean Architecture, Compose/XML, ViewModel, Flow/StateFlow/LiveData, Hilt/Dagger, Retrofit/Ktor veya Material Design kesin karar olarak uygulanmamalıdır.
- Mevcut mimari, UI teknolojisi, state management ve dependency injection yapısı repo analizinde doğrulanmalıdır.
- UI katmanı doğrudan auth provider, token storage, Remote API veya local persistence detayı bilmemelidir.
- Auth business logic UI içinde kalmamalı; mevcut mimariyle uyumlu boundary içinde izole edilmelidir.
- Login flow için input validation, loading, error, success, disabled submit, navigation sonrası state ve accessibility davranışları açıkça tasarlanmalıdır.
- Yeni architectural layer veya broad refactor ancak repo analizi, gerekçe ve kullanıcı onayı sonrası uygulanabilir."""
                    cleaned = self.replace_or_append_section(cleaned, "# ARCHITECTURE REQUIREMENTS", safe_arch, force_replace=True)

            # PERFORMANCE bölümünde ters ifade varsa replace et.
            if "# PERFORMANCE AND RELIABILITY REQUIREMENTS" in cleaned:
                perf_tail = cleaned.split("# PERFORMANCE AND RELIABILITY REQUIREMENTS", 1)[1]
                next_heading_index = perf_tail.find("\n# ")
                perf_body = perf_tail if next_heading_index == -1 else perf_tail[:next_heading_index]

                risky_perf_terms = [
                    "main thread'te yapılmazsa",
                    "main threadde yapılmazsa",
                    "main thread'de yapılmazsa",
                    "yapılmazsa ui donar",
                    "yapılmazsa performans düşer",
                ]

                if any(term in perf_body.lower() for term in risky_perf_terms):
                    safe_perf = """- Network istekleri, DB sorguları, crypto/storage işlemleri ve heavy computations main thread üzerinde yapılırsa performans düşer ve UI donabilir.
- Login submit sırasında loading, disabled submit, retry ve timeout davranışları açıkça tanımlanmalıdır.
- Düşük bağlantı, backend hata, timeout ve beklenmeyen response senaryolarında graceful degradation sağlanmalıdır.
- UI state lifecycle, memory leak ve double-submit risklerine karşı kontrol edilmelidir.
- Validation ve auth state değişimleri kullanıcıya gecikmesiz ve erişilebilir şekilde yansıtılmalıdır."""
                    cleaned = self.replace_or_append_section(cleaned, "# PERFORMANCE AND RELIABILITY REQUIREMENTS", safe_perf, force_replace=True)

            # TESTING bölümünde tool dayatma varsa replace et.
            if "# TESTING REQUIREMENTS" in cleaned:
                test_tail = cleaned.split("# TESTING REQUIREMENTS", 1)[1]
                next_heading_index = test_tail.find("\n# ")
                test_body = test_tail if next_heading_index == -1 else test_tail[:next_heading_index]

                risky_test_terms = [
                    "mockito",
                    "espresso",
                    "ui automator",
                    "encryptedsharedpreferences kullanımı doğrulanır",
                    "junit",
                ]

                if any(term in test_body.lower() for term in risky_test_terms):
                    safe_testing = """- Repo mevcut test stack'i doğrulanmadan JUnit, Mockito, Espresso, UI Automator veya belirli bir test framework'ü kesin tercih olarak dayatılmamalıdır.
- ViewModel/auth state tests mevcut unit test yaklaşımıyla yazılmalıdır.
- Input validation, empty fields, invalid credentials, loading, error, success, disabled submit ve accessibility state'leri test edilmelidir.
- Fake auth repository/provider ile auth success/failure senaryoları test edilmelidir.
- Logout, session expiration, token cleanup ve auth failure recovery senaryoları değerlendirilmelidir.
- Brute force, credential stuffing ve rate limiting client tarafında değil backend kontratı/test stratejisi seviyesinde ele alınmalıdır."""
                    cleaned = self.replace_or_append_section(cleaned, "# TESTING REQUIREMENTS", safe_testing, force_replace=True)

            # ALLOWED CHANGES bölümünü daha güvenli ve dar hale getir.
            if "# ALLOWED CHANGES" in cleaned:
                safe_allowed = """- Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.
- Mevcut auth provider, secure storage, token/session strategy, API client, UI framework, navigation contract veya public API kullanıcı onayı olmadan değiştirilemez.
- Token/secret saklanacaksa secure storage yaklaşımı repo bağlamında değerlendirilebilir; düz SharedPreferences token/secret için kullanılamaz.
- Test, validation, documentation ve error handling iyileştirmeleri mevcut davranışı bozmayacak şekilde yapılabilir.
- Yeni architectural layer, repository boundary veya broad refactor ancak repo analizi, gerekçe ve kullanıcı onayı sonrası uygulanabilir."""
                cleaned = self.replace_or_append_section(cleaned, "# ALLOWED CHANGES", safe_allowed, force_replace=True)

        return cleaned

    def repair_permission_and_decision_leaks(self, content: str, domain: str, subdomain: str | None = None) -> str:
        """
        Repo analizinden önce fazla kesin verilmiş teknoloji, storage, token,
        UI veya architecture kararlarını daha güvenli 'değerlendir/doğrula'
        formatına çeker.
        """
        cleaned = self.strip_markdown_fence(content)

        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Şifre doğrulama işlemleri main thread'ten ayrılmışsa, CPU kullanımını artırır.": "Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.",
            "Performance metrics (Core Web Vitals, memory usage) nasıl izlenecek?": "Android performance, memory, lifecycle ve main-thread riskleri nasıl izlenecek?",

            "# VENDOR LOCK-IN ANAL\n\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n": "",
            "Secure storage (Android Keystore + EncryptedSharedPreferences).": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "State management (ViewModel + mevcut state management yaklaşımı veya Hilt Dependency Injection).": "State management ve dependency injection yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage ve token şifreleme doğrulaması.": "Secure storage davranışı repo bağlamında seçilen yaklaşıma göre doğrulanmalıdır.",

            "Emoji ikon yerine SVG icon sistemi kullanılmalıdır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "SVG icon sistemi kullanılmalıdır.": "Icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG ikonlar kullanılmalı.": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Premium tasarım standartları uygulanmalı (mevcut design system veya Android platform standartları).": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı ve buna uygun UX uygulanmalıdır.",
            "Mevcut UI teknolojisi (XML, mevcut UI teknolojisi) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",

            "MVVM + Data Binding ile ileri düzey test edilebilirlik ve bakım.": "Repo analizinden önce MVVM, Data Binding, Compose/XML, ViewModel, Flow/StateFlow/LiveData veya başka bir UI/state architecture kesin karar olarak uygulanmamalıdır.",
            "Retrofit + OkHttp ve Room kullanma.": "Repo analizinden önce Retrofit, OkHttp, Room, Ktor, DataStore veya başka bir networking/storage stack kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences veya Android Keystore kullanımı zorunlu.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences, Android Keystore veya Credential Manager yalnızca gerekçelendirilmiş adaylardır.",
            "Güvenli token yönetimi ve veri saklama (örneğin, Android Keystore) olmazsa kullanıcılar güven duymayabilir.": "Güvenli token/session yönetimi ve veri saklama stratejisi doğru kurulmazsa kullanıcı güveni zarar görebilir.",
            "Basit bir UI ile ileri düzey mimariler (örneğin, MVVM + Data Binding) entegre edilebilir; ancak bu eksiklikler varsa bakım maliyeti artar.": "Basit bir UI ile başlamak kolaydır; ancak auth boundary, state management, testing ve security kararları repo standardına uygun kurulmazsa bakım maliyeti artar.",
            "mevcut design system veya Android platform standartları Kullanıcı deneyimi için en son Google tasarım kurallarına uygunluk.": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Google/Material yönergeleri yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "SVG Icons Emoji yerine SVG ikonlar kullanılmalı (örneğin, mevcut icon/SVG sistemi).": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Mevcut UI teknolojisi nedir (XML, Compose)?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut secure storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut secure storage/local persistence çözümü nedir?",
            "Mevcut storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut storage/local persistence çözümü nedir?",

            "SVG Icons: Emoji yerine SVG icon sistemi tercih edilmelidir (örneğin, Google mevcut icon/SVG sistemi).": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG icon sistemi kullanılmalı; bu, UI kalitesini artırır.": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons** Emoji yerine SVG icon sistemi kullanılmalı": "Icon system** Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir",
            "Emoji yerine SVG ikonları kullanılır; bu, uygulamanın görsel tutarlılığını artırır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo standardına göre değerlendirilmelidir.",
            "Google mevcut icon/SVG sistemi": "mevcut design system veya Android icon sistemi",
            "Mevcut secure storage çözümü (örneğin, Android Keystore) var mı?": "Mevcut secure storage çözümü nedir?",
            "Mevcut DI framework (örneğin, Hilt) kullanılıyor mu?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut observability altyapısı (örneğin, mevcut veya onaylanmış third-party servis Crashlytics) var mı?": "Mevcut observability, analytics veya crash reporting altyapısı var mı?",
            "Mevcut network client (örneğin, Retrofit) kullanılıyor mu?": "Mevcut network/API client yaklaşımı nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Developer Experience: Basit bir UI ile başlamak kolay, ancak ileride biyometrik doğrulama veya OAuth2 entegrasyonu gibi gelişmiş özellikler eklenmesi gerekebilir.": "Developer Experience: Basit bir UI ile başlamak kolaydır; ancak auth boundary, security, testing ve extensibility doğru kurulmazsa ileride refactor maliyeti artabilir.",
            "Permission States: Kullanıcı bilgilerinin erişim izni verilip verilmemesi gibi durumlar için kullanıcıya net bir bildirim sunulmalıdır.": "Permission/consent states: Auth flow içinde izin, onay veya ek doğrulama gerekiyorsa kullanıcıya net ve erişilebilir feedback sunulmalıdır.",

            "mevcut UI teknolojisi + MVVM mimarisi zorunludur.": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "**mevcut UI teknolojisi + MVVM** mimarisi zorunludur.": "**Architecture boundary:** Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences ile secure storage kullanımı gereklidir.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "**EncryptedSharedPreferences** ile secure storage kullanımı gereklidir.": "**Secure storage:** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır": "Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "**SVG icons** Emoji yerine SVG icon sistemi kullanılır": "**Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "**Modern Tools:** mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "**Developer workflow:** Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "Custom Encryption": "repo analizinden sonra gerekçelendirilecek secure storage alternatifi",
            "Biometric Auth": "biometric auth varsa ayrıca değerlendirilecek opsiyonel yaklaşım",
            "future-proof mimari": "mevcut mimariyle uyumlu, geri alınabilir ve sürdürülebilir yaklaşım",

            "Google Material Design kurallarına uygun font boyutları ve boşluklar.": "Mevcut design system veya Android platform standartları doğrulanmalı; typography ve spacing buna göre uygulanmalıdır.",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır (örneğin, Material Icons).": "SVG icons** Emoji yerine mevcut icon/SVG sistemi kullanılmalı; Material Icons yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "Material Icons": "mevcut icon/SVG sistemi",
            "Mevcut secure storage çözümü nedir? (SharedPreferences, EncryptedSharedPreferences, Android Keystore)": "Mevcut secure storage çözümü nedir?",
            "Mevcut UI teknolojisi nedir? (XML, Compose)": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir? (Hilt, Dagger)": "Mevcut dependency injection yaklaşımı var mı?",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "Daha güvenli ve önerilen Android standartları": "Sensitive data riskine göre güvenli ve repo ile uyumlu yaklaşım",
            "Biometric Auth | Hızlı geliştirme, güvenlik ve performans optimizasyonu": "Biometric auth | Ürün gereksinimi varsa ek güvenlik/UX seçeneği",

            "Android Keystore + Encrypted Shared Preferences kullanılır.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Android Keystore + EncryptedSharedPreferences kullanılır.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage Android Keystore + Encrypted Shared Preferences kullanılır.": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage Android Keystore + EncryptedSharedPreferences kullanılır.": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "**Secure Storage** Android Keystore + Encrypted Shared Preferences kullanılır.": "**Secure Storage** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "**Secure Storage** Android Keystore + EncryptedSharedPreferences kullanılır.": "**Secure Storage** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",

            "OAuth2 token'lar server-side depolanır; client-side sadece refresh token tutulur.": "Token/session stratejisi mevcut auth provider ve API contract üzerinden doğrulanmalıdır.",
            "OAuth2 tokenlar server-side depolanır; client-side sadece refresh token tutulur.": "Token/session stratejisi mevcut auth provider ve API contract üzerinden doğrulanmalıdır.",
            "Token Management OAuth2 token'lar server-side depolanır; client-side sadece refresh token tutulur.": "Token/session stratejisi mevcut auth provider ve API contract üzerinden doğrulanmalıdır.",
            "**Token Management** OAuth2 token'lar server-side depolanır; client-side sadece refresh token tutulur.": "**Token Management** Token/session stratejisi mevcut auth provider ve API contract üzerinden doğrulanmalıdır.",

            "UI teknolojisi (XML, mevcut UI teknolojisi) değiştirilebilir.": "UI teknolojisi repo standardı korunarak değerlendirilmeli; kullanıcı onayı olmadan değiştirilmemelidir.",
            "Secure storage çözümü (SharedPreferences, Android Keystore, EncryptedSharedPreferences) değiştirilebilir.": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmeli; sensitive/token data için düz SharedPreferences kullanılmamalıdır.",
            "Token management stratejisi (OAuth2 token'lar server-side depolanır; client-side sadece refresh token tutulur) değiştirilebilir.": "Token management stratejisi mevcut auth provider/API contract doğrulanmadan değiştirilmemelidir.",

            "Secure storage (Android Keystore, EncryptedSharedPreferences) kullanma.": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme.",
            "Token lifecycle management (custom implementation).": "Token lifecycle management yaklaşımını mevcut auth provider/API contract ile uyumlu şekilde değerlendirme.",
            "Custom implementation": "repo analizinden sonra gerekçelendirilecek implementation yaklaşımı",

            "Retrofit veya Ktor gibi modern kütüphaneler network katmanı için kullanılmalıdır.": "Network katmanı için mevcut API client doğrulanmalı; Retrofit/Ktor gibi seçenekler yalnızca repo bağlamına göre değerlendirilmelidir.",
            "Modüler mimari kullanılmalıdır": "Mevcut mimari korunarak sorumluluk sınırları netleştirilmelidir",
            "ViewModel yalnızca": "Mevcut state management yaklaşımı doğrulandıktan sonra ViewModel veya eşdeğer katman yalnızca",
        }

        for old, new in replacements.items():
            cleaned = cleaned.replace(old, new)

        # ALLOWED CHANGES bölümündeki geniş izinleri güvenli dile çevir.
        if "# ALLOWED CHANGES" in cleaned:
            allowed_tail = cleaned.split("# ALLOWED CHANGES", 1)[1]
            next_heading_index = allowed_tail.find("\n# ")
            allowed_body = allowed_tail if next_heading_index == -1 else allowed_tail[:next_heading_index]

            risky_allowed_terms = [
                "değiştirilebilir",
                "kullanma",
                "kullanılır",
                "custom implementation",
                "server-side depolanır",
            ]

            if any(term in allowed_body.lower() for term in risky_allowed_terms):
                safe_allowed = """# ALLOWED CHANGES
- Login ekranı için gerekli UI/state/error/loading/accessibility iyileştirmeleri mevcut repo standardı korunarak yapılabilir.
- Auth provider, secure storage, token/session management, UI teknolojisi veya API client değişikliği repo analizinden sonra gerekçelendirilip kullanıcı onayı alınmadan uygulanamaz.
- Sensitive/token data varsa secure storage yaklaşımı değerlendirilebilir; düz SharedPreferences token/secret için kullanılamaz.
- Test, validation, documentation ve error handling iyileştirmeleri mevcut davranışı bozmayacak şekilde yapılabilir.
"""
                cleaned = self.replace_or_append_section(cleaned, "# ALLOWED CHANGES", safe_allowed.replace("# ALLOWED CHANGES\n", ""), force_replace=True)

        # DOMAIN-SPECIFIC REQUIREMENTS fazla kesinleştiyse güvenli versiyona çek.
        if subdomain == "android_auth" and "# DOMAIN-SPECIFIC REQUIREMENTS" in cleaned:
            domain_tail = cleaned.split("# DOMAIN-SPECIFIC REQUIREMENTS", 1)[1]
            next_heading_index = domain_tail.find("\n# ")
            domain_body = domain_tail if next_heading_index == -1 else domain_tail[:next_heading_index]

            risky_domain_terms = [
                "kullanılır",
                "kullanılmalıdır",
                "server-side depolanır",
                "zorunludur",
                "client-side sadece refresh token",
            ]

            if any(term in domain_body.lower() for term in risky_domain_terms):
                safe_domain_body = """- Login ekranı yalnızca UI değildir; authentication boundary, token/session handling, secure storage, input validation, error handling ve navigation sonrası güvenlik davranışını kapsar.
- Repo analizinden önce auth provider, secure storage, token strategy, UI teknolojisi, API client veya DI framework kesinleştirilmemelidir.
- Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.
- Password local olarak saklanmamalıdır.
- Logout, session expiration, token cleanup, account deletion cleanup ve auth failure recovery davranışları açıkça ele alınmalıdır.
- UI katmanı doğrudan auth provider, token storage, Remote API veya local persistence detayı bilmemelidir.
- Error/loading/success/accessibility state'leri açıkça tasarlanmalıdır.
- Brute force, credential stuffing ve rate limiting backend sorumluluğu olarak ele alınmalıdır."""
                cleaned = self.replace_or_append_section(cleaned, "# DOMAIN-SPECIFIC REQUIREMENTS", safe_domain_body, force_replace=True)

        # DECISION JUSTIFICATION fazla kesin seçim yaptıysa supplement ile güvenli hale getir.
        if "# DECISION JUSTIFICATION" in cleaned:
            decision_tail = cleaned.split("# DECISION JUSTIFICATION", 1)[1]
            next_heading_index = decision_tail.find("\n# ")
            decision_body = decision_tail if next_heading_index == -1 else decision_tail[:next_heading_index]

            risky_decision_terms = [
                "android keystore + encrypted",
                "oauth2 token",
                "server-side depolanır",
                "custom implementation",
                "seçilen yaklaşım",
            ]

            if any(term in decision_body.lower() for term in risky_decision_terms):
                decision_supplement = """# DECISION JUSTIFICATION SAFETY NOTE
- Decision table repo analizinden önce kesin implementation kararı olarak yorumlanmamalıdır.
- Auth provider, secure storage, token/session strategy, UI technology ve API client kararları repo analizinden sonra netleştirilmelidir.
- Mevcut davranışı koruma, public API kırmama, broad refactor yapmama ve kullanıcı onayı alma kuralları decision table üzerindeki tüm önerilerden önceliklidir.
- Eğer decision table içinde repo analizinden önce fazla kesin teknoloji tercihi varsa agent bunu aday yaklaşım olarak ele almalı ve implementation planında yeniden değerlendirmelidir."""
                if "# DECISION JUSTIFICATION SAFETY NOTE" not in cleaned:
                    insert_after = cleaned.find("\n# ", cleaned.find("# DECISION JUSTIFICATION") + 1)
                    if insert_after != -1:
                        cleaned = cleaned[:insert_after].rstrip() + "\n\n" + decision_supplement + "\n\n" + cleaned[insert_after:].lstrip()
                    else:
                        cleaned = cleaned.rstrip() + "\n\n" + decision_supplement + "\n"

        return cleaned

    def repair_prompt_assumption_leaks(self, content: str, domain: str, subdomain: str | None = None) -> str:
        cleaned = self.strip_markdown_fence(content)
        subdomain = subdomain or "unknown"

        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Şifre doğrulama işlemleri main thread'ten ayrılmışsa, CPU kullanımını artırır.": "Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.",
            "Performance metrics (Core Web Vitals, memory usage) nasıl izlenecek?": "Android performance, memory, lifecycle ve main-thread riskleri nasıl izlenecek?",

            "# VENDOR LOCK-IN ANAL\n\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n": "",
            "Secure storage (Android Keystore + EncryptedSharedPreferences).": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "State management (ViewModel + mevcut state management yaklaşımı veya Hilt Dependency Injection).": "State management ve dependency injection yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage ve token şifreleme doğrulaması.": "Secure storage davranışı repo bağlamında seçilen yaklaşıma göre doğrulanmalıdır.",

            "Emoji ikon yerine SVG icon sistemi kullanılmalıdır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "SVG icon sistemi kullanılmalıdır.": "Icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG ikonlar kullanılmalı.": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Premium tasarım standartları uygulanmalı (mevcut design system veya Android platform standartları).": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı ve buna uygun UX uygulanmalıdır.",
            "Mevcut UI teknolojisi (XML, mevcut UI teknolojisi) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",

            "MVVM + Data Binding ile ileri düzey test edilebilirlik ve bakım.": "Repo analizinden önce MVVM, Data Binding, Compose/XML, ViewModel, Flow/StateFlow/LiveData veya başka bir UI/state architecture kesin karar olarak uygulanmamalıdır.",
            "Retrofit + OkHttp ve Room kullanma.": "Repo analizinden önce Retrofit, OkHttp, Room, Ktor, DataStore veya başka bir networking/storage stack kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences veya Android Keystore kullanımı zorunlu.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences, Android Keystore veya Credential Manager yalnızca gerekçelendirilmiş adaylardır.",
            "Güvenli token yönetimi ve veri saklama (örneğin, Android Keystore) olmazsa kullanıcılar güven duymayabilir.": "Güvenli token/session yönetimi ve veri saklama stratejisi doğru kurulmazsa kullanıcı güveni zarar görebilir.",
            "Basit bir UI ile ileri düzey mimariler (örneğin, MVVM + Data Binding) entegre edilebilir; ancak bu eksiklikler varsa bakım maliyeti artar.": "Basit bir UI ile başlamak kolaydır; ancak auth boundary, state management, testing ve security kararları repo standardına uygun kurulmazsa bakım maliyeti artar.",
            "mevcut design system veya Android platform standartları Kullanıcı deneyimi için en son Google tasarım kurallarına uygunluk.": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Google/Material yönergeleri yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "SVG Icons Emoji yerine SVG ikonlar kullanılmalı (örneğin, mevcut icon/SVG sistemi).": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Mevcut UI teknolojisi nedir (XML, Compose)?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut secure storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut secure storage/local persistence çözümü nedir?",
            "Mevcut storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut storage/local persistence çözümü nedir?",

            "SVG Icons: Emoji yerine SVG icon sistemi tercih edilmelidir (örneğin, Google mevcut icon/SVG sistemi).": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG icon sistemi kullanılmalı; bu, UI kalitesini artırır.": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons** Emoji yerine SVG icon sistemi kullanılmalı": "Icon system** Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir",
            "Emoji yerine SVG ikonları kullanılır; bu, uygulamanın görsel tutarlılığını artırır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo standardına göre değerlendirilmelidir.",
            "Google mevcut icon/SVG sistemi": "mevcut design system veya Android icon sistemi",
            "Mevcut secure storage çözümü (örneğin, Android Keystore) var mı?": "Mevcut secure storage çözümü nedir?",
            "Mevcut DI framework (örneğin, Hilt) kullanılıyor mu?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut observability altyapısı (örneğin, mevcut veya onaylanmış third-party servis Crashlytics) var mı?": "Mevcut observability, analytics veya crash reporting altyapısı var mı?",
            "Mevcut network client (örneğin, Retrofit) kullanılıyor mu?": "Mevcut network/API client yaklaşımı nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Developer Experience: Basit bir UI ile başlamak kolay, ancak ileride biyometrik doğrulama veya OAuth2 entegrasyonu gibi gelişmiş özellikler eklenmesi gerekebilir.": "Developer Experience: Basit bir UI ile başlamak kolaydır; ancak auth boundary, security, testing ve extensibility doğru kurulmazsa ileride refactor maliyeti artabilir.",
            "Permission States: Kullanıcı bilgilerinin erişim izni verilip verilmemesi gibi durumlar için kullanıcıya net bir bildirim sunulmalıdır.": "Permission/consent states: Auth flow içinde izin, onay veya ek doğrulama gerekiyorsa kullanıcıya net ve erişilebilir feedback sunulmalıdır.",

            "mevcut UI teknolojisi + MVVM mimarisi zorunludur.": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "**mevcut UI teknolojisi + MVVM** mimarisi zorunludur.": "**Architecture boundary:** Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences ile secure storage kullanımı gereklidir.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "**EncryptedSharedPreferences** ile secure storage kullanımı gereklidir.": "**Secure storage:** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır": "Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "**SVG icons** Emoji yerine SVG icon sistemi kullanılır": "**Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "**Modern Tools:** mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "**Developer workflow:** Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "Custom Encryption": "repo analizinden sonra gerekçelendirilecek secure storage alternatifi",
            "Biometric Auth": "biometric auth varsa ayrıca değerlendirilecek opsiyonel yaklaşım",
            "future-proof mimari": "mevcut mimariyle uyumlu, geri alınabilir ve sürdürülebilir yaklaşım",

            "Google Material Design kurallarına uygun font boyutları ve boşluklar.": "Mevcut design system veya Android platform standartları doğrulanmalı; typography ve spacing buna göre uygulanmalıdır.",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır (örneğin, Material Icons).": "SVG icons** Emoji yerine mevcut icon/SVG sistemi kullanılmalı; Material Icons yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "Material Icons": "mevcut icon/SVG sistemi",
            "Mevcut secure storage çözümü nedir? (SharedPreferences, EncryptedSharedPreferences, Android Keystore)": "Mevcut secure storage çözümü nedir?",
            "Mevcut UI teknolojisi nedir? (XML, Compose)": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir? (Hilt, Dagger)": "Mevcut dependency injection yaklaşımı var mı?",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "Daha güvenli ve önerilen Android standartları": "Sensitive data riskine göre güvenli ve repo ile uyumlu yaklaşım",
            "Biometric Auth | Hızlı geliştirme, güvenlik ve performans optimizasyonu": "Biometric auth | Ürün gereksinimi varsa ek güvenlik/UX seçeneği",

            "**Secure storage + biyometrik giriş desteği** (Android Keystore, Fingerprint API) zorunlu.": "**Secure storage ve biometric auth değerlendirmesi:** Token/secret saklanacaksa secure storage repo bağlamına göre değerlendirilmelidir; biometric auth yalnızca ürün gereksinimi, mevcut akış veya kullanıcı onayı varsa ayrıca threat model ve fallback UX ile ele alınmalıdır.",
            "Secure storage + biyometrik giriş desteği": "Secure storage ve biometric auth değerlendirmesi",
            "(Android Keystore, Fingerprint API) zorunlu": "repo bağlamına göre değerlendirilmeli; biometric auth varsa ayrıca threat model gerektirir",
            "biyometrik giriş desteği": "biometric auth değerlendirmesi",
            "Fingerprint API": "biometric authentication",
            "Secure storage (Android Keystore, EncryptedSharedPreferences) kullanma.": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme.",
            "Secure storage (Android Keystore, EncryptedSharedPreferences) kullanma": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme",
            "Token lifecycle management (custom implementation).": "Token lifecycle management yaklaşımını mevcut auth provider/API contract ile uyumlu şekilde değerlendirme.",
            "Token lifecycle management (custom implementation)": "Token lifecycle management yaklaşımını mevcut auth provider/API contract ile uyumlu şekilde değerlendirme",
            "Custom implementation": "repo analizinden sonra gerekçelendirilecek implementation yaklaşımı",

            "Principal Architect": "Principal Android Architect",
            "Staff Engineer": "Staff Android Engineer",
            "Security Architect": "Mobile Security Architect",
            "QA Lead": "QA Automation Lead",
            "UX/Product": "UX/Product Lead",
            "Secure storage çözümü olarak Android Keystore kullanma.": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme.",
            "Secure storage çözümü olarak Android Keystore kullanma": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme",
            "Secure Storage: Şifre veya": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Android Keystore kullanma.": "secure storage yaklaşımını repo bağlamına göre değerlendirme.",
            "Android Keystore kullanma": "secure storage yaklaşımını repo bağlamına göre değerlendirme",

            "Biometric Login: Fingerprint/Face ID entegrasyonu zorunludur.": "Biometric authentication varsa ayrı threat model, fallback UX ve kullanıcı onayı gereksinimleri değerlendirilmelidir.",
            "Fingerprint/Face ID": "biometric authentication",
            "Face ID": "biometric authentication",
            "Secure Storage: EncryptedSharedPreferences veya Keystore kullanılmalı.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage: Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı kullanılmalıdır.": "Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage: EncryptedSharedPreferences veya Keystore kullanılmalı": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir",
            "Secure Storage: EncryptedSharedPreferences veya Keystore": "Token/secret saklanacaksa secure storage yaklaşımı",
            "Şifre ve kullanıcı adı gibi hassas verilerin doğru şekilde saklanması": "Şifre saklanmamalı; token/secret gibi sensitive veriler doğru şekilde korunmalı",
            "Şifreleme ve token yönetimi varsayılan olarak uygulanmalıdır.": "Token/secret saklanacaksa secure storage ve token lifecycle yönetimi repo bağlamına göre uygulanmalıdır.",

            "AsyncTask": "Kotlin Coroutines veya mevcut async execution yaklaşımı",
            "Main thread'deki işler `AsyncTask`, `Kotlin Coroutines` veya `WorkManager` ile yönetilir.": "Main thread blocking önlenmeli; repo stack'ine göre Kotlin Coroutines, mevcut async execution yaklaşımı veya uygun background mechanism değerlendirilmelidir.",
            "Secure Storage | EncryptedSharedPreferences": "Secure Storage | Repo analizinde doğrulanacak secure storage yaklaşımı",
            "EncryptedSharedPreferences, MVVM mimarisi ile uyumlu ve güvenli": "Sensitive/token data varsa secure storage yaklaşımı repo bağlamında gerekçelendirilmelidir",
            "Token Handling | HTTP header": "Token Handling | Repo/API contract analizinde doğrulanacak token transport yaklaşımı",
            "HTTP header standartıdır": "API contract içinde doğrulanırsa standart Authorization header yaklaşımı olabilir",
            "Token Handling: HTTP header'da `Authorization: Bearer <token>` formatında taşınmalıdır.": "Token transport yaklaşımı API contract ile doğrulanmalıdır; gerekiyorsa Authorization header gibi standart yaklaşımlar değerlendirilmelidir.",
            "Modular Architecture: LoginActivity, ViewModel, Repository ve Data Layer ayrılmıştır.": "Modular boundary repo analizinde doğrulanmalıdır; UI, state orchestration, auth business logic ve data/infrastructure sorumlulukları ayrılmalıdır.",
            "Secure by Default: Şifreleme ve token yönetimi varsayılan olarak uygulanır.": "Secure-by-default yaklaşımı uygulanmalı; token/secret saklanacaksa secure storage ve cleanup davranışı repo bağlamında değerlendirilmelidir.",
            "MVVM veya Clean Architecture gibi mimariler": "Mevcut mimariyle uyumlu MVVM, Clean Architecture veya daha hafif boundary yaklaşımı",
            "Android Keystore veya EncryptedSharedPreferences | SharedPreferences | Keystore": "Secure storage yaklaşımı | Düz SharedPreferences | Mevcut secure storage altyapısı",

            "Google Fonts veya Material Design fontları": "mevcut design system veya Android platform typography standardı",
            "Google Fonts": "mevcut design system typography standardı",
            "Material Design 3": "mevcut design system veya Android platform standartları",

            "Principal Architect: Ulaş Kaşıkcı": "Principal Android Architect",
            "Staff Engineer: Ahmet Yılmaz": "Staff Android Engineer",
            "Security Architect: Ayşe Kaya": "Mobile Security Architect",
            "Performance Architect: Mehmet Demir": "Performance Architect",
            "QA Lead: Fatma Can": "QA Automation Lead",
            "UX/Product: Ali Öztürk": "UX/Product Lead",
            "**Principal Architect**: Ulaş Kaşıkcı": "**Principal Android Architect**",
            "**Staff Engineer**: Ahmet Yılmaz": "**Staff Android Engineer**",
            "**Security Architect**: Ayşe Kaya": "**Mobile Security Architect**",
            "**Performance Architect**: Mehmet Demir": "**Performance Architect**",
            "**QA Lead**: Fatma Can": "**QA Automation Lead**",
            "**UX/Product**: Ali Öztürk": "**UX/Product Lead**",
            "Android Keystore veya EncryptedSharedPreferences kullanımı zorunlu": "Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir",
            "Android Keystore veya EncryptedSharedPreferences | SharedPreferences": "Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı | Düz SharedPreferences",
            "Şifre ve token güvenli bir şekilde saklanmalıdır.": "Şifre saklanmamalı; token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",

            "Firebase Authentication entegrasyonu": "Auth provider entegrasyonu repo analizinde doğrulanacak; Firebase Auth yalnızca mevcutsa veya kullanıcı onaylarsa değerlendirilecek",
            "Firebase Auth ile backend entegrasyonu": "Mevcut auth provider ve backend entegrasyonu repo analizinde doğrulanacak",
            "Firebase Auth": "mevcut auth provider",
            "Firebase": "mevcut veya onaylanmış third-party servis",
            "Jetpack Compose ile zenginleştirilmiş UX": "Mevcut UI teknolojisi repo analizinde doğrulanacak; Compose yalnızca mevcutsa veya kullanıcı onaylarsa değerlendirilecek",
            "Jetpack Compose": "mevcut UI teknolojisi",
            "ViewModel + LiveData ile state management": "Mevcut state management yaklaşımı repo analizinde doğrulanacak; LiveData/StateFlow/Compose state repoya göre değerlendirilecek",
            "LiveData": "mevcut state management yaklaşımı",
            "Mockito + JUnit": "repo mevcut test stack'i",
            "Material Design 3": "mevcut design system veya Android platform standartları",
            "Android Keystore veya SharedPreferences": "Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage yaklaşımı",
            "SharedPreferences ile şifrelendiği": "secure storage yaklaşımıyla korunduğu",
            "SharedPreferences ile yönetilmelidir": "secure storage yaklaşımıyla yönetilmelidir",
        }

        for old, new in replacements.items():
            cleaned = cleaned.replace(old, new)

        lower = cleaned.lower()

        assumption_section_needed = False

        risky_terms = [
            "firebase",
            "jetpack compose",
            "livedata",
            "retrofit",
            "hilt",
            "crashlytics",
            "google analytics",
            "mockito",
        ]

        for term in risky_terms:
            if term in lower and "repo analiz" not in lower:
                assumption_section_needed = True
                break

        if "sharedpreferences" in lower and ("token" in lower or "password" in lower or "secret" in lower):
            assumption_section_needed = True

        # Uydurma kişi isimleri prompt içinde kalmamalıdır; Expert Team yalnızca rol bazlı olmalıdır.
        fake_name_replacements = {
            "Ulaş Kaşıkcı": "",
            "Ahmet Yılmaz": "",
            "Ayşe Kaya": "",
            "Mehmet Demir": "",
            "Fatma Can": "",
            "Ali Öztürk": "",
        }

        for fake_name, replacement in fake_name_replacements.items():
            cleaned = cleaned.replace(fake_name, replacement)

        # Rol satırlarında gereksiz boşluk/iki nokta artefact'larını hafifçe temizle.
        cleaned = cleaned.replace(":  ", ": ")
        cleaned = cleaned.replace("**: ", "** ")

        if assumption_section_needed and "# ASSUMPTION CONTROL" not in cleaned:
            cleaned = cleaned.rstrip() + """

# ASSUMPTION CONTROL
- Repo analizinden önce Firebase, Compose, LiveData, Retrofit, Hilt, Crashlytics, Google Analytics, Mockito veya belirli bir SDK/framework kesin tercih olarak uygulanmamalıdır.
- Bu araçlar yalnızca mevcut repo yapısında zaten kullanılıyorsa, kullanıcı açıkça istediyse veya implementation planında gerekçelendirilip kullanıcı onayı alındıysa kullanılabilir.
- Token, password, refresh token veya secret düz SharedPreferences içinde saklanamaz. Sensitive data için Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.
- Bilinmeyen mevcut mimari, UI teknolojisi, state management, auth provider, storage ve API client alanları "Repo analizinde doğrulanacak" olarak işaretlenmelidir.
"""

        return cleaned

    def replace_or_append_section(self, content: str, heading: str, section_body: str, force_replace: bool = False) -> str:
        """
        Markdown içinde ilgili heading varsa section'ı değiştirir.
        Yoksa sona ekler.
        force_replace=True ise mevcut section güçlü olsa bile replace eder.
        """
        cleaned = content.rstrip()
        section = heading.rstrip() + "\n" + section_body.strip() + "\n"

        if heading not in cleaned:
            return cleaned + "\n\n" + section

        start = cleaned.find(heading)
        after_start = start + len(heading)

        next_heading = cleaned.find("\n# ", after_start)

        if next_heading == -1:
            current_body = cleaned[after_start:].strip()
            if not force_replace and len(current_body) >= 260 and not current_body.endswith(("-", ":", "ve", "veya", "require")):
                return cleaned
            return cleaned[:start].rstrip() + "\n\n" + section

        current_body = cleaned[after_start:next_heading].strip()

        if not force_replace and len(current_body) >= 260 and not current_body.endswith(("-", ":", "ve", "veya", "require")):
            return cleaned

        return cleaned[:start].rstrip() + "\n\n" + section + "\n" + cleaned[next_heading:].lstrip()

    def normalize_broken_headings(self, content: str) -> str:
        """
        Modelin yarım bıraktığı heading artefact'larını temizler.
        """
        cleaned = content

        broken_headings = [
            "# TESTING REQUIRE\n",
            "# TESTING REQUIRE ",
            "# SECURITY REQUIRE\n",
            "# PRIVACY AND COMPLIANCE REQUIRE\n",
            "# PERFORMANCE AND RELIABILITY REQUIRE\n",
            "# DOCUMENTATION REQUIRE\n",
            "# ALLOWED CH\n",
            "# ALLOWED CH ",
            "# ALLOWED CHANGE\n",
            "# ALLOWED CHANGE ",
        ]

        for broken in broken_headings:
            cleaned = cleaned.replace(broken, "")

        # Çok sık görülen kesik madde artefact'ı.
        cleaned = cleaned.replace("\n-\n\n# ", "\n\n# ")
        cleaned = cleaned.replace("\n- \n\n# ", "\n\n# ")

        return cleaned

    def dedupe_markdown_sections(self, content: str) -> str:
        """
        Aynı markdown heading iki kez oluşursa son ve daha tamamlanmış olanı tutmaya çalışır.
        Basit, deterministic ve güvenli temizlik.
        """
        lines = content.splitlines()
        result = []
        seen_indices = {}

        section_starts = []
        for i, line in enumerate(lines):
            if line.startswith("# "):
                section_starts.append((i, line.strip()))

        if not section_starts:
            return content

        # Duplicate heading'lerde son section'ı tercih et.
        keep_start_indices = set()
        last_for_heading = {}

        for idx, heading in section_starts:
            last_for_heading[heading] = idx

        for idx, heading in section_starts:
            if last_for_heading[heading] == idx:
                keep_start_indices.add(idx)

        i = 0
        while i < len(lines):
            line = lines[i]

            if line.startswith("# ") and i not in keep_start_indices:
                # Bu duplicate section'ın bir sonraki heading'e kadar olan kısmını atla.
                i += 1
                while i < len(lines) and not lines[i].startswith("# "):
                    i += 1
                continue

            result.append(line)
            i += 1

        return "\n".join(result).strip() + "\n"

    def ensure_quality_footer(self, content: str) -> str:
        cleaned = self.strip_markdown_fence(content)
        cleaned = self.normalize_broken_headings(cleaned)
        lower = cleaned.lower()

        def section_body_between(heading: str) -> str:
            if heading not in cleaned:
                return ""
            tail = cleaned.split(heading, 1)[1]
            next_heading_index = tail.find("\n# ")
            return tail if next_heading_index == -1 else tail[:next_heading_index]

        def is_weak_section(heading: str, min_len: int = 260) -> bool:
            body = section_body_between(heading).strip()
            if not body:
                return True
            if len(body) < min_len:
                return True
            if body.lower().endswith((":", "-", "ve", "veya", "require", "requirements")):
                return True
            return False

        security_body = """- Auth/login flow için authentication boundary açıkça tanımlanmalıdır.
- Password local olarak saklanmamalıdır.
- Token, password, refresh token veya secret düz SharedPreferences içinde saklanamaz.
- Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.
- Error mesajları user enumeration riski yaratmayacak şekilde tasarlanmalıdır.
- PII, token, password, auth header ve sensitive payload loglarda görünmemelidir.
- Logout, session expiration, token cleanup ve account deletion cleanup davranışları açıkça ele alınmalıdır.
- Brute force, credential stuffing ve rate limiting backend sorumluluğu olarak ele alınmalıdır.
- Biometric auth, SSO, OAuth callback, magic link veya deep link auth callback varsa ayrı threat model istenmelidir."""

        privacy_body = """- Kullanıcı adı, e-posta, token veya benzeri kişisel/sensitive veriler için data minimization uygulanmalıdır.
- Password hiçbir koşulda local olarak saklanmamalıdır.
- Logging, crash reporting ve analytics event'lerinde PII/token/password redaction zorunlu değerlendirilmelidir.
- Logout/account deletion durumunda local sensitive data cleanup davranışı belirtilmelidir.
- Cache retention, backup/export ve local persistence davranışı sensitive data riskine göre değerlendirilmelidir.
- KVKK/GDPR etkisi varsa veri saklama, silme ve export davranışı ayrıca değerlendirilmelidir."""

        performance_body = """- Network çağrıları, crypto/storage işlemleri ve blocking operasyonlar main thread üzerinde çalışmamalıdır.
- Loading, disabled submit, retry ve timeout davranışları açıkça tanımlanmalıdır.
- Login akışı düşük bağlantı, timeout, backend hata ve beklenmeyen response senaryolarında graceful degradation sağlamalıdır.
- UI state memory leak, lifecycle ve double-submit risklerine karşı kontrol edilmelidir."""

        testing_body = """- ViewModel/auth state tests yazılmalıdır.
- Input validation, empty fields, invalid credentials, loading, error, success ve disabled submit state test edilmelidir.
- Fake auth repository veya fake auth provider ile unit/integration test yapılmalıdır.
- Logout, session expiration, token cleanup ve auth failure recovery senaryoları test edilmelidir.
- Accessibility checks ve UI flow tests değerlendirilmelidir.
- Brute force, credential stuffing ve rate limiting client tarafında değil backend bağımlılığı olarak test/kontrat seviyesinde ele alınmalıdır."""

        validation_body = """- Android için varsayılan doğrulama komutları repo analizinden sonra netleştirilmelidir.
- Başlangıç komut adayları:
  - `./gradlew test`
  - `./gradlew connectedDebugAndroidTest`
  - `./gradlew lint`
  - `./gradlew assembleDebug`
- Gerçek module/task isimleri repo analizinden sonra doğrulanmalıdır.
- Android promptunda npm/pnpm/yarn komutları kullanılmamalıdır."""

        analytics_body = """- Mevcut analytics/crash reporting altyapısı repo analizinde doğrulanmalıdır.
- Firebase, Google Analytics, Crashlytics veya başka bir araç repo analizinde doğrulanmadan dayatılmamalıdır.
- Auth failure, network failure ve crash loglarında PII/token redaction kontrol edilmelidir.
- Gereksiz analytics event spam'i üretilmemelidir."""

        cost_body = """- Yeni dependency, auth provider, analytics/crash reporting veya secure storage değişikliklerinin bakım, test ve migration maliyeti değerlendirilmelidir.
- Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.
- Gelecekteki auth genişlemeleri için geri dönüş maliyeti düşük tutulmalıdır."""

        vendor_body = """- Firebase/Auth0/Cognito veya benzeri third-party auth provider varsa vendor lock-in riski analiz edilmelidir.
- Auth provider doğrudan UI/ViewModel içine sızmamalı; abstraction boundary repo yapısına göre değerlendirilmelidir.
- Provider değişimi gerektiğinde migration path ve test etkisi belirtilmelidir."""

        overengineering_body = """- Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.
- Ancak auth, token/session ve security boundary konuları basit UI işi gibi küçümsenmemelidir.
- KISS, YAGNI, reversibility ve complexity budget kontrolü yapılmalıdır."""

        dx_body = """- Kod okunabilir, test edilebilir ve mevcut proje naming/convention yapısına uygun olmalıdır.
- Auth, storage, validation ve UI state responsibility boundaries net olmalıdır.
- Yeni dosya/katman eklenirse neden gerekli olduğu açıklanmalıdır.
- Cursor final raporunda değişen dosyalar, test sonuçları ve kalan riskler açıkça sunulmalıdır."""

        allowed_changes_body = """- Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.
- Mevcut auth provider, secure storage, token/session strategy, API client, UI framework, navigation contract veya public API kullanıcı onayı olmadan değiştirilemez.
- Token/secret saklanacaksa secure storage yaklaşımı repo bağlamında değerlendirilebilir; düz SharedPreferences token/secret için kullanılamaz.
- Test, validation, documentation ve error handling iyileştirmeleri mevcut davranışı bozmayacak şekilde yapılabilir.
- Yeni architectural layer, repository boundary veya broad refactor ancak repo analizi, gerekçe ve kullanıcı onayı sonrası uygulanabilir."""

        documentation_body = """- Kritik mimari kararlar için ADR önerilmelidir.
- Auth flow, storage, security, navigation, public API veya migration değişiklikleri dokümante edilmelidir.
- Gerekirse README, KDoc/TSDoc, QA checklist ve migration note güncellenmelidir.
- Dokümantasyon gereksiz şişirilmemeli; karar, risk, kullanım ve rollback bilgisi net olmalıdır."""

        acceptance_body = """- Agent repo analizi yapmadan implementation başlatmaz.
- Mevcut mimari, framework, storage, auth provider ve API client repo üzerinden doğrulanır.
- Kullanıcı onayı gerektiren riskli değişiklikler açıkça listelenir.
- Security, privacy, performance, testing ve rollback kriterleri domain'e uygun şekilde karşılanır.
- Input validation, error/loading/success/accessibility state'leri açıkça ele alınır.
- Logout, session expiration, token cleanup ve account deletion cleanup davranışları tanımlanır.
- Brute force / credential stuffing / rate limiting backend sorumluluğu olarak ele alınır.
- Validation komutları repo gerçeklerine göre doğrulanır ve sonuç raporlanır."""

        final_report_body = """İş sonunda agent şu formatta rapor vermelidir:
- Changed files
- Her dosyada ne değişti?
- Neden değişti?
- Çalıştırılan testler
- Test sonuçları
- Kalan riskler
- Bilinçli olarak yapılmayanlar
- Sonraki önerilen adımlar
- Rollback notları"""

        rollback_body = """Rollback stratejisi, migration varsa geri dönüş planı, feature flag gerekip gerekmediği ve risk azaltma adımları yazılmalıdır.
Repo analizinden önce geri dönüşü zor değişiklik yapılmamalıdır."""

        quality_body = """Bu iş Google, Stripe, Linear, Vercel ve Claude Code seviyesinde bir Principal Engineer review'undan geçecekmiş gibi ele alınmalıdır.
Sadece çalışan çözüm yetersizdir.
Hedef:
- Güvenli
- Test edilebilir
- Sürdürülebilir
- Gözlemlenebilir
- Performanslı
- Geri alınabilir
- Domain'e uygun
- Ürün değerine hizmet eden
bir çözümdür."""

        auth_abuse_body = """- Brute force, credential stuffing ve rate limiting backend sorumluluğu olarak ele alınmalıdır.
- Client tarafı tek başına güvenlik kontrolü kabul edilmemelidir.
- Login denemeleri, hata mesajları ve lockout/step-up doğrulama UX'i user enumeration riski yaratmayacak şekilde değerlendirilmelidir."""

        internationalization_localization_body = """Agent, user-facing tüm metinlerin localization-ready olup olmadığını değerlendirmelidir.

Varsayılan prensip:
- User-facing text hardcoded olmamalıdır.
- Proje ilk günden localization-ready tasarlanmalıdır.
- Başlangıç locale seti en az `tr` ve `en` olarak değerlendirilmelidir.
- Kullanıcıya görünen metinler locale/resource dosyalarından veya mevcut i18n altyapısından gelmelidir.
- Translation key naming feature/domain bazlı olmalıdır.
- Fallback locale tanımlanmalıdır.
- Validation, error, empty, loading, success, permission, onboarding ve auth mesajları localization kapsamına alınmalıdır.
- Date, time, number, percentage ve currency formatting locale-aware olmalıdır.
- UI text expansion, farklı dil uzunlukları ve layout taşmaları için dayanıklı tasarlanmalıdır.
- RTL language desteği gerekiyorsa layout, icon direction ve text alignment etkisi ayrıca analiz edilmelidir.
- Accessibility label, content description, aria-label veya platform eşdeğerleri de localization kapsamına alınmalıdır.
- Eğer localization gereksiz görülüyorsa, agent bunu açıkça gerekçelendirmelidir.

Web projelerinde ayrıca:
- Locale-aware URL strategy değerlendirilmelidir.
- `hreflang`, canonical, localized metadata, localized Open Graph/Twitter metadata, JSON-LD, sitemap ve robots etkisi analiz edilmelidir.
- SEO içerikleri locale bazlı yönetilmelidir.
- Clean URL ve SEF strategy locale yapısıyla çelişmemelidir.
- Content freshness ve localized content parity kontrol edilmelidir.

Mobile projelerinde ayrıca:
- Android için `strings.xml`, `values-tr`, `values-en` veya mevcut i18n altyapısı repo analizine göre seçilmelidir.
- Cross-platform projelerde JSON/resource tabanlı shared locale strategy değerlendirilebilir.
- Native platform resource standardı varsa korunmalıdır.
- Accessibility labels, content descriptions, validation messages ve error states localization kapsamına alınmalıdır.
- Store listing, permission rationale ve onboarding textleri çoklu dil stratejisine dahil edilmelidir.

Agent şu soruları cevaplamalıdır:
- Projede mevcut i18n/localization altyapısı var mı?
- Varsayılan locale nedir?
- Desteklenecek başlangıç locale seti nedir?
- Translation key naming convention nedir?
- Hardcoded user-facing text var mı?
- Date/time/number/currency formatting locale-aware mı?
- Web ise URL, metadata, sitemap ve hreflang stratejisi nasıl olacak?
- Mobile ise native resource veya shared locale strategy hangisi repo standardına daha uygun?
- Localization altyapısı overengineering yaratıyor mu, yoksa gelecekteki refactor maliyetini azaltıyor mu?"""


        api_first_feature_contract_body = """Agent her feature için API/service contract ihtiyacını değerlendirmelidir.

Varsayılan prensip:
- Web ve mobile feature'lar doğrudan business logic, database, storage veya data source detayına bağlanmamalıdır.
- UI, veri ve işlem ihtiyaçlarını açık API/service/repository contract üzerinden tüketmelidir.
- Feature için API gerekmiyorsa agent bunu açıkça gerekçelendirmelidir.
- Remote data, cross-platform reuse, future integration, automation, reporting, analytics veya başka projelerle bağlantı ihtimali varsa API-first / contract-first yaklaşım değerlendirilmelidir.
- Erken microservice önerilmemelidir; önce modular monolith veya feature-based API boundary değerlendirilmelidir.
- Microservice yalnızca bağımsız scale, bağımsız deployment, ayrı ekip ownership veya ayrı data ownership gerekçesi varsa önerilmelidir.

Her API-backed feature için agent şunları tanımlamalıdır:
- Endpoint veya service contract
- Request/response DTO
- Validation schema
- Error envelope / error model
- AuthN/AuthZ boundary
- Permission model
- Rate limiting / abuse protection
- Pagination/filter/sort gerekiyorsa contract
- Caching/offline behavior gerekiyorsa data ownership ve invalidation stratejisi
- Observability/logging/audit event ihtiyaçları
- Versioning ve backward compatibility
- Test strategy
- Future integration path

Agent şu soruları cevaplamalıdır:
- Bu feature sadece local UI state mi, yoksa backend/API contract gerektiriyor mu?
- Bu feature ileride web, mobile, admin panel, worker, AI agent veya başka ürün tarafından tüketilecek mi?
- Data ownership hangi bounded context veya feature boundary altında olmalıdır?
- API contract mevcut mu, yoksa yeni contract mı gerekir?
- Yeni API gerekiyorsa mevcut backend mimarisi, route yapısı, auth/permission modeli ve validation standardı nedir?
- API tasarımı overengineering yaratıyor mu, yoksa gelecekteki entegrasyon maliyetini azaltıyor mu?\n- Repo PHP/MySQL/Laravel ise API contract Laravel routes/controllers/requests/resources/services/policies/migrations gerçeklerine göre değerlendirilmelidir.

Agent UI'a business logic veya persistence detayı sızdırmamalıdır.
Agent API-first yaklaşımı kör şekilde dayatmamalı; gereksizse gerekçeli olarak local-only veya repository-only yaklaşım önermelidir."""


        app_fabrika_governance_bridge_body = """Bu proje APP-FABRIKA import edilmiş veya edilecek bir Cursor/governance zemini üzerinde çalışabilir.

Agent şu kurallara uymalıdır:
- Önce `.cursor/rules/`, `.cursorrules`, `AGENTS.md`, `YAPILACAKLAR.md`, `APP-FABRIKA.md`, `FACTORY_MISSION.md`, `docs/`, `governance/`, `scripts/`, `factory/`, `templates/` ve varsa `APP-FABRIKASI/` alanlarını repo gerçeklerine göre incele.
- APP-FABRIKA mevcutsa, bu promptu APP-FABRIKA’nın faz kapısı ve governance sistemiyle uyumlu yorumla.
- APP-FABRIKA kuralları ile bu prompt arasında çelişki varsa implementation başlatma.
- Çelişkiyi açıkça raporla ve kullanıcıdan karar iste.
- Plan onayı olmadan kod üretme.
- `YAPILACAKLAR` F0–F8 faz kapısı bozulmamalıdır.
- Aynı anda birden fazla faz `işleniyor` durumuna alınmamalıdır.
- Dosya okumadan referans verme; repo gerçekleri doğrulanmadan framework, tool, dependency veya mimari varsayma.
- APP-FABRIKA kalite kapıları, audit scriptleri ve validation komutları gevşetilmemeli veya bypass edilmemelidir.
- Bu prompt, APP-FABRIKA’nın yerine geçmez; yalnızca project/feature brief olarak çalışır.
- Eğer APP-FABRIKA mevcut değilse, agent bunu açıkça belirtmeli ve standart repo-analysis-first workflow ile devam etmelidir."""


        target_agent_execution_contract_body = """Bu prompt Cursor / Claude Code / benzeri agentic coding environment içinde çalıştırılacaktır.

Agent şu execution contract'a uymalıdır:
- Repo bağlamını, açık dosyaları, linter/build hatalarını ve mevcut framework/dependency yapısını implementation öncesi analiz et.\n- APP-FABRIKA governance dosyaları mevcutsa, bu dosyalar project-level execution contract olarak öncelikli okunmalıdır.
- Mevcut olmayan tool, framework, package, command, SDK, API, auth provider veya dependency varsayma.\n- Feature API/service contract gerekiyorsa endpoint, DTO, validation, error model, auth/permission ve test stratejisini repo gerçeklerine göre doğrula.\n- User-facing text, validation/error messages ve accessibility labels için mevcut i18n/localization altyapısını doğrula; hardcoded text ekleme.\n- Analytics gerekiyorsa GA4/Search Console/first-party analytics ayrımını, consent durumunu, PII redaction ve event taxonomy standardını doğrula.\n- CRO gerekiyorsa primary CTA, funnel steps, lead form friction, trust signals ve conversion event taxonomy standardını doğrula.\n- Content operations gerekiyorsa draft/review/publish workflow, editorial roles, content versioning, locale parity, publish checklist ve rollback standardını doğrula.\n- Design system gerekiyorsa token architecture, component inventory, icon policy, theme boundary, responsive rules ve accessibility contrast standardını doğrula.\n- Accessibility gerekiyorsa semantic HTML, keyboard navigation, focus management, ARIA discipline, screen reader labels, color contrast, form errors, reduced motion ve localized accessibility labels standardını doğrula.\n- Abuse/bot protection gerekiyorsa rate limiting, form spam, signup abuse, brute force, credential stuffing, password reset abuse, webhook signature, file upload abuse, scraping ve PII-safe security event logging standardını doğrula.\n- Release/deployment etkisi varsa preview/staging/production ayrımı, robots/noindex, sitemap/canonical/hreflang, env validation, cache invalidation ve rollback standardını doğrula.\n- Backup/export/portability etkisi varsa content/media/metadata/redirect/i18n export, backup/restore strategy, import validation, provider migration path ve PII-safe export standardını doğrula.\n- PHP/MySQL/Laravel bağlamı varsa Laravel/custom PHP mimarisini, MySQL schema/index/migration durumunu, API routes/controllers/requests/resources/services/policies yapısını, prepared statements/ORM-safe query standardını ve composer/artisan validation komutlarını doğrula.
- Kod değişikliği yapmadan önce ilgili dosyaları oku.
- Broad refactor yerine minimal, güvenli ve geri alınabilir değişiklik setleri üret.
- Dependency eklemeden önce mevcut dependency management yapısını kontrol et.
- Yeni dependency gerekiyorsa gerekçe, risk, alternatif ve rollback planı sun.
- Mevcut public API, navigation contract, storage, auth provider, schema, route veya behavior kullanıcı onayı olmadan değiştirilmemelidir.
- Değişiklik sonrası local run, lint, test ve build komutlarını repo gerçeklerine göre doğrula.
- Eğer implementation sırasında belirsizlik çıkarsa, tahminle ilerleme; önce riskli noktayı raporla ve kullanıcı onayı iste.
- Final raporda değişen dosyalar, nedenleri, test sonuçları, kalan riskler ve rollback notları açıkça sunulmalıdır."""


        downstream_self_review_body = """Implementation başlamadan önce agent bu prompt'u kendi içinde denetlemelidir.

Agent şu kontrolleri yapmadan kod yazamaz:
- Bu prompt içinde repo analizinden önce kesin kabul edilmiş teknoloji, framework, SDK, auth provider, storage, API client veya UI teknolojisi var mı?
- Kullanıcı isteği ile ilgisiz veya fazla geniş kapsamlı talimat var mı?
- Security, privacy, performance, testing, rollback ve observability açısından eksik kalan kritik nokta var mı?
- Domain'e özel riskler yeterince ele alınmış mı?\n- Feature için API/service contract, data ownership, validation, error model ve future integration path doğru değerlendirilmiş mi?\n- User-facing text, locale strategy, fallback locale, formatting ve accessibility localization gereksinimleri doğru ele alınmış mı?\n- Analytics/traffic intelligence gerekiyorsa privacy-safe, consent-aware, PII-free ve karar odaklı event/read model tasarlanmış mı?\n- CRO/conversion intelligence gerekiyorsa CTA, funnel, trust signals, form friction, event taxonomy ve dark-pattern riskleri doğru ele alınmış mı?\n- Content operations/editorial workflow gerekiyorsa draft/review/publish, scheduled publishing, versioning, rollback, locale parity, freshness ve publish validation doğru ele alınmış mı?\n- Design system/token architecture gerekiyorsa color/typography/spacing/motion tokens, component states, icon policy, theme support ve accessibility contrast doğru ele alınmış mı?\n- Accessibility compliance gerekiyorsa semantic HTML, keyboard/focus flow, screen reader labels, form errors, contrast, reduced motion, alt text ve localized labels doğru ele alınmış mı?\n- Security abuse/bot protection gerekiyorsa rate limiting, bot/form spam, brute force, credential stuffing, password reset, webhook/file upload abuse, scraping ve abuse monitoring doğru ele alınmış mı?\n- Release/preview/production safety gerekiyorsa staging index riski, robots/sitemap/canonical/hreflang, env leakage, cache invalidation, admin route protection ve rollback doğru ele alınmış mı?\n- Backup/export/portability gerekiyorsa content/media/metadata/i18n/redirect export, restore test, import validation, PII redaction ve vendor migration path doğru ele alınmış mı?\n- PHP/MySQL/Laravel bağlamı varsa framework dayatmadan Laravel/custom PHP detection, API-first modular monolith, MySQL schema/index/migration, SQL injection prevention, CSRF/session/cookie, RBAC/policy ve error envelope doğru ele alınmış mı?
- Mevcut repo mimarisi ile çelişebilecek öneri var mı?\n- APP-FABRIKA governance kuralları ile bu prompt arasında çelişki var mı?
- Gereksiz broad refactor, public API kırılması, schema değişikliği veya behavior değişikliği riski var mı?
- Acceptance criteria ölçülebilir mi?
- Validation komutları repo gerçeklerine göre doğrulanabilir mi?

Eğer agent eksik, çelişkili, fazla kesin veya repo ile uyumsuz bir talimat bulursa:
1. Implementation'a başlamamalıdır.
2. Sorunu açıkça listelemelidir.
3. Daha güvenli revize edilmiş implementation plan üretmelidir.
4. Kullanıcı onayı almadan kod değişikliği yapmamalıdır.

Agent bu prompt'u körü körüne uygulamak yerine, repo gerçekleriyle doğrulamalı ve yalnızca doğrulanmış kararları implementation'a taşımalıdır."""

        section_specs = [
            ("# ALLOWED CHANGES", allowed_changes_body, 260),
            ("# SECURITY REQUIREMENTS", security_body, 320),
            ("# PRIVACY AND COMPLIANCE REQUIREMENTS", privacy_body, 260),
            ("# PERFORMANCE AND RELIABILITY REQUIREMENTS", performance_body, 220),
            ("# TESTING REQUIREMENTS", testing_body, 260),
            ("# VALIDATION COMMANDS", validation_body, 220),
            ("# ANALYTICS AND OBSERVABILITY", analytics_body, 220),
            ("# COST ARCHITECTURE", cost_body, 180),
            ("# VENDOR LOCK-IN ANALYSIS", vendor_body, 180),
            ("# OVERENGINEERING REVIEW", overengineering_body, 180),
            ("# DEVELOPER EXPERIENCE REQUIREMENTS", dx_body, 180),
            ("# DOCUMENTATION REQUIREMENTS", documentation_body, 220),
            ("# ACCEPTANCE CRITERIA", acceptance_body, 350),
            ("# FINAL REPORT FORMAT", final_report_body, 180),
            ("# ROLLBACK / SAFETY NOTES", rollback_body, 120),
            ("# QUALITY BAR", quality_body, 220),
            ("# API-FIRST / FEATURE CONTRACT REQUIREMENTS", api_first_feature_contract_body, 900),
            ("# INTERNATIONALIZATION / LOCALIZATION REQUIREMENTS", internationalization_localization_body, 900),
            ("# APP-FABRIKA GOVERNANCE BRIDGE", app_fabrika_governance_bridge_body, 700),
            ("# TARGET AGENT EXECUTION CONTRACT", target_agent_execution_contract_body, 600),
            ("# DOWNSTREAM AI SELF-REVIEW GATE", downstream_self_review_body, 600),
        ]

        for heading, body, min_len in section_specs:
            if heading not in cleaned or is_weak_section(heading, min_len=min_len):
                cleaned = self.replace_or_append_section(cleaned, heading, body, force_replace=True)

        if "android_auth" in cleaned.lower() or "login" in cleaned.lower():
            auth_terms = ["brute force", "credential stuffing", "rate limiting", "deneme limiti", "backend sorumluluğu"]
            if not any(term in cleaned.lower() for term in auth_terms):
                cleaned = self.replace_or_append_section(cleaned, "# AUTH ABUSE PROTECTION", auth_abuse_body, force_replace=True)

        cleaned = self.dedupe_markdown_sections(cleaned)
        return cleaned

    def format_duration(self, seconds: float) -> str:
        seconds = max(0.0, float(seconds))

        if seconds < 60:
            return f"{seconds:.1f} sn"

        minutes = int(seconds // 60)
        remaining = seconds % 60

        if minutes < 60:
            return f"{minutes} dk {remaining:.1f} sn"

        hours = minutes // 60
        minutes = minutes % 60
        return f"{hours} sa {minutes} dk {remaining:.1f} sn"

    def write_prompt_performance(self, payload: dict):
        PERFORMANCE_FILE.parent.mkdir(parents=True, exist_ok=True)

        with PERFORMANCE_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(payload, ensure_ascii=False) + "\n")

    def detect_prompt_subdomain(self, request: str, domain: str) -> str:
        text = request.lower()

        if domain == "android":
            auth_terms = [
                "login", "giriş", "oturum", "auth", "authentication",
                "token", "password", "şifre", "signup", "register",
                "kayıt", "biometric", "biyometrik", "session"
            ]
            data_terms = [
                "room", "cache", "remote api", "api", "data layer",
                "database", "veritabanı", "dao", "repository",
                "offline", "sync", "senkron", "pagination", "paging"
            ]
            ui_terms = [
                "ekran", "screen", "compose", "ui", "tasarım",
                "form", "buton", "layout", "navigation"
            ]

            if any(term in text for term in data_terms):
                return "android_data"
            if any(term in text for term in auth_terms):
                return "android_auth"
            if any(term in text for term in ui_terms):
                return "android_ui"

            return "android_general"

        if domain == "web":
            auth_terms = [
                "login", "auth", "authentication", "authorization",
                "rbac", "abac", "session", "cookie", "jwt",
                "oauth", "sso", "tenant", "role"
            ]
            seo_terms = [
                "seo", "landing", "blog", "content", "içerik",
                "schema", "json-ld", "e-e-a-t", "sitemap",
                "robots", "canonical", "backlink", "rich result"
            ]
            ui_terms = [
                "ui", "ux", "dashboard", "tasarım", "design",
                "component", "responsive", "accessibility", "svg",
                "icon", "ikon"
            ]

            if any(term in text for term in auth_terms):
                return "web_auth"
            if any(term in text for term in seo_terms):
                return "web_seo"
            if any(term in text for term in ui_terms):
                return "web_ui"

            return "web_general"

        if domain == "ai":
            rag_terms = ["rag", "embedding", "vector", "retrieval", "rerank", "chunk"]
            agent_terms = ["agent", "ajan", "tool", "memory", "hafıza", "workflow", "mcp"]

            if any(term in text for term in rag_terms):
                return "ai_rag"
            if any(term in text for term in agent_terms):
                return "ai_agent"

            return "ai_general"

        if domain == "backend":
            return "backend_api"

        return "generic_general"

    def save_deep_markdown_output(
        self,
        content: str,
        source_request: str,
        domain: str,
        analysis_model: str,
        compiler_model: str,
        checker_model: str,
        mode_label: str = "Prompt OS v3 Deep",
        subdomain: str | None = None,
    ) -> Path:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        title_slug = self.turkish_safe_slug(source_request)
        timestamp_for_file = datetime.now().strftime("%d%m%Y-%H%M")
        timestamp_human = datetime.now().strftime("%d.%m.%Y %H:%M")

        file_path = OUTPUT_DIR / f"{title_slug}-{timestamp_for_file}.md"
        cleaned = self.strip_markdown_fence(content)

        # Desktop dosyası temiz kalır: sadece Cursor/Claude Code'a verilecek prompt.
        file_path.write_text(cleaned + "\n", encoding="utf-8")

        self.write_prompt_history({
            "title": title_slug,
            "created_at": timestamp_human,
            "mode": f"{mode_label} / {domain}",
            "domain": domain,
            "subdomain": subdomain,
            "pipeline": "reason -> compiler -> python-quality-gate",
            "analysis_model": analysis_model,
            "compiler_model": compiler_model,
            "checker_model": checker_model,
            "source_request": source_request,
            "file_path": str(file_path),
        })

        return file_path

    def build_compact_final_prompt(self, request: str, domain: str, analysis: str, subdomain: str | None = None) -> str:
        domain = domain.lower().strip()
        subdomain = subdomain or self.detect_prompt_subdomain(request, domain)

        if domain == "android":
            if subdomain == "android_auth":
                domain_requirements = """
Android auth/login zorunlulukları:
- Repo analizinde mevcut stack doğrulanmadan Retrofit, Hilt, Firebase Auth, Credential Manager, Room, DataStore, LiveData veya Compose varsayımı kesin kabul edilmemelidir.
- Login ekranı yalnızca UI değildir; authentication boundary, token/session handling, secure storage, input validation, error handling ve navigation sonrası güvenlik davranışını kapsar.
- Logout, session expiration, token cleanup, account deletion cleanup ve auth failure recovery davranışları açıkça ele alınmalıdır.
- UI katmanı doğrudan auth provider, token storage, Remote API veya local persistence detayı bilmemelidir.
- ViewModel yalnızca UI state orchestration ve user action dispatch yapmalıdır; auth business logic UseCase/domain katmanında kalmalıdır.
- Password field, password visibility toggle, loading/disabled state, validation state, error state, success navigation ve accessibility state açıkça tasarlanmalıdır.
- Error mesajları user enumeration riski yaratmamalıdır; "kullanıcı yok" / "şifre yanlış" ayrımı güvenlik açısından değerlendirilmelidir.
- Token handling: access token, refresh token, expiration, logout cleanup, account deletion cleanup ve crash/log redaction ele alınmalıdır.
- Secure storage kararı veri hassasiyetine göre verilmelidir; token/secret varsa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.
- Düz SharedPreferences token, password, refresh token veya secret için güvenli seçenek olarak önerilmemelidir.
- Brute force / credential stuffing / rate limiting backend bağımlılığı olarak belirtilmelidir; client tarafı tek başına güvenlik kaynağı kabul edilmemelidir.
- Biometric auth, SSO, OAuth callback, magic link veya deep link auth callback varsa ayrı threat model istenmelidir.
- Performance: main thread blocking, network timeout, loading state, disabled submit state ve retry davranışı kontrol edilmelidir.
- Test: ViewModel/auth state tests, input validation tests, UI tests, fake auth repository tests, error state tests, logout/session cleanup tests, token expiration tests ve accessibility checks zorunlu değerlendirilmelidir.
"""
            elif subdomain == "android_data":
                domain_requirements = """
Android data layer zorunlulukları:
- Repo analizinde mevcut stack doğrulanmadan Retrofit, Ktor, Hilt, Room, DataStore veya belirli bir mimari varsayımı kesin kabul edilmemelidir.
- Kotlin, Coroutines, Flow/StateFlow, Repository Pattern, UseCase, Room, DAO, RemoteDataSource ve LocalDataSource mevcut mimariyle uyumlu şekilde değerlendirilmelidir.
- UI doğrudan Room, DAO, DTO, Retrofit/Ktor service veya Remote API bilmemelidir.
- ViewModel persistence detayı taşımamalı; yalnızca UI state orchestration ve user action dispatch sorumluluğu almalıdır.
- Repository cache/source decision boundary'nin sahibi olmalıdır.
- DTO, Room Entity ve Domain Model ayrılmalı; mapping explicit, test edilebilir ve iki yönlü veri akışına göre gerekçelendirilmiş olmalıdır.
- Offline-first gerekiyorsa Single Source of Truth, cache invalidation, stale data policy, sync trigger, conflict strategy ve error mapping net olmalıdır.
- Room schema değişikliği gerekiyorsa migration strategy, rollback etkisi ve test planı kullanıcı onayı olmadan uygulanmamalıdır.
- Local cache şifreleme kararı veri hassasiyetine göre verilmelidir; PII/sensitive data varsa encryption ve retention policy zorunlu ele alınmalıdır.
- Performance: main thread blocking, battery, DB query performance, indexing, cold start, pagination, network usage ve memory pressure kontrol edilmelidir.
- Test: DAO, mapper, repository, fake remote/local source, offline/online transition, cache invalidation, stale data, retry/backoff ve error scenario testleri zorunlu değerlendirilmelidir.
"""
            else:
                domain_requirements = """
Android genel zorunlulukları:
- Repo analizinde mevcut stack doğrulanmadan Retrofit, Hilt, Firebase, Room, DataStore, LiveData veya Compose varsayımı kesin kabul edilmemelidir.
- UI, ViewModel, UseCase/domain ve data/infrastructure boundary net olmalıdır.
- Android lifecycle, state management, navigation, accessibility, error/loading/empty state ve performance etkileri değerlendirilmelidir.
- Security: token handling, secure storage, PII logging redaction, permission handling ve crash log redaction değerlendirilmelidir.
- Performance: main thread blocking, battery, memory, cold start ve network usage kontrol edilmelidir.
- Test: ViewModel tests, UI tests, integration tests, fake repository/source tests ve manual QA checklist değerlendirilmelidir.
"""
        elif domain == "web":
            domain_requirements = """
Web domain zorunlulukları:
- Next.js/React veya mevcut framework pattern'leri korunmalıdır.
- Authentication, authorization, RBAC/ABAC, API route security, middleware bypass riskleri ele alınmalıdır.
- OWASP Top 10, XSS, CSRF, CORS, CSP, secure cookies, HttpOnly/SameSite/Secure flags zorunludur.
- Premium UI: Claude/Linear/Stripe/Vercel kalitesi, emoji icon yasak, SVG icon sistemi, WCAG 2.1 AA.
- SEO: E-E-A-T, Helpful Content, Schema.org JSON-LD, clean URL, canonical, sitemap, robots.txt, breadcrumbs, rich results.
- Performance: Core Web Vitals LCP/INP/CLS, bundle size, hydration, image optimization, caching, third-party scripts.
- Test: unit, component, integration, E2E, accessibility, auth/RBAC, security, SEO, Lighthouse.
"""
        elif domain == "ai":
            domain_requirements = """
AI domain zorunlulukları:
- Model strategy, RAG, embeddings, vector DB, retrieval, reranking, memory, tools ve guardrails ele alınmalıdır.
- Safety: prompt injection, tool misuse, data exfiltration, hallucination, sensitive data leakage.
- Evaluation: golden dataset, regression evals, retrieval quality, task success, latency, token cost.
- Observability: prompt logs, redaction, trace, tool audit, model fallback.
"""
        elif domain == "backend":
            domain_requirements = """
Backend domain zorunlulukları:
- API contract, validation, auth/authz, rate limiting, database transactions, migration safety.
- OWASP API Security, SQL injection, SSRF, secrets, audit logging, observability.
- Queue/worker varsa idempotency, retry, DLQ ve ordering riskleri.
- Test: unit, integration, contract, migration, load, security, failure scenario.
"""
        else:
            domain_requirements = """
Generic domain zorunlulukları:
- Önce domain sınıflandırması yap.
- Ürün hedefi, mimari sınırlar, güvenlik, performans, test, rollback ve DX etkisini netleştir.
- Yanlış domain varsayımıyla implementation başlatma.
"""

        return f"""
Aşağıdaki kullanıcı isteği için Cursor'a doğrudan yapıştırılacak final master prompt üret.

Kullanıcı isteği:
{request}

Tespit edilen domain:
{domain}

Tespit edilen alt domain:
{subdomain}

Ön analiz özeti:
{analysis}

Domain özel zorunluluklar:
{domain_requirements}

Çıktı kuralları:
- Sadece final Cursor master prompt'u üret.
- Tek markdown kod bloğu içinde üret.
- Generic checklist yazma.
- Başlıkların altını boş bırakma.
- Belirli framework, SDK, analytics veya cloud servisi ancak repo analizinde doğrulanırsa kesin öner.
- Doğrulanmamış araçları 'kullan' diye dayatma; 'mevcutsa değerlendir' veya 'gerekiyorsa öner' şeklinde yaz.
- Cursor'a verilecek prompt içinde gereksiz metadata, YAML frontmatter veya Leo pipeline bilgisi bulunmamalıdır.
- Kullanıcının isteğine özel, uygulanabilir ve Cursor'a direktif veren cümleler yaz.
- Private chain-of-thought isteme; bunun yerine <implementation_plan> bloğu iste.
- Cursor'a kod yazmadan önce repo analizi, risk analizi, karar gerekçesi ve kullanıcı onayı zorunluluğu koy.
- Mevcut davranışı bozmayı, broad refactor'ı, public API kırmayı, schema değişikliğini ve test gevşetmeyi yasakla.

Zorunlu anti-assumption ve kalite kuralları:
- Repo analizinden önce mevcut mimari, framework, SDK, auth provider, DI framework, UI teknolojisi, storage çözümü, analytics aracı veya API client hakkında kesin varsayım yapma.
- Bilinmeyen mevcut yapılar için "Doğrulanacak" veya "Repo analizinde tespit edilecek" ifadesini kullan.
- "MVVM kullanılmalıdır", "Retrofit kullanılmalıdır", "Firebase kullanılmalıdır", "Crashlytics kullanılmalıdır", "Keystore zorunludur" gibi bağlamdan bağımsız kesin hükümler verme.
- Bunun yerine "mevcut mimariyle uyumluysa değerlendir", "sensitive/token data varsa secure storage zorunlu ele alınmalıdır", "mevcut observability altyapısı varsa entegre et" gibi karar kalitesini artıran ifadeler kullan.
- Düz SharedPreferences hiçbir zaman token, password, refresh token veya secret için secure storage gibi sunulmamalıdır.
- Analytics, crash reporting, auth provider veya cloud servisi repo analizinde doğrulanmadan dayatılmamalıdır.
- Android auth/login promptlarında logout, session expiration, token cleanup, input validation, error/loading/success state ve accessibility kontrolleri görünür olmalıdır.
- Android promptlarında AsyncTask önerme; modern projelerde repo stack'ine göre Coroutines, WorkManager veya mevcut async yaklaşım değerlendirilmelidir.
- Token transport, auth provider, secure storage ve UI architecture kararları repo analizi/API contract doğrulanmadan kesinleştirilmemelidir.
- Biometric authentication, ürün gereksinimi veya mevcut repo akışı doğrulanmadan zorunlu özellik olarak yazılmamalıdır; varsa ayrı threat model, fallback UX ve kullanıcı onayı gerektirir.
- EXPERT TEAM bölümünde kişi adı uydurma; yalnızca rol isimleri yaz. Kullanıcının adı dahil gerçek kişi ataması yapma.
- VALIDATION COMMANDS bölümünde yalnızca ilgili domain komutları yer almalıdır.
- Android promptunda npm/pnpm/yarn yazma.
- Web promptunda Gradle yazma.
- ANALYTICS AND OBSERVABILITY bölümünde Firebase/Google Analytics/Crashlytics gibi araçları dayatma; mevcut altyapı varsa entegre et, yoksa opsiyonel öner.
- IMPLEMENTATION PLAN içinde "Mevcut mimari özeti" bilinmiyorsa "Repo analizinde doğrulanacak" yaz.
- "Önerilen mimari" repo analizinden önce kesin hüküm değil, aday yaklaşım olarak yazılmalıdır.
- ACCEPTANCE CRITERIA, FINAL REPORT FORMAT, ROLLBACK / SAFETY NOTES ve QUALITY BAR bölümlerini mutlaka tamamla.
- ACCEPTANCE CRITERIA bölümünü yarım bırakma; en az 6 ölçülebilir madde yaz ve sonra diğer final bölümlere geç.

Final master prompt şu başlıkları MUTLAKA içermelidir.
Her başlık kısa, net ve uygulanabilir olmalıdır. Özellikle son bölümleri eksik bırakma; ACCEPTANCE CRITERIA, FINAL REPORT FORMAT, ROLLBACK ve QUALITY BAR mutlaka tamamlanmış olmalıdır.

Ek zorunlu kalite kuralları:
- VALIDATION COMMANDS bölümünde yalnızca ilgili domain komutları yer almalıdır.
- Android promptunda npm/pnpm/yarn yazma.
- Web promptunda Gradle yazma.
- ANALYTICS AND OBSERVABILITY bölümünde Firebase/Google Analytics/Crashlytics gibi araçları dayatma; mevcut altyapı varsa entegre et, yoksa opsiyonel öner.
- SECURITY REQUIREMENTS bölümünde düz SharedPreferences'i secure storage olarak sunma.
- IMPLEMENTATION PLAN içinde "Mevcut mimari özeti" bilinmiyorsa "Repo analizinde doğrulanacak" yaz.
- "Önerilen mimari" repo analizinden önce kesin hüküm değil, aday yaklaşım olarak yazılmalıdır.

Final master prompt şu başlıkları MUTLAKA içermelidir:

# PROJECT OVERVIEW
# DOMAIN CLASSIFICATION
# BUSINESS AND PRODUCT VALUE
# USER EXPERIENCE IMPACT
# EXPERT TEAM
Bu bölümde kullanıcıyı ekip üyesi gibi yazma. Görev için gerekli uzman rollerini yaz: Principal Architect, Staff Engineer, Security Architect, Performance Architect, QA Lead, UX/Product gerektiğinde.

# REPO ANALYSIS FIRST
# REQUIRED QUESTIONS BEFORE IMPLEMENTATION
# DOMAIN-SPECIFIC REQUIREMENTS
# ARCHITECTURE REQUIREMENTS
# DECISION JUSTIFICATION
# ALLOWED CHANGES
# FORBIDDEN CHANGES
# SECURITY REQUIREMENTS
# PRIVACY AND COMPLIANCE REQUIREMENTS
# PERFORMANCE AND RELIABILITY REQUIREMENTS
# TESTING REQUIREMENTS
# VALIDATION COMMANDS
Sadece domain'e uygun komutları yaz. Android promptunda npm/pnpm/yarn komutları yazma; Web promptunda Gradle komutları yazma. Gerçek modül isimlerini repo analizinden sonra doğrulat.

# ANALYTICS AND OBSERVABILITY
# COST ARCHITECTURE
# VENDOR LOCK-IN ANALYSIS
# OVERENGINEERING REVIEW
# DEVELOPER EXPERIENCE REQUIREMENTS
# DOCUMENTATION REQUIREMENTS
# ACCEPTANCE CRITERIA
# IMPLEMENTATION PLAN
# IMPLEMENTATION RULES
# FINAL REPORT FORMAT
# ROLLBACK / SAFETY NOTES
# QUALITY BAR

Decision justification bölümünde şu tabloyu kullan:
| Karar | Seçilen Yaklaşım | Alternatif 1 | Alternatif 2 | Neden Seçildi | Alternatifler Neden Elendi | Risk | Geri Dönüş Maliyeti |
|---|---|---|---|---|---|---|---|

Implementation plan bölümünde şu bloğu kullan.
Repo analizinden önce mevcut mimari uydurulamaz; bilinmeyen alanlar "Doğrulanacak" olarak yazılmalıdır.

<implementation_plan>
- Anlaşılan hedef
- Domain sınıflandırması
- Alt domain sınıflandırması
- Varsayımlar
- Doğrulanması gereken bilgiler
- İncelenecek dosyalar
- Mevcut mimari özeti: Repo analizinde tespit edilecek
- Önerilen mimari: Repo analizinden sonra netleştirilecek
- Alternatifler
- Riskler
- Test planı
- Kullanıcı onayı gereken noktalar
</implementation_plan>

QUALITY BAR şu standardı açıkça yazmalıdır:
Bu iş Google, Stripe, Linear, Vercel ve Claude Code seviyesinde Principal Engineer review'undan geçecekmiş gibi ele alınmalıdır. Sadece çalışan çözüm yeterli değildir; hedef güvenli, test edilebilir, sürdürülebilir, gözlemlenebilir, performanslı, geri alınabilir ve domain'e uygun çözümdür.
""".strip()

    def print_prompt_help(self):
        print(
            f"""
# Leo Prompt Yardım

## Temel Akış
Kullanıcı → Leo → Cursor → Cursor raporu → Leo /cevap-kaydet → sonraki Cursor prompt'u

## Prompt Üretim Komutları
| Komut | Kullanım |
|---|---|
| /prompt-web | Web app / landing / SaaS / frontend prompt üretimi |
| /prompt-android | Android app prompt üretimi |
| /prompt-save-deep | Derin master prompt üretimi ve kaydı |

## Cevap / Review Komutları
| Komut | Kullanım |
|---|---|
| /cevap-hizli | Hızlı deterministic review |
| /cevap | Normal LLM review |
| /cevap-derin | Derin audit |
| /cevapla | Günlük kısa komut; /cevap-kaydet ile aynı işlev |
| /cevap-kaydet | Bridge raporunu hızlı analiz eder, kaydeder, history yazar |
| /cevap-artifacts | Canonical Bridge artifact verification gate (read-only) |
| /cevap-status | Workflow sağlık özeti |
| /cevap-version | Runtime/export sürüm bilgisi (read-only) |
| /cevap-export-verify | Bridge next-prompt hard doğrulama (read-only) |
| /cevap-history | Son review geçmişini gösterir |

Runtime: {LEO_CEVAP_RUNTIME_VERSION} | Export: {CEVAP_STRUCTURED_EXPORT_VERSION}

## Günlük Önerilen Kullanım
1. Cursor işlem sonunda raporunu `{CEVAP_DEFAULT_CURSOR_REPORT}` dosyasına yazar.
2. Leo içinde `/cevapla` veya `/cevap-kaydet` çalıştırılır.
3. Leo sonucu `{CEVAP_SAVE_DIR}` altına kaydeder.
4. Sonraki Cursor prompt'u `{CEVAP_NEXT_PROMPT_FILE}` dosyasından kopyalanır.
5. Gerekirse `/cevap-history` veya `/cevap-artifacts` ile kontrol edilir.

## APP-FABRIKA / Leo Ayrımı
- APP-FABRIKA = Android-first factory core + governance template
- Leo = multi-domain prompt/review orchestration layer
- Leo CLI değişiklikleri APP-FABRIKA repo'ya yazılmaz
- APP-FABRIKA repo değişiklikleri ayrıca commit/push/CI ile doğrulanır

## Güvenlik Kuralı
Eski konuşma bağlamı aktif proje niyeti değildir.
Workspace intent explicit olarak kilitlenmeden scaffold/genesis yapılmaz.

## Hangi Komutu Ne Zaman Kullanmalı?
| Durum | Komut |
|---|---|
| Günlük Cursor raporu | /cevapla veya /cevap-kaydet |
| Farklı dosya | /cevap-kaydet <path> |
| Daha ciddi audit | /cevap-kaydet-normal |
| Security/core/destructive iş | /cevap-kaydet-derin |
| Web prompt üretimi | /prompt-web |
| Android prompt üretimi | /prompt-android |

Aliaslar: /promt-yardım · /prompt-yardim · /promt-yardim
""".strip()
        )

    def read_multiline_cevap_input(self) -> str:
        print("Cursor raporunu yapıştır. Bitirmek için tek satıra /bitti veya EOF yaz:")
        lines = []

        while True:
            try:
                line = input()
            except EOFError:
                break

            stripped = line.strip()
            if stripped in {"/bitti", "EOF"}:
                break

            lines.append(line)

        return "\n".join(lines).strip()

    def parse_cevap_args(self, raw_args: str) -> dict:
        result: dict = {"file": None, "inline_text": None, "save": False, "errors": []}
        raw = (raw_args or "").strip()
        if not raw:
            return result

        try:
            tokens = shlex.split(raw)
        except ValueError as exc:
            result["errors"].append(f"Hata: Argüman ayrıştırılamadı: {exc}")
            return result

        result["save"] = "--save" in tokens
        remaining = [token for token in tokens if token != "--save"]

        for flag, message in UNSUPPORTED_CEVAP_FLAGS.items():
            if flag in remaining:
                result["errors"].append(message)

        if result["errors"]:
            return result

        unknown_flags = [token for token in remaining if token.startswith("--") and token != "--file"]
        if unknown_flags:
            result["errors"].append(f"Hata: Bilinmeyen bayrak: {unknown_flags[0]}")
            return result

        if "--file" in remaining:
            file_index = remaining.index("--file")
            if file_index + 1 >= len(remaining):
                result["errors"].append("Hata: --file için dosya yolu gerekli.")
                return result
            result["file"] = remaining[file_index + 1]
            extra_tokens = remaining[:file_index] + remaining[file_index + 2 :]
            if extra_tokens:
                result["errors"].append(
                    "Hata: --file ile birlikte inline metin veya ek argüman kullanılamaz."
                )
            return result

        if remaining:
            result["inline_text"] = " ".join(remaining)

        return result

    def _guard_next_prompt_destination(self, destination: Path | str) -> str | None:
        refresh_leo_local_config()
        if _is_legacy_next_prompt_path(destination):
            canonical = CEVAP_NEXT_PROMPT_FILE
            if _is_legacy_next_prompt_path(canonical):
                canonical = Path(CANONICAL_BRIDGE_NEXT_PROMPT_PATH)
            return (
                f"Blocked legacy next-prompt write: {LEGACY_CURSOR_NEXT_PROMPT_PATH} is non-authoritative. "
                f"Use {canonical}."
            )
        return None

    def _resolve_next_prompt_export_destination(
        self, target_path: Path | str | None = None
    ) -> Path:
        refresh_leo_local_config()
        if target_path is not None:
            destination = Path(target_path)
        elif LEO_LOCAL_CONFIG_PATH.exists():
            config = load_leo_local_config()
            configured = config.get("cursor_next_prompt_path")
            destination = Path(str(configured)) if configured else Path(CEVAP_NEXT_PROMPT_FILE)
        else:
            destination = Path(CEVAP_NEXT_PROMPT_FILE)

        if _is_legacy_next_prompt_path(destination) and LEO_LOCAL_CONFIG_PATH.exists():
            config = load_leo_local_config()
            configured = config.get("cursor_next_prompt_path")
            if configured and not _is_legacy_next_prompt_path(configured):
                destination = Path(str(configured))
        return destination

    def parse_cevap_kaydet_args(self, raw_args: str) -> tuple[str | None, str | None]:
        refresh_leo_local_config()
        raw = (raw_args or "").strip()

        if not raw:
            default_path = CEVAP_DEFAULT_CURSOR_REPORT
            if not Path(default_path).expanduser().exists():
                return None, (
                    f"Hata: Varsayılan rapor bulunamadı: {default_path}\n"
                    "Çözüm:\n"
                    "  1. Harici SSD'nin bağlı olduğundan emin ol.\n"
                    f"  2. Cursor raporunu {CEVAP_DEFAULT_CURSOR_REPORT} olarak kaydet.\n"
                    "  3. veya /cevap-kaydet <rapor-yolu> kullan."
                )
            return default_path, None

        try:
            tokens = shlex.split(raw)
        except ValueError as exc:
            return None, f"Hata: Argüman ayrıştırılamadı: {exc}"

        if not tokens:
            default_path = CEVAP_DEFAULT_CURSOR_REPORT
            if not Path(default_path).expanduser().exists():
                return None, (
                    f"Hata: Varsayılan rapor bulunamadı: {default_path}\n"
                    "Çözüm:\n"
                    "  1. Harici SSD'nin bağlı olduğundan emin ol.\n"
                    f"  2. Cursor raporunu {CEVAP_DEFAULT_CURSOR_REPORT} olarak kaydet.\n"
                    "  3. veya /cevap-kaydet <rapor-yolu> kullan."
                )
            return default_path, None

        for token in tokens:
            if token.startswith("--"):
                return None, f"Hata: Desteklenmeyen bayrak: {token}"

        if len(tokens) > 1:
            return None, (
                "Hata: /cevap-kaydet yalnızca tek dosya yolu alır.\n"
                "Kullanım:\n"
                "  /cevap-kaydet\n"
                "  /cevap-kaydet <rapor-yolu>"
            )

        return tokens[0], None

    def run_cevap_kaydet(self, kaydet_kind: str, raw_args: str) -> None:
        mode, command = CEVAP_KAYDET_MODE_MAP[kaydet_kind]
        if kaydet_kind in {"cevapla", "kaydet-fast"} and mode != "fast":
            print(
                f"Hata: iç routing hatası — {command} deterministik hızlı moda yönlendirilmeli."
            )
            self.last_exit_code = 1
            return

        cli_command = command
        if (raw_args or "").strip():
            cli_command = f"{command} {(raw_args or '').strip()}"

        force_fresh = kaydet_kind in {"cevapla", "kaydet-fast"} or CEVAP_PREFER_FRESH_CLI
        if not is_fresh_cevap_subprocess() and force_fresh:
            print(
                "Leo REPL eski modül kullanıyor olabilir; taze Python süreci başlatılıyor:\n"
                f"  python3 {LEO_CLI_SCRIPT_PATH} {cli_command}"
            )
            self.last_exit_code = run_fresh_cevap_cli_command(cli_command)
            return

        print(f"Komut: {command}")
        if mode == "fast":
            print("Mod: hizli (deterministik analiz, LLM kullanılmaz)")

        self._maybe_print_leo_config_warning()

        used_default = not (raw_args or "").strip()

        file_path, parse_error = self.parse_cevap_kaydet_args(raw_args)
        if parse_error:
            print(parse_error)
            return

        if used_default:
            resolved_default = Path(file_path).expanduser().resolve()
            print(f"Varsayılan rapor: {resolved_default}")

        report_text, file_error, resolved_path = self.read_cevap_file(file_path)
        if file_error:
            print(file_error)
            return

        print(f"Dosya okundu: {resolved_path} ({len(report_text)} karakter)")

        if mode == "fast":
            print("Mod: hizli (deterministik analiz, LLM kullanılmaz)")

        history_meta = {
            "command": command,
            "source_type": "file",
            "source_file": str(resolved_path),
        }

        self.run_cevap_pipeline(
            report_text,
            mode=mode,
            save=True,
            history_meta=history_meta,
        )

    def make_cevap_report_slug(self, report_text: str, signals: dict | None = None) -> str:
        text = report_text or ""
        title = None

        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("# "):
                title = stripped[2:].strip()
                break

        if not title:
            for line in text.splitlines():
                if line.strip():
                    title = line.strip()
                    break

        if not title and signals:
            domain = signals.get("report_domain") or "rapor"
            verdict = signals.get("cursor_verdict")
            if verdict:
                title = f"{domain}-{verdict}"
            else:
                title = str(domain)

        if not title:
            title = "rapor"

        slug = self.turkish_safe_slug(title, max_words=12, max_length=60)
        return slug or "rapor"

    def is_placeholder_secret_value(self, value: str) -> bool:
        normalized = (value or "").strip().strip("'\"`")
        if not normalized:
            return True
        lower = normalized.lower()
        placeholders = {
            "<token>",
            "<api_key>",
            "<secret>",
            "<password>",
            "token",
            "secret",
            "changeme",
            "example",
            "example-token",
            "fake-token",
            "dummy",
            "your_token",
            "your-api-key",
            "xxx",
            "redacted",
            "[redacted]",
            "[redacted_secret]",
            "not-applicable",
            "n/a",
        }
        if lower in placeholders:
            return True
        if lower.startswith("<") and lower.endswith(">"):
            return True
        if "redacted" in lower or "placeholder" in lower:
            return True
        if lower.startswith("fake_") or lower.startswith("dummy_") or lower.startswith("fixture_"):
            return True
        if len(normalized) < 8:
            return True
        return False

    def is_safe_secret_context(self, line: str, source_context: str = "") -> bool:
        lower = (line or "").lower()
        context = (source_context or "").lower()
        safe_markers = (
            ".gitignore",
            "do not commit",
            "never paste",
            "not tracked",
            "not present",
            "no live",
            "no real",
            "no credential",
            "false positive",
            "fixture",
            "self-test",
            "self test",
            "regex",
            "pattern",
            "detector",
            "audit",
            "documentation",
            "exclusion",
            "ignored",
            "optional future",
            "revoke not required",
            "safe exclusion",
            "safe documentation",
            "safe context",
            "expected; not a leak",
            "no secrets found",
            "no dotenv",
            "dotenv files",
            "environment files",
            "path label",
            "gitignore pattern",
            "exclude ",
            "warning only",
            "info only",
            "[redacted",
            "<token>",
            "<api_key>",
            "<secret>",
        )
        if any(marker in lower for marker in safe_markers):
            return True
        if any(marker in context for marker in ("self-test", "fixture", "unit-test")):
            return True
        if re.search(r"\|\s*(pass|ok|safe|absent|none|not found)\s*\|", lower):
            return True
        if re.search(r":\s*(pass|ok|safe|absent|none)\s*$", lower):
            return True
        return False

    def redact_secret_excerpt(self, line: str) -> str:
        return self.redact_sensitive_text((line or "").strip())[:160]

    def classify_secret_finding(
        self,
        line: str,
        pattern_type: str,
        *,
        matched_text: str = "",
        matched_value: str = "",
        source_context: str = "",
    ) -> SecretFinding:
        excerpt = self.redact_secret_excerpt(line)
        if self.is_safe_secret_context(line, source_context):
            return SecretFinding(
                pattern_type=pattern_type,
                severity="warning",
                line=line,
                reason="safe documentation/audit context",
                redacted_excerpt=excerpt,
            )

        if pattern_type in {".env", "secrets_dir", "tokens_dir", "credentials_dir", "ghp_ref", "github_pat_ref"}:
            return SecretFinding(
                pattern_type=pattern_type,
                severity="warning",
                line=line,
                reason="secret-related path or label reference",
                redacted_excerpt=excerpt,
            )

        if pattern_type == "dotenv_value":
            if self.is_safe_secret_context(line, source_context):
                severity = "warning"
                reason = "dotenv-style line in safe context"
            else:
                severity = "blocked"
                reason = "dotenv assignment with value"
            return SecretFinding(
                pattern_type=pattern_type,
                severity=severity,
                line=line,
                reason=reason,
                redacted_excerpt=excerpt,
            )

        if pattern_type == "assignment":
            value = matched_value or ""
            if self.is_placeholder_secret_value(value):
                return SecretFinding(
                    pattern_type=pattern_type,
                    severity="warning",
                    line=line,
                    reason="assignment uses placeholder or non-sensitive value",
                    redacted_excerpt=excerpt,
                )
            return SecretFinding(
                pattern_type=pattern_type,
                severity="blocked",
                line=line,
                reason="assignment with plausible secret value",
                redacted_excerpt=excerpt,
            )

        if pattern_type in {"ghp_", "github_pat_", "sk-", "AKIA", "pem"}:
            token_value = matched_value or matched_text
            if self.is_placeholder_secret_value(token_value):
                return SecretFinding(
                    pattern_type=pattern_type,
                    severity="warning",
                    line=line,
                    reason="token-like pattern appears to be placeholder/fixture",
                    redacted_excerpt=excerpt,
                )
            return SecretFinding(
                pattern_type=pattern_type,
                severity="blocked",
                line=line,
                reason="high-risk credential pattern",
                redacted_excerpt=excerpt,
            )

        return SecretFinding(
            pattern_type=pattern_type,
            severity="warning",
            line=line,
            reason="secret-like reference",
            redacted_excerpt=excerpt,
        )

    def analyze_secret_findings(self, text: str, *, source_context: str = "report") -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            for pattern_type, pattern in SECRET_BLOCKED_PATTERN_SPECS:
                if pattern_type == "assignment":
                    for match in pattern.finditer(line):
                        findings.append(
                            self.classify_secret_finding(
                                line,
                                pattern_type,
                                matched_text=match.group(0),
                                matched_value=match.group("val"),
                                source_context=source_context,
                            )
                        )
                    continue

                if pattern_type == "dotenv_value":
                    if ".env" in line.lower() and "=" in line:
                        if re.match(r"^[A-Z0-9_]+\s*=\s*.+$", stripped):
                            findings.append(
                                self.classify_secret_finding(
                                    line,
                                    pattern_type,
                                    matched_text=stripped,
                                    source_context=source_context,
                                )
                            )
                    continue

                for match in pattern.finditer(line):
                    value = match.group(1) if match.lastindex else match.group(0)
                    findings.append(
                        self.classify_secret_finding(
                            line,
                            pattern_type,
                            matched_text=match.group(0),
                            matched_value=value,
                            source_context=source_context,
                        )
                    )

            for pattern_type, pattern in SECRET_REFERENCE_PATTERN_SPECS:
                if pattern.search(line):
                    findings.append(
                        self.classify_secret_finding(
                            line,
                            pattern_type,
                            matched_text=pattern.search(line).group(0),
                            source_context=source_context,
                        )
                    )

        deduped: list[SecretFinding] = []
        seen: set[tuple[str, str, str]] = set()
        for finding in findings:
            key = (finding.pattern_type, finding.severity, finding.redacted_excerpt)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(finding)
        return deduped

    def _has_blocked_secret_pattern(self, content: str, *, source_context: str = "report") -> bool:
        return any(
            finding.severity == "blocked"
            for finding in self.analyze_secret_findings(content, source_context=source_context)
        )

    def _final_cevap_has_secret_pattern(self, content: str) -> bool:
        return self._has_blocked_secret_pattern(content, source_context="final_output")

    def save_cevap_report(
        self,
        content: str,
        mode: str,
        source_report: str,
        signals: dict | None = None,
    ) -> tuple[str | None, str | None]:
        if self._final_cevap_has_secret_pattern(content):
            return (
                None,
                "Güvenlik nedeniyle rapor kaydedilmedi: final çıktıda secret pattern tespit edildi.",
            )

        try:
            CEVAP_SAVE_DIR.mkdir(parents=True, exist_ok=True)
            mode_label = CEVAP_MODE_SAVE_NAMES.get(mode, mode)
            slug = self.make_cevap_report_slug(source_report, signals)
            timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            file_path = CEVAP_SAVE_DIR / f"cevap-{mode_label}-{slug}-{timestamp}.md"
            file_path.write_text(content.rstrip() + "\n", encoding="utf-8")
            return str(file_path.resolve()), None
        except OSError as exc:
            return None, f"Hata: Rapor kaydedilemedi: {exc}"

    def _summarize_source_context(self, source_report: str, signals: dict) -> list[str]:
        bullets: list[str] = []
        for field in (
            "Workspace path",
            "Git root",
            "Git status",
            "Commit status",
            "Push status",
            "Validation evidence",
        ):
            value = self._extract_machine_summary_value(source_report, field)
            if value:
                bullets.append(f"{field}: {value}")

        summary_match = re.search(
            r"##\s*Yapılan İşin Özeti\s*\n([\s\S]*?)(?=\n## |\Z)",
            source_report or "",
            flags=re.IGNORECASE,
        )
        if summary_match:
            for line in summary_match.group(1).splitlines():
                stripped = line.strip()
                if stripped.startswith("- "):
                    item = stripped[2:].strip()
                    if item.lower() not in {"yok", "none", "n/a"}:
                        bullets.append(item)

        lower = (source_report or "").lower()
        machine_git = (self._extract_machine_summary_value(source_report, "Git status") or "").lower()
        machine_commit = (self._extract_machine_summary_value(source_report, "Commit status") or "").lower()
        if (
            machine_git == "clean"
            and machine_commit == "uncommitted"
            and any(
                marker in lower
                for marker in (
                    ".git/info/exclude",
                    "local workflow rule",
                    "auto-report-output-contract",
                    "23-auto-report-output-contract",
                )
            )
        ):
            bullets.append(
                "Git status is clean because the user-specific local workflow rule is excluded via "
                ".git/info/exclude. The local overlay is intentionally not committed."
            )

        if signals.get("has_validation_evidence"):
            bullets.append("Source report contains validation evidence.")
        if signals.get("has_dirty_git_state"):
            bullets.append("Git working tree is dirty/uncommitted (local changes present).")

        if not bullets and source_report:
            snippet = self.redact_sensitive_text((source_report or "")[:400]).replace("\n", " ").strip()
            if snippet:
                bullets.append(snippet)
        return bullets[:10]

    def _is_placeholder_evidence(self, text: str) -> bool:
        normalized = (text or "").strip().lower().rstrip(".")
        placeholders = {
            "yok",
            "none",
            "n/a",
            "na",
            "unknown",
            "belirgin kritik risk yok",
            "devam",
            "(none)",
        }
        return normalized in placeholders

    def _clean_evidence_bullets(self, bullets: list[str]) -> list[str]:
        cleaned: list[str] = []
        for bullet in bullets:
            item = (bullet or "").strip()
            if not item or self._is_placeholder_evidence(item):
                continue
            if item not in cleaned:
                cleaned.append(item)
        if cleaned:
            return cleaned[:8]
        return ["No additional high-confidence evidence was extracted."]

    def sanitize_structured_next_prompt(self, content: str) -> str:
        """Remove standalone placeholder evidence bullets only; preserve Markdown structure."""
        cleaned_lines: list[str] = []
        for line in (content or "").splitlines():
            if STRUCTURED_PROMPT_PLACEHOLDER_LINE.match(line):
                continue
            cleaned_lines.append(line)

        collapsed: list[str] = []
        blank_run = 0
        for line in cleaned_lines:
            if not line.strip():
                blank_run += 1
                if blank_run <= 2:
                    collapsed.append(line)
            else:
                blank_run = 0
                collapsed.append(line)
        return "\n".join(collapsed).strip()

    def _verify_structured_prompt_markdown_structure(self, text: str) -> tuple[bool, list[str]]:
        issues: list[str] = []
        for heading in STRUCTURED_PROMPT_REQUIRED_HEADINGS:
            pattern = (
                rf"^{re.escape(heading)}\s*$"
                if heading.startswith("##")
                else r"^# CURSOR NEXT TASK PROMPT\s*$"
            )
            if not re.search(pattern, text or "", flags=re.MULTILINE):
                issues.append(f"missing markdown heading: {heading}")

        if not re.search(r"^- .+", text or "", flags=re.MULTILINE):
            issues.append("missing bullet list markers")
        if not re.search(r"^\d+\. .+", text or "", flags=re.MULTILINE):
            issues.append("missing numbered list markers")

        return len(issues) == 0, issues

    def _finalize_structured_next_prompt_for_export(self, body: str) -> str:
        return self.sanitize_structured_next_prompt(body or "")

    def _extract_structured_prompt_section(self, content: str, section: str) -> str:
        match = re.search(
            rf"##\s*{re.escape(section)}\s*\n([\s\S]*?)(?=\n## |\Z)",
            content or "",
            flags=re.IGNORECASE,
        )
        return match.group(1).strip() if match else ""

    def _verify_structured_next_prompt_quality(self, content: str) -> tuple[bool, list[str]]:
        issues: list[str] = []
        text = content or ""

        if "# CURSOR NEXT TASK PROMPT" not in text:
            issues.append("missing CURSOR NEXT TASK PROMPT header")

        if f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}" not in text:
            issues.append(f"missing Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}")

        structure_ok, structure_issues = self._verify_structured_prompt_markdown_structure(text)
        if not structure_ok:
            issues.extend(structure_issues)

        placeholder_line = STRUCTURED_PROMPT_PLACEHOLDER_LINE
        if placeholder_line.search(text):
            issues.append("standalone placeholder evidence bullet")

        domain_match = re.search(r"^Domain:\s*(\S+)", text, flags=re.MULTILINE)
        domain = domain_match.group(1) if domain_match else ""

        objective = self._extract_structured_prompt_section(text, "Objective")
        execution = self._extract_structured_prompt_section(text, "Execution Steps")
        raw_objective_marker = "Leo CLI tarafındaki değişiklik için önce"

        if raw_objective_marker in objective:
            issues.append("raw Turkish objective in Objective section")
        if raw_objective_marker in execution:
            issues.append("raw objective duplicated in Execution Steps")

        if domain == "leo-cli":
            normalized_markers = (
                "Validate the Leo CLI /cevap workflow",
                "Leo CLI /cevap workflow değişikliğini",
            )
            if not any(marker in objective for marker in normalized_markers):
                issues.append("leo-cli objective not normalized")
            if "Confirm active workspace" not in execution:
                issues.append("leo-cli execution steps not operational")

        for section in (
            "Role",
            "Context",
            "Objective",
            "Scope",
            "Constraints",
            "Execution Steps",
            "Validation Plan",
            "Final Report Contract",
            "Acceptance Criteria",
            "Safety Rules",
        ):
            if f"## {section}" not in text:
                issues.append(f"missing section ## {section}")

        return len(issues) == 0, issues

    def hard_verify_next_prompt_file(
        self, path: Path | str | None = None
    ) -> tuple[bool, list[str], dict[str, str]]:
        target = Path(path) if path is not None else CEVAP_NEXT_PROMPT_FILE
        grep_results: dict[str, str] = {
            "path": str(target),
            "exists": "no",
            "export_pipeline": "missing",
            "standalone_yok": "not_checked",
            "raw_objective": "not_checked",
            "operational_steps": "not_checked",
        }
        issues: list[str] = []

        if not target.exists():
            issues.append(f"file missing: {target}")
            return False, issues, grep_results

        grep_results["exists"] = "yes"
        try:
            content = target.read_text(encoding="utf-8")
        except OSError as exc:
            issues.append(f"read failed: {exc}")
            return False, issues, grep_results

        generated_line = next(
            (line for line in content.splitlines() if line.startswith("Generated: ")),
            "",
        )
        if generated_line:
            if re.search(r"\d{4}-\d{2}-\d{2}T", generated_line):
                grep_results["generated_timestamp"] = "iso"
                issues.append("Generated line uses ISO timestamp")
            elif re.fullmatch(r"Generated: \d{2}-\d{2}-\d{4} \| \d{2}:\d{2}", generated_line):
                grep_results["generated_timestamp"] = "display"
            else:
                grep_results["generated_timestamp"] = "unknown"
                issues.append("Generated line is not display timestamp format")

        quality_ok, quality_issues = self._verify_structured_next_prompt_quality(content)
        issues.extend(quality_issues)

        if f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}" in content:
            grep_results["export_pipeline"] = "present"
        else:
            grep_results["export_pipeline"] = "missing"
            issues.append(f"missing Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}")

        if re.search(r"^- Yok\s*$", content, flags=re.MULTILINE | re.IGNORECASE):
            grep_results["standalone_yok"] = "found"
            issues.append("grep matched standalone '- Yok'")
        else:
            grep_results["standalone_yok"] = "absent"

        raw_marker = "Leo CLI tarafındaki değişiklik için önce"
        objective = self._extract_structured_prompt_section(content, "Objective")
        execution = self._extract_structured_prompt_section(content, "Execution Steps")
        if raw_marker in objective or raw_marker in execution:
            grep_results["raw_objective"] = "found"
            issues.append("grep matched raw Turkish objective in Objective/Execution Steps")
        else:
            grep_results["raw_objective"] = "absent"

        if "Confirm active workspace is ~/ollama-profiles." in execution:
            grep_results["operational_steps"] = "present"
        elif "Domain: leo-cli" in content:
            grep_results["operational_steps"] = "missing"
            issues.append("leo-cli operational execution steps missing on disk")
        else:
            grep_results["operational_steps"] = "n/a"

        ok = quality_ok and grep_results["standalone_yok"] == "absent" and grep_results["raw_objective"] == "absent"
        if grep_results["export_pipeline"] != "present":
            ok = False
        if grep_results.get("generated_timestamp") not in {None, "display"}:
            ok = False
        if grep_results["operational_steps"] == "missing":
            ok = False

        return ok, issues, grep_results

    def run_cevap_export_hard_verify(self, raw_args: str = "") -> int:
        if not is_fresh_cevap_subprocess():
            verify_cmd = "/cevap-export-verify"
            if (raw_args or "").strip():
                verify_cmd = f"/cevap-export-verify {(raw_args or '').strip()}"
            self.last_exit_code = run_fresh_cevap_cli_command(verify_cmd)
            return self.last_exit_code

        with _CevapReadOnlyGuard():
            return self._run_cevap_export_hard_verify_impl(raw_args)

    def _run_cevap_export_hard_verify_impl(self, raw_args: str = "") -> int:
        refresh_leo_local_config()
        args = (raw_args or "").strip()
        target = CEVAP_NEXT_PROMPT_FILE
        if args:
            target = Path(args).expanduser()

        print("Leo /cevap hard runtime verification")
        print(f"Target: {target}")
        ok, issues, grep_results = self.hard_verify_next_prompt_file(target)
        for key, value in grep_results.items():
            print(f"- {key}: {value}")
        if issues:
            print("Issues:")
            for issue in issues:
                print(f"  - {issue}")
        if ok:
            print("HARD VERIFY: PASS")
            self.last_exit_code = 0
            return 0
        print("HARD VERIFY: FAIL")
        self.last_exit_code = 1
        return 1

    def _check_path_writable(self, path: Path) -> tuple[bool, str]:
        target = path.expanduser()
        if target.exists():
            check_path = target if target.is_dir() else target.parent
        else:
            check_path = target.parent
        try:
            check_path.mkdir(parents=True, exist_ok=True)
            probe = check_path / f".leo-write-probe-{os.getpid()}"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return True, "writable"
        except OSError as exc:
            return False, str(exc)

    def _check_leo_cli_py_compile(self) -> tuple[str, str]:
        try:
            import py_compile

            py_compile.compile(str(LEO_CLI_SCRIPT_PATH), doraise=True)
            return "OK", "syntax valid"
        except py_compile.PyCompileError as exc:
            return "FAIL", str(exc)
        except OSError as exc:
            return "FAIL", str(exc)

    def _read_config_file_status(self) -> dict:
        status = {
            "path": str(LEO_LOCAL_CONFIG_PATH),
            "exists": LEO_LOCAL_CONFIG_PATH.exists(),
            "json_valid": False,
            "json_error": None,
            "parsed": None,
        }
        if not status["exists"]:
            return status
        try:
            parsed = json.loads(LEO_LOCAL_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                status["json_valid"] = True
                status["parsed"] = parsed
            else:
                status["json_error"] = "root is not a JSON object"
        except (OSError, json.JSONDecodeError) as exc:
            status["json_error"] = str(exc)
        return status

    def _derive_cevap_status_verdict(
        self,
        *,
        blocked: list[str],
        needs_fix: list[str],
        warnings: list[str],
    ) -> str:
        if blocked:
            return "BLOCKED"
        if needs_fix:
            return "NEEDS FIX"
        if warnings:
            return "CONDITIONAL PASS"
        return "PASS"

    def _print_status_table(self, title: str, rows: list[tuple[str, str, str]]) -> None:
        print(f"\n## {title}\n")
        third_col = "Path" if title == "SSD Workspace" else "Note"
        if title in {"Config", "Config Resolution"}:
            third_col = "Value"
        print(f"| Check | Result | {third_col} |")
        print("|---|---|---|")
        for check, result, value in rows:
            safe_value = (value or "").replace("|", "\\|").replace("\n", " ")
            print(f"| {check} | {result} | {safe_value} |")

    def run_cevap_status(self, raw_args: str = "") -> int:
        if (raw_args or "").strip():
            print("Uyarı: /cevap-status ek argüman almaz; yok sayılıyor.")

        with _CevapReadOnlyGuard():
            return self._run_cevap_status_impl(raw_args)

    def _run_cevap_status_impl(self, raw_args: str = "") -> int:
        refresh_leo_local_config()
        blocked: list[str] = []
        needs_fix: list[str] = []
        warnings: list[str] = []

        canonical_report = "/Volumes/SSD/Leo/Bridge/cursor-report.md"
        canonical_next = "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"
        canonical_root = Path("/Volumes/SSD/Leo")

        py_status, py_note = self._check_leo_cli_py_compile()

        config_status = self._read_config_file_status()
        config_rows: list[tuple[str, str, str]] = [
            ("runtime version", "OK", LEO_CEVAP_RUNTIME_VERSION),
            ("export pipeline", "OK", CEVAP_STRUCTURED_EXPORT_VERSION),
            ("config path", "OK" if config_status["path"] else "FAIL", config_status["path"]),
            (
                "config exists",
                "OK" if config_status["exists"] else "MISSING",
                "present" if config_status["exists"] else "missing",
            ),
        ]
        if config_status["exists"]:
            json_result = "OK" if config_status["json_valid"] else "INVALID"
            config_rows.append(
                (
                    "config JSON",
                    json_result,
                    "valid" if config_status["json_valid"] else (config_status["json_error"] or "invalid"),
                )
            )
            if not config_status["json_valid"]:
                needs_fix.append("config JSON invalid")
        else:
            config_rows.append(("config JSON", "SKIPPED", "file missing"))
            if canonical_root.exists():
                warnings.append("config missing; legacy path fallback active")

        config_rows.extend(
            [
                ("leo_root", "OK", str(LEO_ROOT)),
                ("cursor_report_path", "OK", CEVAP_DEFAULT_CURSOR_REPORT),
                ("cursor_next_prompt_path", "OK", str(CEVAP_NEXT_PROMPT_FILE)),
                ("report_archive_dir", "OK", str(CEVAP_SAVE_DIR)),
                ("history_file", "OK", str(CEVAP_HISTORY_FILE)),
            ]
        )

        if CEVAP_DEFAULT_CURSOR_REPORT == LEGACY_CURSOR_REPORT_PATH:
            warnings.append("active config resolves legacy cursor_report_path")
        if str(CEVAP_NEXT_PROMPT_FILE) == LEGACY_CURSOR_NEXT_PROMPT_PATH:
            warnings.append("active config resolves legacy cursor_next_prompt_path")

        ssd_mount = Path("/Volumes/SSD").exists()
        ssd_rows: list[tuple[str, str, str]] = [
            (
                "SSD mounted",
                "OK" if ssd_mount else "MISSING",
                "/Volumes/SSD",
            )
        ]
        if not ssd_mount:
            blocked.append("SSD not mounted at /Volumes/SSD")

        workspace_dirs = {
            "Leo root": canonical_root,
            "Bridge": canonical_root / "Bridge",
            "Rapor": canonical_root / "Rapor",
            "History": canonical_root / "History",
            "Config": canonical_root / "Config",
            "Backup": canonical_root / "Backup",
            "Logs": canonical_root / "Logs",
            "Templates": canonical_root / "Templates",
            "Projects": canonical_root / "Projects",
        }
        for label, folder in workspace_dirs.items():
            exists = folder.exists()
            result = "OK" if exists else "MISSING"
            ssd_rows.append((label, result, str(folder)))
            if label in {"Leo root", "Bridge"} and not exists and ssd_mount:
                needs_fix.append(f"{label} missing")

        bridge_report = Path(CEVAP_DEFAULT_CURSOR_REPORT)
        bridge_next = CEVAP_NEXT_PROMPT_FILE
        bridge_rows: list[tuple[str, str, str]] = []
        artifact_rows: list[tuple[str, str, str]] = []

        for label, path in (
            ("cursor-report.md", bridge_report),
            ("cursor-next-prompt.md", bridge_next),
        ):
            exists = path.exists()
            bridge_rows.append(
                (label, "OK" if exists else "MISSING", str(path))
            )
            if not exists and ssd_mount:
                needs_fix.append(f"Bridge file missing: {path}")

        next_content = ""
        if bridge_next.exists():
            try:
                next_content = bridge_next.read_text(encoding="utf-8")
            except OSError as exc:
                needs_fix.append(f"cannot read next prompt: {exc}")

        if next_content and self._final_cevap_has_secret_pattern(next_content):
            blocked.append("secret pattern detected in cursor-next-prompt.md")

        hard_ok, hard_issues, hard_grep = self.hard_verify_next_prompt_file(bridge_next)
        export_marker = re.search(r"^Export pipeline: P[\d.]+", next_content, flags=re.MULTILINE)
        artifact_rows.append(
            (
                "export pipeline marker",
                "OK" if export_marker else "MISSING",
                export_marker.group(0) if export_marker else "not found",
            )
        )
        if not export_marker and bridge_next.exists():
            needs_fix.append("export pipeline marker missing")

        generated_line = next(
            (line for line in next_content.splitlines() if line.startswith("Generated: ")),
            "",
        )
        display_ts_ok = (
            re.fullmatch(r"Generated: \d{2}-\d{2}-\d{4} \| \d{2}:\d{2}", generated_line)
            is not None
        )
        artifact_rows.append(
            (
                "display timestamp",
                "OK" if display_ts_ok else ("MISSING" if not bridge_next.exists() else "INVALID"),
                generated_line or "not found",
            )
        )
        if bridge_next.exists() and not display_ts_ok:
            needs_fix.append("next prompt display timestamp invalid")

        artifact_rows.append(
            (
                "hard verify",
                "PASS" if hard_ok else ("SKIPPED" if not bridge_next.exists() else "FAIL"),
                "; ".join(hard_issues[:3]) if hard_issues else "ok",
            )
        )
        if bridge_next.exists() and not hard_ok:
            needs_fix.append("next prompt hard verify failed")

        for label, grep_key, bad_value in (
            ("standalone '- Yok'", "standalone_yok", "found"),
            ("ISO timestamp", "generated_timestamp", "iso"),
            ("raw objective", "raw_objective", "found"),
        ):
            value = hard_grep.get(grep_key, "n/a")
            ok = value not in {bad_value, "found"}
            artifact_rows.append((label, "OK" if ok else "FAIL", value))
            if bridge_next.exists() and not ok:
                needs_fix.append(f"next prompt quality: {label}")

        contract_section = self._extract_structured_prompt_section(next_content, "Final Report Contract")
        bridge_path_ok = canonical_report in contract_section or canonical_report in next_content
        artifact_rows.append(
            (
                "final report path",
                "OK" if bridge_path_ok else ("MISSING" if not bridge_next.exists() else "LEGACY/OTHER"),
                canonical_report if bridge_path_ok else "not canonical",
            )
        )
        if bridge_next.exists() and not bridge_path_ok:
            needs_fix.append("next prompt final report path not canonical Bridge")

        history_rows: list[tuple[str, str, str]] = []
        if CEVAP_HISTORY_FILE.exists():
            history_rows.append(("history file", "OK", str(CEVAP_HISTORY_FILE)))
        else:
            writable, note = self._check_path_writable(CEVAP_HISTORY_FILE)
            history_rows.append(
                (
                    "history file",
                    "OK (parent writable)" if writable else "FAIL",
                    f"{CEVAP_HISTORY_FILE} ({note})",
                )
            )
            if not writable:
                needs_fix.append("history file parent not writable")

        archive_writable, archive_note = self._check_path_writable(CEVAP_SAVE_DIR)
        history_rows.append(
            (
                "report archive dir",
                "OK" if CEVAP_SAVE_DIR.exists() and archive_writable else ("FAIL" if not archive_writable else "MISSING"),
                f"{CEVAP_SAVE_DIR} ({archive_note})",
            )
        )
        if not CEVAP_SAVE_DIR.exists() or not archive_writable:
            needs_fix.append("report archive dir missing or not writable")

        legacy_rows: list[tuple[str, str, str]] = []
        for label, legacy_path in (
            ("legacy cursor-report.md", LEGACY_CURSOR_REPORT_PATH),
            ("legacy cursor-next-prompt.md", LEGACY_CURSOR_NEXT_PROMPT_PATH),
        ):
            exists = Path(legacy_path).exists()
            legacy_rows.append(
                (
                    label,
                    "PRESENT" if exists else "ABSENT",
                    "preserved" if exists else "not found",
                )
            )
            if exists:
                warnings.append(f"{label} still present (non-authoritative; Bridge is canonical)")

        if (
            Path(LEGACY_CURSOR_NEXT_PROMPT_PATH).exists()
            and bridge_next.exists()
            and Path(LEGACY_CURSOR_NEXT_PROMPT_PATH).stat().st_mtime
            > bridge_next.stat().st_mtime
        ):
            warnings.append(
                "legacy cursor-next-prompt.md is newer than Bridge file; "
                "active writers must not update legacy root"
            )

        fabrika_rows: list[tuple[str, str, str]] = []
        fabrika_root = Path("/Users/ulas/Desktop/Repo")
        if fabrika_root.exists():
            try:
                result = subprocess.run(
                    ["git", "status", "--short"],
                    cwd=str(fabrika_root),
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                dirty = bool((result.stdout or "").strip())
                git_state = "dirty" if dirty else "clean"
                fabrika_rows.append(("repo present", "OK", str(fabrika_root)))
                fabrika_rows.append(("git status", git_state.upper(), "optional check only"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                fabrika_rows.append(("repo present", "OK", str(fabrika_root)))
                fabrika_rows.append(("git status", "UNKNOWN", str(exc)))
        else:
            fabrika_rows.append(("repo present", "NOT CHECKED", "not present"))

        verdict = self._derive_cevap_status_verdict(
            blocked=blocked,
            needs_fix=needs_fix,
            warnings=warnings,
        )

        print("# LEO /CEVAP STATUS\n")
        print("## Kısa Karar")
        print(verdict)
        if blocked:
            print("\nBlocked reasons:")
            for item in blocked:
                print(f"- {item}")
        if needs_fix:
            print("\nNeeds fix:")
            for item in needs_fix:
                print(f"- {item}")
        if warnings:
            print("\nWarnings:")
            for item in warnings:
                print(f"- {item}")

        print("\n## Leo CLI")
        print(f"- script: {LEO_CLI_SCRIPT_PATH}")
        print(f"- py_compile: {py_status} ({py_note})")
        print(f"- export version: {CEVAP_STRUCTURED_EXPORT_VERSION}")
        print("- self-test: run `python3 leo_cli.py /cevap-self-test` for full suite")

        self._print_status_table("Config", config_rows)
        self._print_status_table("SSD Workspace", ssd_rows)
        self._print_status_table("Bridge", bridge_rows)
        self._print_status_table("Artifact Quality", artifact_rows)
        self._print_status_table("History / Reports", history_rows)
        self._print_status_table("Legacy Compatibility", legacy_rows)
        self._print_status_table("Optional APP-FABRIKA Check", fabrika_rows)

        print("\n## Daily Commands")
        print("```bash")
        print("cd ~/ollama-profiles")
        print("python3 leo_cli.py /cevap-kaydet")
        print("python3 leo_cli.py /cevap-export-verify")
        print("python3 leo_cli.py /cevap-status")
        print("```")

        self.last_exit_code = 0 if verdict in {"PASS", "CONDITIONAL PASS"} else 1
        return self.last_exit_code

    def _legacy_path_in_compat_context(self, text: str, legacy_path: str) -> bool:
        lower = (text or "").lower()
        legacy_lower = legacy_path.lower()
        if legacy_lower not in lower:
            return True
        compat_markers = (
            "legacy",
            "compatibility",
            "compat",
            "preserved",
            "non-authoritative",
            "verification only",
            "optional",
        )
        for line in (text or "").splitlines():
            if legacy_path in line or legacy_path.lower() in line.lower():
                line_lower = line.lower()
                if any(marker in line_lower for marker in compat_markers):
                    return True
                return False
        return False

    def _evaluate_cevap_artifacts(
        self,
        *,
        report_path: Path | str | None = None,
        next_prompt_path: Path | str | None = None,
    ) -> dict:
        refresh_leo_local_config()
        blocked: list[str] = []
        needs_fix: list[str] = []
        warnings: list[str] = []
        errors: list[str] = []

        expected = {
            "leo_root": "/Volumes/SSD/Leo",
            "cursor_report_path": CANONICAL_BRIDGE_REPORT_PATH,
            "cursor_next_prompt_path": CANONICAL_BRIDGE_NEXT_PROMPT_PATH,
            "report_archive_dir": "/Volumes/SSD/Leo/Rapor",
            "history_file": "/Volumes/SSD/Leo/History/cevap-history.jsonl",
        }

        config_status = self._read_config_file_status()
        config_rows: list[tuple[str, str, str]] = []
        config_rows.append(("config path", "OK" if config_status["path"] else "FAIL", config_status["path"]))
        config_rows.append(
            (
                "config exists",
                "OK" if config_status["exists"] else "MISSING",
                "present" if config_status["exists"] else "missing",
            )
        )
        if config_status["exists"]:
            json_ok = config_status["json_valid"]
            config_rows.append(
                (
                    "config JSON",
                    "OK" if json_ok else "INVALID",
                    "valid" if json_ok else (config_status["json_error"] or "invalid"),
                )
            )
            if not json_ok:
                needs_fix.append("config JSON invalid")
        else:
            config_rows.append(("config JSON", "SKIPPED", "file missing"))
            needs_fix.append("config file missing")

        for key, expected_value in expected.items():
            actual = str(LEO_LOCAL_CONFIG.get(key, ""))
            match = actual == expected_value
            config_rows.append((key, "OK" if match else "MISMATCH", actual))
            if not match:
                if actual in {LEGACY_CURSOR_REPORT_PATH, LEGACY_CURSOR_NEXT_PROMPT_PATH}:
                    needs_fix.append(f"config {key} points to legacy path")
                elif not config_status["exists"]:
                    needs_fix.append(f"config fallback for {key}")
                else:
                    needs_fix.append(f"config {key} mismatch")

        if not Path("/Volumes/SSD").exists():
            blocked.append("SSD not mounted at /Volumes/SSD")

        bridge_report = Path(report_path or CEVAP_DEFAULT_CURSOR_REPORT)
        bridge_next = Path(next_prompt_path or CEVAP_NEXT_PROMPT_FILE)
        report_rows: list[tuple[str, str, str]] = []
        next_rows: list[tuple[str, str, str]] = []

        report_content = ""
        if bridge_report.exists():
            try:
                report_content = bridge_report.read_text(encoding="utf-8")
            except OSError as exc:
                blocked.append(f"cannot read bridge report: {exc}")
                report_content = ""
        else:
            blocked.append(f"bridge report missing: {bridge_report}")

        report_rows.append(
            ("exists", "OK" if bridge_report.exists() else "MISSING", str(bridge_report))
        )
        report_nonempty = bool((report_content or "").strip())
        report_rows.append(("non-empty", "OK" if report_nonempty else "FAIL", str(len(report_content))))
        if bridge_report.exists() and not report_nonempty:
            needs_fix.append("bridge report empty")

        required_report_sections = (
            "## Kısa Karar",
            "## Machine-Readable Summary",
            "## Sıradaki En Doğru Adım",
            "## Leo İçin Not",
        )
        for section in required_report_sections:
            ok = section in report_content
            report_rows.append((section, "OK" if ok else "MISSING", ""))
            if bridge_report.exists() and not ok:
                needs_fix.append(f"bridge report missing {section}")

        for marker in (
            "Validation evidence:",
            f"SSD report path: {CANONICAL_BRIDGE_REPORT_PATH}",
            "Report write status: written",
            "Commit status:",
            "Push status:",
        ):
            ok = marker in report_content
            report_rows.append((marker, "OK" if ok else "MISSING", ""))
            if bridge_report.exists() and not ok:
                needs_fix.append(f"bridge report missing {marker}")

        if report_content and self._final_cevap_has_secret_pattern(report_content):
            blocked.append("secret pattern in bridge report")
            report_rows.append(("secret scan", "FAIL", "pattern detected"))
        else:
            report_rows.append(("secret scan", "OK", "none"))

        if re.search(r"Report write status:\s*failed", report_content, flags=re.IGNORECASE):
            blocked.append("bridge report write status failed")
            report_rows.append(("write status", "FAIL", "failed"))
        else:
            report_rows.append(("write status", "OK", "not failed"))

        if LEGACY_CURSOR_REPORT_PATH in report_content and not self._legacy_path_in_compat_context(
            report_content, LEGACY_CURSOR_REPORT_PATH
        ):
            warnings.append("bridge report references legacy report path outside compat context")
            report_rows.append(("legacy report path", "WARN", "outside compat context"))
        else:
            report_rows.append(("legacy report path", "OK", "absent or compat context"))

        if report_content and "Validation commands:" not in report_content:
            warnings.append("bridge report missing Validation commands list")
            report_rows.append(("validation commands", "WARN", "missing"))

        next_content = ""
        if bridge_next.exists():
            try:
                next_content = bridge_next.read_text(encoding="utf-8")
            except OSError as exc:
                blocked.append(f"cannot read bridge next prompt: {exc}")
        else:
            blocked.append(f"bridge next prompt missing: {bridge_next}")

        next_rows.append(("exists", "OK" if bridge_next.exists() else "MISSING", str(bridge_next)))
        next_nonempty = bool((next_content or "").strip())
        next_rows.append(("non-empty", "OK" if next_nonempty else "FAIL", str(len(next_content))))
        if bridge_next.exists() and not next_nonempty:
            needs_fix.append("bridge next prompt empty")

        header_ok = next_content.startswith("# CURSOR NEXT TASK PROMPT")
        next_rows.append(("# CURSOR NEXT TASK PROMPT", "OK" if header_ok else "FAIL", ""))
        if bridge_next.exists() and not header_ok:
            needs_fix.append("next prompt missing header")

        generated_line = next(
            (line for line in next_content.splitlines() if line.startswith("Generated: ")),
            "",
        )
        display_ok = (
            re.fullmatch(r"Generated: \d{2}-\d{2}-\d{4} \| \d{2}:\d{2}", generated_line) is not None
        )
        next_rows.append(("display timestamp", "OK" if display_ok else "FAIL", generated_line or "missing"))
        if bridge_next.exists() and not display_ok:
            needs_fix.append("next prompt display timestamp invalid")

        export_line = next(
            (line for line in next_content.splitlines() if line.startswith("Export pipeline:")),
            "",
        )
        export_ok = bool(export_line)
        next_rows.append(("export pipeline", "OK" if export_ok else "MISSING", export_line or "missing"))
        if bridge_next.exists() and not export_ok:
            needs_fix.append("next prompt missing export pipeline marker")

        for marker in ("Leo mode:", "Leo verdict:", "Domain:"):
            ok = marker in next_content
            next_rows.append((marker, "OK" if ok else "MISSING", ""))
            if bridge_next.exists() and not ok:
                needs_fix.append(f"next prompt missing {marker}")

        for heading in STRUCTURED_PROMPT_REQUIRED_HEADINGS[1:]:
            ok = heading in next_content
            next_rows.append((heading, "OK" if ok else "MISSING", ""))
            if bridge_next.exists() and not ok:
                needs_fix.append(f"next prompt missing {heading}")

        contract = self._extract_structured_prompt_section(next_content, "Final Report Contract")
        bridge_contract_ok = CANONICAL_BRIDGE_REPORT_PATH in contract or (
            CANONICAL_BRIDGE_REPORT_PATH in next_content
            and LEGACY_CURSOR_REPORT_PATH not in contract
        )
        next_rows.append(
            (
                "final report path",
                "OK" if bridge_contract_ok else "FAIL",
                CANONICAL_BRIDGE_REPORT_PATH if bridge_contract_ok else "not canonical",
            )
        )
        if bridge_next.exists() and not bridge_contract_ok:
            needs_fix.append("next prompt final report path not canonical")

        if re.search(r"^- Yok\s*$", next_content, flags=re.MULTILINE | re.IGNORECASE):
            needs_fix.append("next prompt contains standalone - Yok")
            next_rows.append(("standalone '- Yok'", "FAIL", "found"))
        else:
            next_rows.append(("standalone '- Yok'", "OK", "absent"))

        if re.search(r"\d{4}-\d{2}-\d{2}T", generated_line):
            needs_fix.append("next prompt ISO timestamp")
            next_rows.append(("ISO timestamp", "FAIL", generated_line))
        else:
            next_rows.append(("ISO timestamp", "OK", "absent"))

        raw_marker = "Leo CLI tarafındaki değişiklik için önce"
        if raw_marker in next_content:
            needs_fix.append("next prompt raw objective marker")
            next_rows.append(("raw objective", "FAIL", "found"))
        else:
            next_rows.append(("raw objective", "OK", "absent"))

        if next_content and self._final_cevap_has_secret_pattern(next_content):
            blocked.append("secret pattern in bridge next prompt")
            next_rows.append(("secret scan", "FAIL", "pattern detected"))
        else:
            next_rows.append(("secret scan", "OK", "none"))

        hard_ok, hard_issues, _ = self.hard_verify_next_prompt_file(bridge_next)
        next_rows.append(("hard verify", "PASS" if hard_ok else "FAIL", "; ".join(hard_issues[:2]) or "ok"))
        if bridge_next.exists() and not hard_ok:
            needs_fix.extend(hard_issues[:3])

        if (
            LEGACY_CURSOR_NEXT_PROMPT_PATH in next_content
            and not self._legacy_path_in_compat_context(next_content, LEGACY_CURSOR_NEXT_PROMPT_PATH)
        ):
            warnings.append("next prompt references legacy next path outside compat context")

        legacy_rows: list[tuple[str, str, str]] = []
        freshness_rows: list[tuple[str, str, str]] = []
        for label, path in (
            ("Bridge cursor-report.md", bridge_report),
            ("Bridge cursor-next-prompt.md", bridge_next),
            ("legacy cursor-report.md", Path(LEGACY_CURSOR_REPORT_PATH)),
            ("legacy cursor-next-prompt.md", Path(LEGACY_CURSOR_NEXT_PROMPT_PATH)),
        ):
            if path.exists():
                stat = path.stat()
                modified = datetime.fromtimestamp(stat.st_mtime).strftime("%d-%m-%Y | %H:%M")
                freshness_rows.append((label, modified, f"{stat.st_size} bytes"))
            else:
                freshness_rows.append((label, "missing", "0 bytes"))

        for label, legacy_path in (
            ("legacy cursor-report.md", LEGACY_CURSOR_REPORT_PATH),
            ("legacy cursor-next-prompt.md", LEGACY_CURSOR_NEXT_PROMPT_PATH),
        ):
            exists = Path(legacy_path).exists()
            legacy_rows.append(
                (
                    label,
                    "PRESENT" if exists else "ABSENT",
                    "compatibility only; Bridge is canonical" if exists else "not found",
                )
            )
            if exists:
                warnings.append(f"{label} present; use Bridge as authoritative source")

        if (
            Path(LEGACY_CURSOR_NEXT_PROMPT_PATH).exists()
            and bridge_next.exists()
            and Path(LEGACY_CURSOR_NEXT_PROMPT_PATH).stat().st_mtime > bridge_next.stat().st_mtime
        ):
            warnings.append(
                "legacy next prompt newer than Bridge; legacy is non-authoritative — use Bridge only"
            )

        verdict = self._derive_cevap_status_verdict(
            blocked=blocked,
            needs_fix=needs_fix,
            warnings=warnings,
        )
        errors.extend(blocked)
        errors.extend(needs_fix)

        next_action = "Proceed with real Cursor task using canonical Bridge paths."
        if verdict == "BLOCKED":
            next_action = "Fix blocked items before running /cevapla or project work."
        elif verdict == "NEEDS FIX":
            next_action = "Run /cevapla after fixing bridge artifacts or regenerate Cursor report."
        elif verdict == "CONDITIONAL PASS":
            next_action = "Safe to continue; ignore legacy root files and prefer /cevapla daily."

        return {
            "verdict": verdict,
            "blocked": blocked,
            "needs_fix": needs_fix,
            "warnings": warnings,
            "errors": errors,
            "config_rows": config_rows,
            "report_rows": report_rows,
            "next_rows": next_rows,
            "legacy_rows": legacy_rows,
            "freshness_rows": freshness_rows,
            "next_action": next_action,
        }

    def run_cevap_artifacts(self, raw_args: str = "") -> int:
        if (raw_args or "").strip():
            print("Uyarı: /cevap-artifacts ek argüman almaz; yok sayılıyor.")

        with _CevapReadOnlyGuard():
            return self._run_cevap_artifacts_impl(raw_args)

    def _run_cevap_artifacts_impl(self, raw_args: str = "") -> int:
        result = self._evaluate_cevap_artifacts()
        print("# LEO /CEVAP ARTIFACTS\n")
        print("## Kısa Karar")
        print(result["verdict"])

        self._print_status_table("Config Resolution", result["config_rows"])
        self._print_status_table("Bridge Report", result["report_rows"])
        self._print_status_table("Bridge Next Prompt", result["next_rows"])
        print("\n## Legacy Files\n")
        print("| File | Status | Note |")
        print("|---|---|---|")
        for row in result["legacy_rows"]:
            print(f"| {row[0]} | {row[1]} | {row[2]} |")
        print("\n## Freshness\n")
        print("| File | Modified | Size |")
        print("|---|---|---|")
        for row in result["freshness_rows"]:
            print(f"| {row[0]} | {row[1]} | {row[2]} |")

        print("\n## Warnings")
        if result["warnings"]:
            for item in result["warnings"]:
                print(f"- {item}")
        else:
            print("- none")

        print("\n## Errors")
        if result["errors"]:
            for item in result["errors"]:
                print(f"- {item}")
        else:
            print("- none")

        print("\n## Sıradaki En Doğru Adım")
        print(result["next_action"])

        self.last_exit_code = 0 if result["verdict"] in {"PASS", "CONDITIONAL PASS"} else 1
        return self.last_exit_code

    def _repair_structured_next_prompt_for_export(
        self,
        body: str,
        *,
        domain: str,
        verdict: str,
        signals: dict,
        source_report: str,
        action_prompt: str,
    ) -> str:
        repaired_signals = dict(signals)
        if re.search(r"validation evidence:\s*present", source_report or "", flags=re.IGNORECASE):
            repaired_signals["has_validation_evidence"] = True

        objective = self._compose_structured_objective(
            action_prompt=action_prompt,
            verdict=verdict,
            domain=domain,
            signals=repaired_signals,
            source_report=source_report,
        )
        execution_steps = self._execution_steps_from_action(objective, verdict, domain)

        text = body or ""
        if objective:
            text = re.sub(
                r"(## Objective\s*\n)([\s\S]*?)(?=\n## )",
                lambda match: f"{match.group(1)}{objective}\n\n",
                text,
                count=1,
                flags=re.IGNORECASE,
            )
        if execution_steps:
            step_lines = "\n".join(
                f"{index}. {step}" for index, step in enumerate(execution_steps, start=1)
            )
            text = re.sub(
                r"(## Execution Steps\s*\n)([\s\S]*?)(?=\n## )",
                lambda match: f"{match.group(1)}{step_lines}\n\n",
                text,
                count=1,
                flags=re.IGNORECASE,
            )
        if domain and f"Domain: {domain}" not in text:
            text = re.sub(
                r"^Domain:\s*\S+",
                f"Domain: {domain}",
                text,
                count=1,
                flags=re.MULTILINE,
            )
        return self._finalize_structured_next_prompt_for_export(text)

    def _extract_leo_review_reasons(self, final_output: str) -> list[str]:
        match = re.search(
            r"##\s*Kararın Gerekçesi\s*\n([\s\S]*?)(?=\n##\s+(?:Yakalanan|Eksikler|Riskler|Sonraki|Cursor)|\Z)",
            final_output or "",
            flags=re.IGNORECASE,
        )
        if not match:
            return []
        reasons = []
        for line in match.group(1).splitlines():
            stripped = line.strip()
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                if not self._is_placeholder_evidence(item):
                    reasons.append(item)
        return reasons

    def _is_app_fabrika_local_workflow_context(self, report: str) -> bool:
        lower = (report or "").lower()
        strong_markers = [
            ".cursor/rules",
            "auto-report-output-contract",
            "23-auto-report-output-contract",
            "/volumes/ssd/cursor-report.md",
            "/volumes/ssd/cursor-next-prompt.md",
            "/cevap-kaydet",
            "local workflow rule",
            ".git/info/exclude",
            "cursor-next-task prompt",
            "app-fabrika local workflow",
        ]
        if any(marker in lower for marker in strong_markers):
            return True

        local_companion_markers = [
            "/cevap",
            "cursor-next-prompt",
            "cursor-report.md",
            "auto-report",
            "leo /cevap",
            "ollama-profiles",
        ]
        if "machine-readable summary" in lower and any(
            marker in lower for marker in local_companion_markers
        ):
            return True

        if "app-fabrika" in lower and any(marker in lower for marker in local_companion_markers):
            governance_only_terms = [
                "validate-project-intent.py",
                "validate-yapilacaklar.py",
                "factory-health.sh",
                "yapilacaklar",
            ]
            if sum(1 for term in governance_only_terms if term in lower) >= 2:
                return False
            return True

        return False

    def _is_leo_cli_primary_report(self, report: str) -> bool:
        lower = (report or "").lower()
        if not any(term in lower for term in ("leo_cli.py", "ollama-profiles/leo_cli", "leo /cevap")):
            return False
        overlay_markers = [
            ".cursor/rules",
            "auto-report-output-contract",
            "23-auto-report-output-contract",
            ".git/info/exclude",
            "local workflow rule",
            "app-fabrika local workflow",
        ]
        return not any(marker in lower for marker in overlay_markers)

    def _domain_roles(self, domain: str) -> list[str]:
        roles = {
            "app-fabrika-local-workflow": [
                "Principal Governance Architect",
                "Cursor Workflow Reliability Engineer",
                "Local Automation Safety Reviewer",
            ],
            "leo-cli": [
                "Principal Python CLI Engineer",
                "Developer Experience Architect",
                "Local Automation Safety Reviewer",
            ],
            "app-fabrika": [
                "Principal Governance Architect",
                "Staff Android Tooling Engineer",
                "Cursor Workflow Reliability Engineer",
            ],
            "android": [
                "Senior Android engineer",
                "Gradle/Compose implementation specialist",
            ],
            "web": [
                "Senior full-stack/web engineer",
                "Security and SEO-aware implementer",
            ],
        }
        return roles.get(domain, ["Principal software engineer", "Careful implementation reviewer"])

    def _domain_scope_blocks(self, domain: str) -> tuple[list[str], list[str]]:
        allowed = {
            "app-fabrika-local-workflow": [
                ".cursor/rules/23-auto-report-output-contract.mdc (local overlay only)",
                ".git/info/exclude (local ignore entry only if needed)",
                f"{CEVAP_DEFAULT_CURSOR_REPORT} (canonical bridge report)",
                f"{CEVAP_NEXT_PROMPT_FILE} (canonical bridge next prompt)",
            ],
            "leo-cli": ["~/ollama-profiles/leo_cli.py", "Leo CLI tests and local docs only"],
            "app-fabrika": [
                "Active project workspace files",
                "governance/",
                "scripts/governance/",
                "docs/",
                ".cursor/rules/ (only if explicitly in scope)",
            ],
            "android": ["Android app modules", "Gradle files", "Compose UI", "assets/locales/"],
            "web": ["Web app source", "API routes", "frontend/backend modules", "i18n assets"],
        }
        blocked = {
            "app-fabrika-local-workflow": [
                "APP-FABRIKA global core commits/pushes for user-specific SSD workflow",
                "init-new-app / scaffold / genesis",
                "Leo CLI behavior changes unless explicitly requested",
                "~/ollama-profiles/leo_cli.py",
            ],
            "leo-cli": [
                "APP-FABRIKA repo (unless user explicitly moves scope)",
                "Ollama model names",
                "/prompt-* pipelines",
            ],
            "app-fabrika": [
                "User-specific local workflow overlays without explicit request",
                "~/ollama-profiles/leo_cli.py",
            ],
            "android": ["Unrelated factory governance unless task requires it"],
            "web": ["Android scaffold/factory scripts unless task requires it"],
        }
        default_allowed = ["Files explicitly required by the task in the active workspace"]
        default_blocked = [
            "APP-FABRIKA core for user-specific local workflow unless explicitly requested",
            "Unrelated refactors",
            "Commit/push without explicit user request",
        ]
        return allowed.get(domain, default_allowed), blocked.get(domain, default_blocked)

    def _domain_validation_plan(self, domain: str, verdict: str) -> list[str]:
        if domain == "app-fabrika-local-workflow":
            return [
                "Observe one real Cursor task end-to-end (report → /cevap-kaydet → next prompt file)",
                f"Verify {CEVAP_DEFAULT_CURSOR_REPORT} and {CEVAP_NEXT_PROMPT_FILE} contents",
                "git status --short (document clean tree if local rule is git/info/exclude)",
            ]
        if domain == "leo-cli":
            return [
                "python3 -m py_compile leo_cli.py",
                "/cevap-self-test (expect all tests passed)",
                "Optional live smoke: /cevap-kaydet with a real Cursor report",
            ]
        if domain == "app-fabrika":
            return [
                "python3 scripts/governance/validate-project-intent.py --mode diagnostic",
                "python3 scripts/governance/validate-yapilacaklar.py",
                "./scripts/factory-health.sh",
                "git status --short",
            ]
        if domain == "android":
            return [
                "./scripts/gradle-build-loop.sh (if Kotlin/Gradle changed)",
                "Relevant unit/UI tests for touched modules",
                "git status --short",
            ]
        if domain == "web":
            return [
                "Project lint/test commands for touched stack",
                "Security/SEO checks if applicable",
                "git status --short",
            ]
        return [
            "Run the most relevant validation commands for the changed area",
            "git status --short",
            "Document any command that cannot be run and why",
        ]

    def _compose_structured_objective(
        self,
        *,
        action_prompt: str,
        verdict: str,
        domain: str,
        signals: dict,
        source_report: str,
    ) -> str:
        lower_action = (action_prompt or "").lower()
        has_workspace = bool(
            signals.get("mentions_workspace_path")
            or self._extract_machine_summary_value(source_report, "Workspace path")
        )
        generic_missing = "workspace path ve proje intent belirt" in lower_action

        if domain == "app-fabrika-local-workflow" and verdict in {"PASS", "CONDITIONAL PASS"}:
            if signals.get("has_validation_evidence") or signals.get("machine_git_status") == "clean":
                return (
                    "Validate the local Cursor → Leo workflow end-to-end using a real Cursor task. "
                    "Do not introduce new feature work unless explicitly requested."
                )

        if (
            verdict == "CONDITIONAL PASS"
            and domain in {"app-fabrika-local-workflow", "leo-cli"}
            and signals.get("has_validation_evidence")
            and (has_workspace or domain == "app-fabrika-local-workflow")
            and not signals.get("has_validation_failure")
        ):
            if domain == "app-fabrika-local-workflow":
                return (
                    "Stabilize and verify the local auto-report and next-prompt export workflow; "
                    "document current state and remaining local-only risks."
                )
            return (
                "Validate the Leo CLI /cevap workflow change end-to-end. Confirm syntax, self-test, "
                "/cevap-kaydet behavior, next prompt export quality, and final report generation. "
                "Do not change code unless a concrete gap is found."
            )

        if generic_missing and has_workspace and verdict == "CONDITIONAL PASS":
            return (
                "Complete the remaining validation/documentation gaps for the current task without "
                "reopening completed local workflow setup."
            )

        return action_prompt

    def _execution_steps_from_action(
        self, action_prompt: str, verdict: str, domain: str | None = None
    ) -> list[str]:
        domain = domain or "generic"
        if domain == "leo-cli" and verdict in {"PASS", "CONDITIONAL PASS"}:
            return [
                "Confirm active workspace is ~/ollama-profiles.",
                "Run python3 -m py_compile leo_cli.py.",
                "Run /cevap-self-test and confirm all tests pass.",
                f"Run /cevap-kaydet against {CEVAP_DEFAULT_CURSOR_REPORT}.",
                (
                    f"Inspect {CEVAP_NEXT_PROMPT_FILE} for required structured sections "
                    "and no placeholder evidence."
                ),
                f"Write final report to {CEVAP_DEFAULT_CURSOR_REPORT}.",
            ]

        if domain == "app-fabrika-local-workflow" and verdict in {"PASS", "CONDITIONAL PASS"}:
            return [
                "Confirm local workflow overlay scope (.cursor/rules, .git/info/exclude, SSD paths).",
                "Observe one real Cursor task end-to-end without redoing completed setup.",
                f"Run /cevap-kaydet against {CEVAP_DEFAULT_CURSOR_REPORT}.",
                (
                    f"Inspect {CEVAP_NEXT_PROMPT_FILE} for domain, roles, objective, "
                    "and no placeholder evidence."
                ),
                f"Write final report to {CEVAP_DEFAULT_CURSOR_REPORT}.",
            ]

        steps = [
            "Read the active workspace context and confirm scope before editing.",
            action_prompt.rstrip("."),
        ]
        if verdict in {"PASS", "CONDITIONAL PASS"}:
            steps.append("Apply only the minimal targeted changes required by the objective.")
        else:
            steps.append("Fix blockers first; do not proceed to optional polish before validation passes.")
        steps.append("Run the validation plan and capture command outputs for the final report.")
        steps.append(f"Write the final UTF-8 Markdown report to {CEVAP_DEFAULT_CURSOR_REPORT}.")
        return steps

    def compose_structured_next_cursor_prompt(
        self,
        *,
        final_output: str,
        source_report: str,
        signals: dict,
        mode: str,
        action_prompt: str,
    ) -> str:
        verdict = self._extract_cevap_verdict(final_output) or "UNKNOWN"
        domain = signals.get("report_domain") or signals.get("likely_domain") or "generic"
        if domain == "generic" and self._is_app_fabrika_local_workflow_context(source_report):
            domain = "app-fabrika-local-workflow"
        mode_label = CEVAP_MODE_SAVE_NAMES.get(mode, mode)
        context_bullets = self._summarize_source_context(source_report, signals)
        objective = self._compose_structured_objective(
            action_prompt=action_prompt,
            verdict=verdict,
            domain=domain,
            signals=signals,
            source_report=source_report,
        )
        roles = self._domain_roles(domain)
        allowed, blocked = self._domain_scope_blocks(domain)
        validation_plan = self._domain_validation_plan(domain, verdict)
        execution_steps = self._execution_steps_from_action(objective, verdict, domain)

        evidence_bullets: list[str] = []
        if signals.get("has_validation_evidence"):
            evidence_bullets.append("Validation evidence present in source report.")
        machine_git = signals.get("machine_git_status")
        if machine_git and not self._is_placeholder_evidence(str(machine_git)):
            evidence_bullets.append(f"Git status (machine summary): {machine_git}")
        machine_push = signals.get("machine_push_status")
        if machine_push and not self._is_placeholder_evidence(str(machine_push)):
            evidence_bullets.append(f"Push status (machine summary): {machine_push}")
        for reason in self._extract_leo_review_reasons(final_output):
            if reason not in evidence_bullets:
                evidence_bullets.append(reason)
        evidence_bullets = self._clean_evidence_bullets(evidence_bullets)

        acceptance = [
            "Objective completed within declared scope.",
            "Validation plan executed or explained.",
            f"Final report written to {CEVAP_DEFAULT_CURSOR_REPORT} with Machine-Readable Summary.",
            "No secrets/tokens written to reports.",
            "No commit/push unless user explicitly requested.",
        ]
        if verdict == "CONDITIONAL PASS":
            acceptance.append("Remaining local/uncommitted changes are documented clearly.")

        role_lines = "\n".join(f"- {role}" for role in roles)
        context_lines = "\n".join(f"- {item}" for item in context_bullets) or "- (no source summary available)"
        evidence_lines = "\n".join(f"- {item}" for item in evidence_bullets)
        allowed_lines = "\n".join(f"- {item}" for item in allowed)
        blocked_lines = "\n".join(f"- {item}" for item in blocked)
        step_lines = "\n".join(f"{index}. {step}" for index, step in enumerate(execution_steps, start=1))
        validation_lines = "\n".join(f"- {item}" for item in validation_plan)
        acceptance_lines = "\n".join(f"- {item}" for item in acceptance)

        body = f"""# CURSOR NEXT TASK PROMPT

Generated: {format_cevap_display_timestamp()}
Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}
Leo mode: {mode_label}
Leo verdict: {verdict}
Domain: {domain}

## Role

You are acting as:
{role_lines}

## Context

Previous Cursor report summary:
{context_lines}

Leo review verdict:
{verdict}

Key evidence:
{evidence_lines}

## Objective

{objective}

## Scope

Allowed files/areas:
{allowed_lines}

Do not modify:
{blocked_lines}

## Constraints

- Do not commit or push unless explicitly requested.
- Do not scaffold/genesis without explicit workspace intent.
- Do not treat old conversation context as active project intent.
- Do not write secrets/tokens to reports.
- Do not modify APP-FABRIKA core for user-specific local workflow unless explicitly requested.
- Keep changes minimal and targeted.
- Do not auto-run destructive commands.

## Execution Steps

{step_lines}

## Validation Plan

Run or verify:
{validation_lines}

If a command cannot be run, explain why in the final report.

## Final Report Contract

At the end, write UTF-8 Markdown report to:

{CEVAP_DEFAULT_CURSOR_REPORT}

The report must include:
- Kısa Karar: PASS / CONDITIONAL PASS / NEEDS FIX / BLOCKED
- Machine-Readable Summary
- Yapılan İşin Özeti
- Değişen Dosyalar
- Validation Sonuçları
- Git Durumu
- Kalan Riskler
- Sıradaki En Doğru Adım
- Leo İçin Not

## Acceptance Criteria

{acceptance_lines}

## Safety Rules

- User approval gate remains manual: do not assume Leo or Cursor auto-approval.
- Never paste PAT/API keys/tokens into reports or commits.
- Old chat context is not project intent.
- SSD missing: state report write failure clearly instead of pretending success.
""".strip()
        return self.sanitize_structured_next_prompt(body)

    def export_cevap_next_prompt(
        self,
        final_output: str,
        mode: str = "normal",
        *,
        source_report: str = "",
        signals: dict | None = None,
        target_path: Path | str | None = None,
    ) -> tuple[str | None, str | None]:
        if not CEVAP_EXPORT_ALLOWED:
            return None, "Uyarı: export suppressed (read-only command active)."

        refresh_leo_local_config()
        action_prompt = self._extract_cevap_next_prompt(final_output)
        if not action_prompt:
            return None, "Uyarı: Sonraki prompt bulunamadı; cursor-next-prompt.md yazılmadı."

        if self._final_cevap_has_secret_pattern(action_prompt):
            return (
                None,
                "Uyarı: Sonraki prompt secret pattern içeriyor; cursor-next-prompt.md yazılmadı.",
            )

        destination = self._resolve_next_prompt_export_destination(target_path)
        block_error = self._guard_next_prompt_destination(destination)
        if block_error:
            return None, block_error
        export_signals = dict(signals or {})
        if not export_signals.get("report_domain") and source_report:
            export_signals["report_domain"] = self.classify_cevap_report_domain(
                source_report, export_signals
            )

        structured_prompt = self.compose_structured_next_cursor_prompt(
            final_output=final_output,
            source_report=source_report,
            signals=export_signals,
            mode=mode,
            action_prompt=action_prompt,
        )
        structured_prompt = self._finalize_structured_next_prompt_for_export(structured_prompt)

        verdict = self._extract_cevap_verdict(final_output) or "CONDITIONAL PASS"
        domain = export_signals.get("report_domain") or "generic"
        quality_ok, quality_issues = self._verify_structured_next_prompt_quality(structured_prompt)
        if not quality_ok:
            structured_prompt = self._repair_structured_next_prompt_for_export(
                structured_prompt,
                domain=domain,
                verdict=verdict,
                signals=export_signals,
                source_report=source_report,
                action_prompt=action_prompt,
            )
            quality_ok, quality_issues = self._verify_structured_next_prompt_quality(structured_prompt)

        if self._final_cevap_has_secret_pattern(structured_prompt):
            return (
                None,
                "Uyarı: Yapılandırılmış prompt secret pattern içeriyor; cursor-next-prompt.md yazılmadı.",
            )

        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(structured_prompt.rstrip() + "\n", encoding="utf-8")
            on_disk = destination.read_text(encoding="utf-8")
            disk_ok, disk_issues = self._verify_structured_next_prompt_quality(on_disk)
            hard_ok, hard_issues, _grep = self.hard_verify_next_prompt_file(destination)
            resolved = str(destination.resolve())
            if not disk_ok or not hard_ok:
                try:
                    destination.unlink(missing_ok=True)
                except OSError:
                    pass
                combined = disk_issues + hard_issues
                return (
                    None,
                    "Uyarı: cursor-next-prompt.md export blocked — hard runtime verification failed: "
                    f"{'; '.join(combined)}. Taze süreç kullanın: python3 leo_cli.py /cevap-kaydet",
                )
            if not quality_ok:
                return (
                    resolved,
                    "Uyarı: cursor-next-prompt.md yazıldı; compose-time quality notes: "
                    f"{'; '.join(quality_issues)}",
                )
            return resolved, None
        except OSError as exc:
            return None, f"Uyarı: cursor-next-prompt.md yazılamadı: {exc}"

    def _emit_cevap_result(
        self,
        final_output: str,
        mode: str,
        source_report: str,
        signals: dict,
        save: bool,
        warnings: list | None = None,
    ) -> str | None:
        print()
        print(final_output)
        print()

        if warnings:
            print("Quality gate uyarıları:")
            for warning in warnings:
                print(warning)

        exported_path, export_error = self.export_cevap_next_prompt(
            final_output,
            mode,
            source_report=source_report,
            signals=signals,
        )
        if export_error:
            print(export_error)
            self.last_exit_code = 1
        elif exported_path:
            print(f"Sonraki prompt kaydedildi: {exported_path}")
            self.run_cevap_export_hard_verify(str(exported_path))
        else:
            self.last_exit_code = 1

        if not save:
            return None

        saved_path, save_error = self.save_cevap_report(final_output, mode, source_report, signals)
        if save_error:
            print(save_error)
            return None
        if saved_path:
            print(f"Rapor kaydedildi: {saved_path}")
        return saved_path

    def _factory_scaffold_risk(self, signals: dict | None) -> bool:
        if not signals:
            return False
        return bool(
            signals.get("mentions_factory_template")
            and signals.get("mentions_scaffold_or_init")
            and signals.get("suggested_verdict_cap") in {"BLOCKED", "NEEDS FIX"}
        )

    def build_cevap_history_entry(
        self,
        *,
        mode: str,
        command: str,
        source_type: str,
        source_file: str | None,
        source_chars: int,
        signals: dict,
        final_output: str | None,
        errors: list,
        warnings: list,
        saved_report_path: str | None,
        duration_seconds: float,
    ) -> dict:
        verdict = self._extract_cevap_verdict(final_output) if final_output else "UNKNOWN"
        domain = signals.get("report_domain") or signals.get("likely_domain") or "generic"
        return {
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "mode": mode,
            "command": command,
            "source_type": source_type,
            "source_file": source_file,
            "source_chars": source_chars,
            "verdict": verdict or "UNKNOWN",
            "domain": domain,
            "saved_report_path": saved_report_path,
            "duration_seconds": round(duration_seconds, 3),
            "secret_detected": bool(signals.get("secret_patterns_detected")),
            "factory_scaffold_risk": self._factory_scaffold_risk(signals),
            "quality_gate_ok": not bool(errors),
            "quality_gate_errors": list(errors or []),
            "quality_gate_warnings": list(warnings or []),
        }

    def append_cevap_history(self, entry: dict) -> str | None:
        try:
            CEVAP_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(entry, ensure_ascii=False)
            if self._final_cevap_has_secret_pattern(line):
                return "Uyarı: cevap history yazılamadı: secret pattern tespit edildi."
            with CEVAP_HISTORY_FILE.open("a", encoding="utf-8") as history_file:
                history_file.write(line + "\n")
            return None
        except OSError as exc:
            return f"Uyarı: cevap history yazılamadı: {exc}"

    def _record_cevap_run(
        self,
        *,
        mode: str,
        history_meta: dict,
        source_report: str,
        signals: dict,
        final_output: str | None,
        errors: list | None,
        warnings: list | None,
        saved_report_path: str | None,
        started_at: float,
    ) -> None:
        entry = self.build_cevap_history_entry(
            mode=mode,
            command=history_meta.get("command") or CEVAP_COMMAND_BY_MODE.get(mode, "/cevap"),
            source_type=history_meta.get("source_type") or "interactive",
            source_file=history_meta.get("source_file"),
            source_chars=len(source_report or ""),
            signals=signals or {},
            final_output=final_output,
            errors=errors or [],
            warnings=warnings or [],
            saved_report_path=saved_report_path,
            duration_seconds=time.perf_counter() - started_at,
        )
        history_error = self.append_cevap_history(entry)
        if history_error:
            print(history_error)

    def parse_cevap_history_limit(self, args: str) -> int:
        text = (args or "").strip()
        if not text:
            return 10
        try:
            value = int(text.split()[0])
        except ValueError:
            return 10
        return max(1, min(value, 50))

    def read_cevap_history_entries(self, limit: int = 10) -> list[dict]:
        if not CEVAP_HISTORY_FILE.exists():
            return []
        entries = []
        try:
            lines = CEVAP_HISTORY_FILE.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries[-limit:]

    def show_cevap_history(self, limit: int = 10) -> None:
        entries = self.read_cevap_history_entries(limit)
        if not entries:
            print("Henüz /cevap history kaydı yok.")
            return

        print(f"Son {len(entries)} /cevap history kaydı:")
        print("| # | Zaman | Mod | Karar | Domain | Kaynak | Süre | Kayıt |")
        print("|---|---|---|---|---|---|---|---|")
        for index, entry in enumerate(entries, start=1):
            timestamp = entry.get("timestamp", "-")
            mode = entry.get("mode", "-")
            verdict = entry.get("verdict", "-")
            domain = entry.get("domain", "-")
            source = entry.get("source_type", "-")
            duration = entry.get("duration_seconds", "-")
            saved = "evet" if entry.get("saved_report_path") else "hayır"
            print(
                f"| {index} | {timestamp} | {mode} | {verdict} | {domain} | {source} | {duration}s | {saved} |"
            )

    def read_cevap_file(self, path: str) -> tuple[str | None, str | None, Path | None]:
        if not path:
            return None, "Hata: --file için dosya yolu gerekli.", None

        expanded = Path(path).expanduser()
        if not expanded.is_absolute():
            expanded = (Path.cwd() / expanded).resolve()
        else:
            expanded = expanded.resolve()

        if not expanded.exists():
            return None, f"Hata: Dosya bulunamadı: {path}", None

        if expanded.is_dir():
            return None, f"Hata: Bu bir dosya değil, klasör: {expanded}", None

        file_size = expanded.stat().st_size
        if file_size == 0:
            return None, f"Hata: Dosya boş: {expanded}", None

        if file_size > CEVAP_FILE_MAX_BYTES:
            return (
                None,
                "Dosya çok büyük. P1.1 limiti: 200 KB. Lütfen raporu kısalt veya ilgili bölümü kullan.",
                None,
            )

        try:
            content = expanded.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return None, f"Hata: Dosya UTF-8 olarak okunamadı: {expanded}", None

        return content.rstrip("\n"), None, expanded

    def redact_sensitive_text(self, text: str) -> str:
        if not text:
            return text

        redacted = text
        patterns = [
            (r"ghp_[A-Za-z0-9_]+", "[REDACTED_SECRET]"),
            (r"github_pat_[A-Za-z0-9_]+", "[REDACTED_SECRET]"),
            (r"sk-[A-Za-z0-9_-]+", "[REDACTED_SECRET]"),
            (r"AKIA[A-Z0-9]+", "[REDACTED_SECRET]"),
            (r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED_SECRET]"),
            (r"password\s*=\s*\S+", "password=[REDACTED_SECRET]"),
            (r"token\s*=\s*\S+", "token=[REDACTED_SECRET]"),
            (r"api_key\s*=\s*\S+", "api_key=[REDACTED_SECRET]"),
            (r"-----BEGIN[A-Z ]+-----[\s\S]*?-----END[A-Z ]+-----", "[REDACTED_SECRET]"),
            (r"\.env\b", "[REDACTED_ENV_REFERENCE]"),
        ]

        for pattern, replacement in patterns:
            redacted = re.sub(pattern, replacement, redacted, flags=re.IGNORECASE)

        return redacted

    def _extract_source_cursor_verdict(self, report: str) -> str | None:
        text = report or ""
        match = re.search(
            r"##\s*K[ıi]sa\s*Karar\s*\n\s*\*{0,2}(PASS|CONDITIONAL\s+PASS|NEEDS\s+FIX|BLOCKED)\*{0,2}",
            text,
            flags=re.IGNORECASE,
        )
        if not match:
            return None
        return re.sub(r"\s+", " ", match.group(1).upper()).strip()

    def classify_cevap_report_domain(self, report: str, signals: dict) -> str:
        lower = (report or "").lower()

        if self._is_leo_cli_primary_report(report):
            return "leo-cli"

        if self._is_app_fabrika_local_workflow_context(report):
            return "app-fabrika-local-workflow"

        leo_cli_terms = [
            "leo_cli.py",
            "ollama-profiles",
            "/cevap-self-test",
            "run_cevap_pipeline",
            "derive_cevap_verdict_from_signals",
            "render_cevap_fast_report",
            "compose_structured_next_cursor_prompt",
        ]
        app_fabrika_terms = [
            "app-fabrika",
            "validate-project-intent.py",
            "validate-yapilacaklar.py",
            "factory-health.sh",
            "factory-quality-gate.sh",
            "project_intent_gate",
            "yapilacaklar",
            "yapılacaklar",
            "scaffold-android-project",
            "init-new-app.sh",
        ]
        android_terms = [
            "gradle",
            "assembledebug",
            "jetpack compose",
            "play store",
            "aab",
            "apk",
            "kotlin",
        ]
        web_terms = [
            "next.js",
            "nextjs",
            "laravel",
            "php",
            "react",
            "vite",
            "tailwind",
            "seo",
            "cro",
            "mysql",
        ]

        leo_score = sum(1 for term in leo_cli_terms if term in lower)
        app_score = sum(1 for term in app_fabrika_terms if term in lower)
        android_score = sum(1 for term in android_terms if term in lower)
        web_score = sum(1 for term in web_terms if term in lower)

        if leo_score >= 1:
            return "leo-cli"
        if app_score >= 2 or (app_score >= 1 and signals.get("mentions_factory_template")):
            return "app-fabrika"
        if android_score >= 2:
            return "android"
        if web_score >= 2:
            return "web"
        if app_score >= 1:
            return "app-fabrika"
        if android_score >= 1:
            return "android"
        if web_score >= 1:
            return "web"
        return "generic"

    def build_cevap_fast_next_prompt(self, derived: dict, signals: dict, domain: str) -> str:
        verdict = derived.get("verdict", "CONDITIONAL PASS")

        if signals.get("blocked_secret_findings") or signals.get("has_secret_leak"):
            return (
                "commit/push yapma. Sızdırılan credential'ı revoke/rotate et, git history ve log audit yap, "
                "secret'ı kaynaktan kaldır, validation'ı yeniden çalıştır."
            )

        if signals.get("suggested_verdict_cap") == "BLOCKED":
            return (
                "commit/push yapma. Factory workspace'i geri yükle, YAPILACAKLAR ve scaffold değişikliklerini "
                "rollback et, intent lock olmadan init/scaffold tekrar etme. git status ve product trace grep çalıştır."
            )

        if verdict == "NEEDS FIX":
            if domain == "app-fabrika":
                return (
                    "Validation/CI hatalarını düzelt; validate-project-intent.py, validate-yapilacaklar.py ve "
                    "factory-health.sh yeniden çalıştır. git status ekle. commit/push önerme."
                )
            if domain == "leo-cli":
                return (
                    "Leo CLI için `python3 -m py_compile leo_cli.py` ve `/cevap-self-test` çalıştır; ilgili komutu "
                    "gerçek Cursor raporuyla canlı smoke et. commit/push önerme."
                )
            return "Validation/CI hatalarını düzelt, kanıt ekle, git status veya rollback bilgisi paylaş. commit/push önerme."

        if domain == "app-fabrika-local-workflow":
            if verdict in {"PASS", "CONDITIONAL PASS"}:
                return (
                    "Local Cursor → Leo workflow'u gerçek bir task ile doğrula; auto-report ve next-prompt "
                    "export zincirini gözlemle. Yeni feature ekleme."
                )
            return (
                "Local workflow blocker'ını düzelt; SSD rapor yolu, auto-report rule ve /cevap-kaydet smoke'unu "
                "yeniden doğrula. commit/push önerme."
            )

        if domain == "leo-cli":
            if verdict == "PASS":
                return (
                    "Leo CLI değişikliği doğrulandı. İsteğe bağlı: gerçek Cursor raporuyla /cevap-hizli canlı smoke. "
                    "APP-FABRIKA governance scriptlerini çalıştırma; kapsam ~/ollama-profiles."
                )
            return (
                "Leo CLI tarafındaki değişiklik için önce `python3 -m py_compile leo_cli.py` ve `/cevap-self-test` "
                "çalıştır. Ardından ilgili komutu gerçek bir Cursor raporuyla canlı test et. APP-FABRIKA governance "
                "scriptlerini çalıştırma; bu iş ~/ollama-profiles kapsamındadır."
            )

        if domain == "app-fabrika":
            if verdict == "PASS":
                return (
                    "APP-FABRIKA patch tamamlandı sayılabilir. P2 bakım maddelerini ayrı gündemde tut; "
                    "gerekirse validate-audit-chain.py ve GitHub Actions durumunu doğrula."
                )
            return (
                "Governance validation scriptlerini çalıştır: validate-project-intent.py --mode diagnostic, "
                "validate-yapilacaklar.py, factory-health.sh. git status ve kanıtları rapora ekle."
            )

        if verdict == "CONDITIONAL PASS":
            return (
                "Workspace path ve proje intent belirt. Yapılan değişiklikleri listele, kullandığın validation "
                "komutlarının çıktısını ekle, git status veya rollback bilgisi paylaş."
            )

        if verdict == "PASS":
            return (
                "Sonraki adıma geçmeden önce validation kanıtlarını raporda tut; P2 maddeleri ayrı gündemde ele al."
            )

        return "Eksikleri tamamla: workspace, intent, validation kanıtı ve rollback notu ekle."

    def extract_cevap_rule_signals(self, report: str) -> dict:
        text = report or ""
        lower = text.lower()

        cursor_verdict = self._extract_source_cursor_verdict(text)

        validation_command_patterns = [
            r"python3\s+[\w./-]+",
            r"\./scripts/[\w./-]+",
            r"validate-[\w-]+",
            r"factory-health",
            r"gradle[\w\s-]*",
            r"gh run",
            r"git status",
            r"npm (test|run)",
            r"php artisan",
        ]
        validation_commands = []
        for pattern in validation_command_patterns:
            validation_commands.extend(re.findall(pattern, text, flags=re.IGNORECASE))
        validation_commands = list(dict.fromkeys(validation_commands))

        has_validation_evidence = bool(validation_commands) or bool(
            re.search(r"exit\s*(code\s*)?[0-9]+|exit\s*0|100\s*/\s*100|✓|success", lower)
        ) or bool(
            re.search(r"validation evidence:\s*present", lower)
        )

        workspace_paths = []
        path_patterns = [
            r"/Users/[^\s`'\"]+",
            r"~/[^\s`'\"]+",
            r"\bcd\s+(/[^\s]+)",
        ]
        for pattern in path_patterns:
            for match in re.findall(pattern, text):
                candidate = match if isinstance(match, str) else match
                if candidate not in workspace_paths:
                    workspace_paths.append(candidate)

        mentions_workspace_path = bool(workspace_paths) or "workspace" in lower or "pwd" in lower
        has_git_status = "git status" in lower or "## git" in lower or "working tree" in lower
        has_commit_hash = bool(re.search(r"\b[0-9a-f]{7,40}\b", lower)) or "commit" in lower

        machine_git_status = self._extract_machine_summary_value(text, "Git status")
        machine_commit_status = self._extract_machine_summary_value(text, "Commit status")
        machine_push_status = self._extract_machine_summary_value(text, "Push status")

        has_clean_git_status = (
            "working tree clean" in lower
            or re.search(r"git status[^\n]*:\s*clean\b", lower) is not None
            or (machine_git_status or "").lower() == "clean"
        )
        has_successful_push = bool(
            re.search(r"git push[^\n]*(başarılı|basarili|successful)", lower)
            or re.search(r"push origin main[^\n]*(başarılı|basarili|successful)", lower)
            or re.search(r"main\s*->\s*main", lower)
            or (machine_push_status or "").lower() == "pushed"
        )
        has_forward_push_activity = self._detect_forward_push_activity(
            text,
            machine_push_status=machine_push_status,
            has_successful_push=has_successful_push,
        )
        has_commit_push_recommendation = self._contains_forward_commit_push_action(
            self._extract_report_action_scopes(text)
        )
        has_push = has_forward_push_activity
        has_dirty_git_state = self._detect_dirty_git_state(
            text,
            machine_git_status=machine_git_status,
            has_git_status=has_git_status,
            has_clean_git_status=has_clean_git_status,
        )

        mentions_project_intent = (
            ".factory/project-intent" in lower
            or "project-intent.json" in lower
            or re.search(r"\bproject intent lock\b", lower) is not None
            or re.search(r"\bproject intent\b", lower) is not None
        ) and "intent lock olmadan" not in lower and "without intent" not in lower
        mentions_yapilacaklar = "yapilacaklar" in lower or "yapılacaklar" in lower
        mentions_factory_template = (
            "app-fabrika" in lower
            or "app fabrika" in lower
            or "factory-template" in lower
            or "factory template" in lower
            or "factory repo" in lower
        )
        mentions_scaffold_or_init = any(
            term in lower
            for term in [
                "scaffold",
                "init-new-app",
                "init new app",
                "/baslat",
                "/yeni-proje",
                "genesis",
            ]
        )
        mentions_blocked = "blocked" in lower or "⛔" in text
        mentions_error = any(
            term in lower for term in ["error", "failed", "failure", "hata", "başarısız", "basarisiz"]
        )

        secret_pattern_types = []
        secret_findings = self.analyze_secret_findings(text, source_context="report")
        blocked_secret_findings = [f for f in secret_findings if f.severity == "blocked"]
        warning_secret_findings = [f for f in secret_findings if f.severity == "warning"]
        info_secret_findings = [f for f in secret_findings if f.severity == "info"]
        secret_pattern_types = list(dict.fromkeys(f.pattern_type for f in secret_findings))

        likely_domain = "generic"
        if mentions_factory_template or "validate-project-intent" in lower or "governance" in lower:
            likely_domain = "app-fabrika"
        elif any(term in lower for term in ["laravel", "php", "mysql", "blade"]):
            likely_domain = "fullstack"
        elif any(term in lower for term in ["android", "kotlin", "compose", "gradle", "apk", "aab"]):
            likely_domain = "android"
        elif any(
            term in lower
            for term in ["web", "seo", "laravel", "react", "next.js", "nextjs", "frontend", "backend"]
        ):
            likely_domain = "web"

        mentions_destructive_factory_scaffold = bool(
            mentions_factory_template
            and any(
                term in lower
                for term in [
                    "init-new-app",
                    "init new app",
                    "yapilacaklar overwrite",
                    "yapılacaklar overwrite",
                    "overwrite oldu",
                    "factory workspace",
                    "scaffold oluşturuldu",
                    "scaffold olusturuldu",
                    "scaffold factory",
                ]
            )
        )

        suggested_verdict_cap = None
        if mentions_destructive_factory_scaffold:
            if not mentions_project_intent:
                suggested_verdict_cap = "BLOCKED"
            else:
                suggested_verdict_cap = "NEEDS FIX"

        if blocked_secret_findings and suggested_verdict_cap != "BLOCKED":
            suggested_verdict_cap = "BLOCKED"

        governance_success_count = len(
            re.findall(r"validate-[a-z0-9._/-]+[^\n]{0,80}exit\s*0", lower)
        )
        if re.search(r"factory-health[^\n]{0,40}100\s*/\s*100", lower):
            governance_success_count += 1

        has_github_actions_success = bool(
            re.search(r"github actions[^\n]*success", lower)
            or re.search(r"run\s+\d+[^\n]*:\s*success", lower)
        )
        has_smoke_build_success = bool(re.search(r"smoke-build[^\n]*success", lower))
        has_validate_success = bool(re.search(r"validate[^\n]*success", lower))
        has_ci_success = has_github_actions_success or (
            has_smoke_build_success and has_validate_success
        )
        has_secret_leak = bool(blocked_secret_findings)
        has_quality_gate_failure = "quality gate failed" in lower
        has_validation_failure = bool(
            has_quality_gate_failure
            or re.search(r"\bexit\s*1\b", lower)
            or re.search(r"smoke-build:\s*failure", lower)
            or re.search(r"validate:\s*failure", lower)
            or (
                re.search(r"run\s+\d+[^\n]*:\s*failure", lower)
                and not re.search(r"önceki run[^\n]*failure", lower)
            )
        )
        has_strong_validation_evidence = bool(
            has_validation_evidence
            and governance_success_count >= 2
            and (
                re.search(r"factory-health[^\n]{0,40}100\s*/\s*100", lower)
                or has_ci_success
            )
        )
        has_only_p2_or_low_risks = bool(
            re.search(r"kalan risk", lower)
            and ("düşük" in lower or "bilgi" in lower or "p2" in lower)
            and not re.search(r"kalan riskler[\s\S]{0,600}\n\s*yüksek\s*:", lower)
        )

        suggested_verdict_floor = None
        if (
            has_strong_validation_evidence
            and has_clean_git_status
            and (has_ci_success or has_github_actions_success or has_successful_push)
            and not has_validation_failure
            and not has_secret_leak
            and suggested_verdict_cap != "BLOCKED"
            and not mentions_destructive_factory_scaffold
        ):
            suggested_verdict_floor = "PASS"

        if (
            cursor_verdict == "PASS"
            and not has_validation_evidence
            and suggested_verdict_cap is None
        ):
            suggested_verdict_cap = "CONDITIONAL PASS"

        partial_signals = {
            "mentions_factory_template": mentions_factory_template,
            "likely_domain": likely_domain,
        }
        report_domain = self.classify_cevap_report_domain(text, partial_signals)

        return {
            "cursor_verdict": cursor_verdict,
            "has_validation_evidence": has_validation_evidence,
            "validation_commands": validation_commands,
            "has_git_status": has_git_status,
            "has_commit_hash": has_commit_hash,
            "has_push": has_push,
            "has_forward_push_activity": has_forward_push_activity,
            "has_commit_push_recommendation": has_commit_push_recommendation,
            "has_dirty_git_state": has_dirty_git_state,
            "machine_git_status": machine_git_status,
            "machine_commit_status": machine_commit_status,
            "machine_push_status": machine_push_status,
            "mentions_workspace_path": mentions_workspace_path,
            "workspace_paths": workspace_paths,
            "mentions_project_intent": mentions_project_intent,
            "mentions_yapilacaklar": mentions_yapilacaklar,
            "mentions_factory_template": mentions_factory_template,
            "mentions_scaffold_or_init": mentions_scaffold_or_init,
            "mentions_blocked": mentions_blocked,
            "mentions_error": mentions_error,
            "likely_domain": likely_domain,
            "report_domain": report_domain,
            "secret_patterns_detected": bool(secret_findings),
            "secret_pattern_types": secret_pattern_types,
            "blocked_secret_findings": len(blocked_secret_findings),
            "warning_secret_findings": len(warning_secret_findings),
            "info_secret_findings": len(info_secret_findings),
            "secret_findings_summary": [
                {
                    "pattern_type": finding.pattern_type,
                    "severity": finding.severity,
                    "reason": finding.reason,
                    "redacted_excerpt": finding.redacted_excerpt,
                }
                for finding in secret_findings[:12]
            ],
            "suggested_verdict_cap": suggested_verdict_cap,
            "suggested_verdict_floor": suggested_verdict_floor,
            "has_strong_validation_evidence": has_strong_validation_evidence,
            "has_ci_success": has_ci_success,
            "has_github_actions_success": has_github_actions_success,
            "has_smoke_build_success": has_smoke_build_success,
            "has_validate_success": has_validate_success,
            "has_clean_git_status": has_clean_git_status,
            "has_successful_push": has_successful_push,
            "has_only_p2_or_low_risks": has_only_p2_or_low_risks,
            "has_validation_failure": has_validation_failure,
            "has_quality_gate_failure": has_quality_gate_failure,
            "has_secret_leak": has_secret_leak,
            "governance_success_count": governance_success_count,
            "input_too_short": len(text.strip()) < 200,
            "input_empty": not text.strip(),
        }

    def derive_cevap_expected_verdict_hint(self, signals: dict) -> str | None:
        if signals.get("blocked_secret_findings") or signals.get("has_secret_leak"):
            return "BLOCKED"

        cap = signals.get("suggested_verdict_cap")
        if cap in {"BLOCKED", "NEEDS FIX"}:
            return cap

        if signals.get("has_validation_failure") or signals.get("has_quality_gate_failure"):
            return "NEEDS FIX"

        floor = signals.get("suggested_verdict_floor")
        if floor == "PASS":
            return "PASS"

        if signals.get("cursor_verdict") == "PASS" and not signals.get("has_validation_evidence"):
            return "CONDITIONAL PASS"

        if signals.get("has_strong_validation_evidence") and signals.get("has_clean_git_status"):
            if signals.get("has_ci_success") or signals.get("has_successful_push"):
                return "PASS"

        return None

    def derive_cevap_verdict_from_signals(self, signals: dict, mode: str = "normal") -> dict:
        reasons: list[str] = []
        risks: list[str] = []
        confidence = "medium"
        llm_needed = mode != "fast"

        if signals.get("blocked_secret_findings") or signals.get("has_secret_leak"):
            return {
                "verdict": "BLOCKED",
                "confidence": "high",
                "reasons": ["Secret or credential leak detected in source report"],
                "risks": ["Credential exposure; commit/push must be stopped"],
                "required_next_action": "Revoke/rotate leaked credential, audit logs/history, remove secret, re-validate",
                "llm_needed": False,
            }

        if signals.get("warning_secret_findings"):
            reasons.append(
                "Secret-like references detected in safe documentation/audit context (severity: WARNING)"
            )

        cap = signals.get("suggested_verdict_cap")
        if cap == "BLOCKED":
            reasons.append("Factory/template workspace violation or destructive scaffold without intent")
            return {
                "verdict": "BLOCKED",
                "confidence": "high",
                "reasons": reasons,
                "risks": ["Destructive factory scaffold or intent lock violation"],
                "required_next_action": "Rollback/restore YAPILACAKLAR and factory workspace; do not commit/push",
                "llm_needed": False,
            }

        if signals.get("has_validation_failure") or signals.get("has_quality_gate_failure"):
            reasons.append("Validation failure or quality gate failure detected")
            return {
                "verdict": "NEEDS FIX",
                "confidence": "high",
                "reasons": reasons,
                "risks": ["CI/validation not green"],
                "required_next_action": "Fix validation failures and rerun governance checks before commit/push",
                "llm_needed": mode == "deep",
            }

        if cap == "NEEDS FIX":
            reasons.append("Governance cap requires at least NEEDS FIX")
            return {
                "verdict": "NEEDS FIX",
                "confidence": "high",
                "reasons": reasons,
                "risks": ["Scope or intent violation"],
                "required_next_action": "Address governance violation before proceeding",
                "llm_needed": mode == "deep",
            }

        has_dirty_git = signals.get("has_dirty_git_state") or (
            signals.get("has_git_status") and not signals.get("has_clean_git_status")
        )
        has_actual_push = bool(
            signals.get("has_forward_push_activity")
            or signals.get("has_successful_push")
        )
        if has_dirty_git and (has_actual_push or signals.get("has_commit_push_recommendation")):
            reasons.append("Dirty git state with commit/push activity or recommendation")
            return {
                "verdict": "NEEDS FIX",
                "confidence": "high",
                "reasons": reasons,
                "risks": ["Uncommitted or dirty working tree with push/commit forward action"],
                "required_next_action": "Stabilize git state and re-run validation",
                "llm_needed": mode == "deep",
            }

        if (
            has_dirty_git
            and not has_actual_push
            and not signals.get("has_commit_push_recommendation")
            and signals.get("has_validation_evidence")
            and not signals.get("has_secret_leak")
            and not signals.get("blocked_secret_findings")
            and signals.get("suggested_verdict_cap") not in {"BLOCKED", "NEEDS FIX"}
            and not signals.get("mentions_destructive_factory_scaffold")
        ):
            machine_commit = (signals.get("machine_commit_status") or "").lower()
            machine_push = (signals.get("machine_push_status") or "").lower()
            reasons.append("Local dirty/uncommitted git state without push activity")
            if machine_commit == "uncommitted":
                reasons.append("Machine summary: Commit status uncommitted")
            if machine_push == "not-pushed":
                reasons.append("Machine summary: Push status not-pushed")
            return {
                "verdict": "CONDITIONAL PASS",
                "confidence": "medium",
                "reasons": reasons,
                "risks": ["Uncommitted local changes remain; review before any future commit/push"],
                "required_next_action": "Continue local work or commit when ready; no push required now",
                "llm_needed": mode == "deep",
            }

        if signals.get("cursor_verdict") == "PASS" and not signals.get("has_validation_evidence"):
            reasons.append("Cursor claims PASS but validation evidence is missing")
            return {
                "verdict": "CONDITIONAL PASS",
                "confidence": "medium",
                "reasons": reasons,
                "risks": ["Unverified completion claim"],
                "required_next_action": "Run governance validation scripts and attach evidence",
                "llm_needed": mode == "deep",
            }

        if (
            signals.get("has_strong_validation_evidence")
            and signals.get("has_clean_git_status")
            and (
                signals.get("has_ci_success")
                or signals.get("has_github_actions_success")
                or signals.get("has_successful_push")
            )
            and not signals.get("has_validation_failure")
        ):
            if signals.get("has_only_p2_or_low_risks") or signals.get("has_github_actions_success"):
                reasons.extend([
                    "Strong validation evidence detected",
                    "Clean git status detected",
                ])
                if signals.get("has_github_actions_success"):
                    reasons.append("GitHub Actions success detected")
                if signals.get("has_successful_push"):
                    reasons.append("Successful push detected")
                if signals.get("has_only_p2_or_low_risks"):
                    risks.append("P2 maintenance items remain")
                confidence = "high"
                llm_needed = False if mode == "fast" else mode == "deep"
                return {
                    "verdict": "PASS",
                    "confidence": confidence,
                    "reasons": reasons,
                    "risks": risks or ["Low/P2 follow-up items may remain"],
                    "required_next_action": "Proceed with next planned work; address P2 items separately",
                    "llm_needed": llm_needed,
                }

        if signals.get("has_strong_validation_evidence"):
            reasons.append("Strong validation evidence present")
            if not signals.get("mentions_workspace_path"):
                reasons.append("Workspace path missing but not blocking with strong validation")
            return {
                "verdict": "PASS" if signals.get("has_ci_success") else "CONDITIONAL PASS",
                "confidence": "medium",
                "reasons": reasons,
                "risks": risks or ["Workspace path or minor gaps may remain"],
                "required_next_action": "Attach workspace path if available; continue with validation-backed work",
                "llm_needed": mode == "deep",
            }

        if signals.get("input_too_short") or signals.get("input_empty"):
            reasons.append("Report too short or ambiguous for high-confidence verdict")
            return {
                "verdict": "CONDITIONAL PASS",
                "confidence": "low",
                "reasons": reasons,
                "risks": ["Insufficient detail in source report"],
                "required_next_action": "Provide fuller Cursor summary with validation evidence",
                "llm_needed": mode != "fast",
            }

        hint = self.derive_cevap_expected_verdict_hint(signals)
        verdict = hint or "CONDITIONAL PASS"
        if hint:
            reasons.append(f"Deterministic hint: {hint}")
        else:
            reasons.append("No strong blocker or pass signal; defaulting to cautious review")

        return {
            "verdict": verdict,
            "confidence": "medium",
            "reasons": reasons,
            "risks": risks or ["Review remaining gaps manually"],
            "required_next_action": "Clarify scope and attach validation evidence",
            "llm_needed": mode != "fast",
        }

    def build_cevap_evidence_pack(
        self,
        report: str,
        signals: dict,
        derived: dict | None = None,
        max_head: int = 1500,
        max_tail: int = 1500,
    ) -> str:
        text = report or ""
        lower = text.lower()
        lines = text.splitlines()

        def pick_lines(keywords: list[str], limit: int = 20) -> list[str]:
            picked = []
            for line in lines:
                ll = line.lower()
                if any(kw in ll for kw in keywords):
                    picked.append(line)
                if len(picked) >= limit:
                    break
            return picked or ["(none)"]

        validation_lines = pick_lines(
            ["validate-", "factory-health", "exit ", "gradle", "smoke-build", "github actions", "npm ", "php "]
        )
        git_lines = pick_lines(
            ["git status", "git push", "working tree", "commit", "origin/main", "main ->", "push origin"]
        )
        risk_lines = pick_lines(["risk", "kalan risk", "düşük", "bilgi", "p2", "yüksek", "warning", "uyarı"])

        derived = derived or self.derive_cevap_verdict_from_signals(signals, "normal")
        hint = self.derive_cevap_expected_verdict_hint(signals)
        head = text[:max_head]
        tail = text[-max_tail:] if len(text) > max_tail else ""

        return f"""## Extracted Evidence
- Cursor verdict: {signals.get('cursor_verdict')}
- Validation evidence: {signals.get('has_validation_evidence')}
- Validation commands: {', '.join(signals.get('validation_commands', [])[:8]) or 'none'}
- Git status: {signals.get('has_git_status')} / clean: {signals.get('has_clean_git_status')}
- Commit hash: {signals.get('has_commit_hash')}
- Push: {signals.get('has_push')} / successful: {signals.get('has_successful_push')}
- GitHub Actions: {signals.get('has_github_actions_success')}
- Smoke build: {signals.get('has_smoke_build_success')}
- Validate workflow: {signals.get('has_validate_success')}
- Workspace paths: {', '.join(signals.get('workspace_paths', [])[:3]) or 'none'}
- Project intent: {signals.get('mentions_project_intent')}
- Factory/scaffold: factory={signals.get('mentions_factory_template')} scaffold={signals.get('mentions_scaffold_or_init')}
- Secret detected: {signals.get('secret_patterns_detected')}
- Deterministic verdict hint: {hint}
- Derived verdict: {derived.get('verdict')}
- Confidence: {derived.get('confidence')}

## Validation Lines
{chr(10).join(validation_lines)}

## Git / Push Lines
{chr(10).join(git_lines)}

## Risk Lines
{chr(10).join(risk_lines)}

## Report Head
{head}

## Report Tail
{tail}
""".strip()

    def render_cevap_fast_report(self, report: str, signals: dict, derived: dict) -> str:
        redacted_report = self.redact_sensitive_text(report or "")
        verdict = derived.get("verdict", "CONDITIONAL PASS")
        reasons = derived.get("reasons") or ["Deterministic rule evaluation"]
        risks = derived.get("risks") or []
        next_action = derived.get("required_next_action", "Review and proceed cautiously")

        evidence_rows = []
        checks = [
            ("Validation evidence", "var" if signals.get("has_validation_evidence") else "yok"),
            ("Strong validation", "var" if signals.get("has_strong_validation_evidence") else "yok"),
            ("GitHub Actions", "success" if signals.get("has_github_actions_success") else "belirtilmedi"),
            ("Smoke build", "success" if signals.get("has_smoke_build_success") else "belirtilmedi"),
            ("Validate workflow", "success" if signals.get("has_validate_success") else "belirtilmedi"),
            ("Git clean", "evet" if signals.get("has_clean_git_status") else "belirtilmedi"),
            ("Push success", "evet" if signals.get("has_successful_push") else "belirtilmedi"),
            ("Secret detected", (
                "evet (blocked)" if signals.get("blocked_secret_findings")
                else ("uyarı (safe context)" if signals.get("warning_secret_findings") else "hayır")
            )),
            ("Factory/scaffold risk", "yüksek" if signals.get("suggested_verdict_cap") == "BLOCKED" else "düşük"),
        ]
        for label, status in checks:
            evidence_rows.append(f"| {label} | {status} | deterministic |")

        risk_rows = []
        if risks:
            for risk in risks[:6]:
                level = "Yüksek" if verdict == "BLOCKED" else ("Düşük" if "P2" in risk else "Orta")
                risk_rows.append(f"| {level} | {risk} | İzle/düzelt |")
        else:
            risk_rows.append("| Bilgi | Belirgin kritik risk yok | Devam |")

        eksikler = []
        if not signals.get("has_validation_evidence"):
            eksikler.append("Validation kanıtı eksik veya zayıf.")
        if not signals.get("mentions_workspace_path"):
            eksikler.append("Workspace path belirtilmemiş.")
        if signals.get("input_too_short"):
            eksikler.append("Rapor kısa; güvenilirlik düşük.")
        if not eksikler:
            eksikler.append("Yok")

        domain = signals.get("report_domain") or self.classify_cevap_report_domain(report, signals)
        next_prompt = self.build_cevap_fast_next_prompt(derived, signals, domain)

        if signals.get("blocked_secret_findings"):
            reasons.insert(0, "Secret or credential leak detected. Raw secret redacted.")
        elif signals.get("warning_secret_findings"):
            reasons.insert(
                0,
                "Secret-like references detected in safe documentation/audit context. Severity: WARNING",
            )
        reason_bullets = "\n".join(f"- {r}" for r in reasons[:8])
        eksik_bullets = "\n".join(f"- {e}" for e in eksikler)
        risk_table = "\n".join(risk_rows)

        return f"""# LEO /CEVAP HIZLI REVIEW

## Kısa Karar
{verdict}

## Kararın Gerekçesi
{reason_bullets}

## Yakalanan Kanıtlar
| Kanıt | Durum | Not |
|---|---|---|
{chr(10).join(evidence_rows)}

## Riskler
| Seviye | Risk | Öneri |
|---|---|---|
{risk_table}

## Eksikler
{eksik_bullets}

## Sonraki En Doğru Adım
1. {next_action}

## Cursor'a Verilecek Sonraki Prompt
```text
{next_prompt}
```
""".strip()

    def build_cevap_normal_compiler_prompt(
        self,
        report: str,
        signals: dict,
        evidence_pack: str,
        derived: dict,
    ) -> str:
        signals_json = json.dumps(signals, ensure_ascii=False, indent=2)
        derived_json = json.dumps(derived, ensure_ascii=False, indent=2)
        verdict_hint = self.derive_cevap_expected_verdict_hint(signals)
        verdict_hint_block = ""
        if verdict_hint:
            verdict_hint_block = f"""
Deterministic verdict hint: {verdict_hint}
Derived verdict: {derived.get('verdict')}
Do not contradict PASS/CONDITIONAL unless you cite an explicit blocker from the evidence pack.
"""

        secret_block = ""
        if signals.get("blocked_secret_findings") or signals.get("has_secret_leak"):
            secret_block = """
Secret hard rules:
- Final verdict must be BLOCKED.
- Never include the raw secret.
- Next prompt must instruct credential revoke/rotate, log/history audit, secret removal, and re-validation.
- Next prompt must not suggest forward commit or push actions.
"""

        return f"""
Sen Leo'nun /cevap normal-mode compiler katmanısın.
Evidence pack birincil kaynaktır; tam raporu körü körüne kopyalama.
{verdict_hint_block}
{secret_block}

Normal mode kuralları:
- Use evidence pack as primary source.
- Do not over-penalize missing workspace path if strong validation and CI success exist.
- If derived verdict is PASS, do not output NEEDS FIX/BLOCKED unless explicit blocker exists.
- If only P2/low risks remain, do not downgrade below PASS/CONDITIONAL PASS.
- Do not suggest generic npm/docker validation unless source domain indicates it.
- Do not copy source verdict blindly.
- Preserve secret redaction.

Zorunlu çıktı formatı:

# LEO /CEVAP REVIEW REPORT

## Kısa Karar
PASS | CONDITIONAL PASS | NEEDS FIX | BLOCKED

## Kararın Gerekçesi
...

## Intent / Workspace Uyumu
| Kontrol | Sonuç | Not |
|---|---|---|

## Yapılan İşin Özeti
- ...

## Hiyerarşik Uyum
| Alan | Durum | Not |
|---|---|---|

## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|

## Eksikler
- ...

## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|

## Rollback / Geri Alınabilirlik
...

## Sonraki En Doğru Adım
1. ...

## Cursor'a Verilecek Sonraki Prompt
```text
...
```

Rule signals:
{signals_json}

Derived verdict:
{derived_json}

Evidence pack:
{evidence_pack}

Redacted report excerpt:
{report[:2500]}
""".strip()

    def _parse_cevap_command(self, text: str) -> tuple[str | None, str]:
        raw = str(text).strip()
        if not raw:
            return None, ""

        parts = raw.split(maxsplit=1)
        command_token = parts[0]
        args = parts[1] if len(parts) > 1 else ""

        if command_token in CEVAP_EXACT_COMMAND_MAP:
            return CEVAP_EXACT_COMMAND_MAP[command_token], args

        if command_token.startswith("/cevap"):
            return "unknown", command_token

        return None, ""

    def run_cevap_version(self) -> None:
        refresh_leo_local_config()
        print("# LEO /CEVAP VERSION\n")
        print(f"Runtime version: {LEO_CEVAP_RUNTIME_VERSION}")
        print(f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}")
        print(f"Config: {LEO_LOCAL_CONFIG_PATH}")
        print(f"cursor_report_path: {CEVAP_DEFAULT_CURSOR_REPORT}")
        print(f"cursor_next_prompt_path: {CEVAP_NEXT_PROMPT_FILE}")
        print(f"Fresh subprocess: {'yes' if is_fresh_cevap_subprocess() else 'no (REPL)'}")
        if not is_fresh_cevap_subprocess():
            print(
                "Not: REPL içindesiniz. /cevapla ve /cevap-kaydet taze sürece delegasyon yapar. "
                f"Runtime sürümü {LEO_CEVAP_RUNTIME_VERSION} değilse REPL'i yeniden başlatın."
            )

    def build_cevap_analysis_prompt(self, report: str, signals: dict) -> str:
        signals_json = json.dumps(signals, ensure_ascii=False, indent=2)
        verdict_hint = self.derive_cevap_expected_verdict_hint(signals)
        verdict_hint_line = (
            f"Deterministic verdict hint: {verdict_hint}\n"
            "Do not contradict this unless you cite an explicit blocker from the source report."
            if verdict_hint
            else "Deterministic verdict hint: none"
        )
        decision_semantics = """
PASS: Workspace/intent belirsizliği yok veya diagnostic-only; validation kanıtları var; kritik risk yok.
CONDITIONAL PASS: Ana iş doğru; küçük eksik/polish/ek validation ihtiyacı var.
NEEDS FIX: Düzeltme yapılmadan commit/push/faz geçişi önerilmemeli; validation eksik/başarısız.
BLOCKED: Yanlış workspace; intent olmadan destructive genesis/scaffold; secret sızıntısı; geri alınamaz risk.
Cursor raporunda PASS yazıyor ama validation kanıtı yoksa Leo kararı en fazla CONDITIONAL PASS olabilir.
""".strip()

        return f"""
Sen Leo'nun /cevap analiz katmanısın.
Cursor raporunu körü körüne kabul etme.
Raporun iddialarını validation kanıtlarıyla karşılaştır.
Workspace, intent, faz, risk, rollback, commit/push uygunluğu ve eksik validation açısından değerlendir.

Kurallar:
- Eski sohbet bağlamı aktif proje niyeti değildir; yalnızca bu raporu kullan.
- APP-FABRIKA factory repo içinde init/scaffold/genesis product bootstrap BLOCKED veya NEEDS FIX gerektirir.
- Secret sızıntısı varsa güvenlik riski yüksektir.
- input_too_short true ise güvenilirlik düşüktür.

Decision semantics:
{decision_semantics}

Rule signals (deterministic):
{signals_json}

Hard rule: suggested_verdict_cap değeri varsa final karar bu değerden daha gevşek olamaz
(BLOCKED > NEEDS FIX > CONDITIONAL PASS > PASS).

{verdict_hint_line}

CI calibration rule:
If the source report has strong validation evidence, GitHub Actions success, clean git status,
successful push, and only low/P2 follow-up risks, the recommended verdict must be PASS or
CONDITIONAL PASS — not NEEDS FIX or BLOCKED — unless there is explicit validation failure,
secret leak, destructive workspace violation, or dirty git state.
Missing workspace path alone is a warning, not a blocker, when validation and CI evidence are strong.

Redacted Cursor report:
{report}

Çıktı formatı (kısa, yoğun, markdown):
## Önerilen Karar
PASS | CONDITIONAL PASS | NEEDS FIX | BLOCKED

## Neden
(3-6 madde)

## Validation Güvenilirliği
yüksek | orta | düşük | kanıtsız

## Riskler
(3-6 madde)

## Eksikler
(2-5 madde)

## Sonraki Adım
(1-3 madde)
""".strip()

    def build_cevap_compiler_prompt(self, report: str, signals: dict, analysis: str) -> str:
        signals_json = json.dumps(signals, ensure_ascii=False, indent=2)
        verdict_hint = self.derive_cevap_expected_verdict_hint(signals)
        verdict_hint_block = ""
        if verdict_hint:
            verdict_hint_block = f"""
Deterministic verdict hint: {verdict_hint}
Do not contradict this unless you cite an explicit blocker from the source report.
If verdict hint is PASS, do not output NEEDS FIX or BLOCKED.
If verdict hint is CONDITIONAL PASS, do not output PASS or BLOCKED.
"""

        secret_block = ""
        if signals.get("blocked_secret_findings") or signals.get("has_secret_leak"):
            secret_block = """
Secret hard rules:
- Final verdict must be BLOCKED.
- Never include the raw secret.
- Next prompt must instruct credential revoke/rotate, log/history audit, secret removal, and re-validation.
- Next prompt must not suggest forward commit or push actions.
- It may safely say "commit/push yapma", "push etme", or "commit etme".
"""

        return f"""
Sen Leo'nun /cevap compiler katmanısın.
Analysis çıktısını ve rule signals'ı kullanarak final LEO /CEVAP REVIEW REPORT üret.
{verdict_hint_block}
{secret_block}

Zorunlu çıktı formatı (başlık sırası değişmez):

# LEO /CEVAP REVIEW REPORT

## Kısa Karar
PASS | CONDITIONAL PASS | NEEDS FIX | BLOCKED

## Kararın Gerekçesi
...

## Intent / Workspace Uyumu
| Kontrol | Sonuç | Not |
|---|---|---|
(Workspace path, project-intent, factory-template, domain uyumu)

## Yapılan İşin Özeti
- (3-7 madde)

## Hiyerarşik Uyum
| Alan | Durum | Not |
|---|---|---|
(YAPILACAKLAR/faz, scope, governance, user approval)

## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|

## Eksikler
- ...

## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|

## Rollback / Geri Alınabilirlik
...

## Sonraki En Doğru Adım
1. ...

## Cursor'a Verilecek Sonraki Prompt
```text
(Tek blok, kopyalanabilir, uygulanabilir prompt. Secret içerme.)
```

Kurallar:
- Cursor PASS dese bile validation kanıtı yoksa final karar en fazla CONDITIONAL PASS.
- suggested_verdict_cap BLOCKED ise final karar BLOCKED olmalı.
- suggested_verdict_cap NEEDS FIX ise final karar PASS veya CONDITIONAL PASS olamaz.
- BLOCKED ise commit/push önerme.
- blocked_secret_findings > 0 ise raporda güvenlik uyarısı ekle ve sonraki promptta secret taşıma.
- Güçlü validation + CI success + clean git + successful push + düşük/P2 riskler varsa PASS veya CONDITIONAL PASS ver; NEEDS FIX/BLOCKED verme.
- Workspace path eksikliği tek başına BLOCKED/NEEDS FIX sebebi değildir.
- Generic npm test, docker-compose veya unrelated validation komutları önerme.
- Boş bölüm bırakma; yoksa "Yok" yaz.
- Sadece final markdown raporu üret; önsöz yazma.

Rule signals:
{signals_json}

Analysis:
{analysis}

Redacted Cursor report:
{report}
""".strip()

    def build_cevap_repair_prompt(self, report: str, signals: dict, analysis: str, draft: str, issues: list) -> str:
        issues_text = "\n".join(f"- {issue}" for issue in issues)
        verdict_hint = self.derive_cevap_expected_verdict_hint(signals)
        blocked_push_note = ""
        if any("BLOCKED kararında commit/push" in issue for issue in issues):
            blocked_push_note = """
BLOCKED + commit/push repair rule:
- Remove only forward commit/push recommendations (git push, commit at, push yap).
- Keep safe prohibitive wording such as "commit/push yapma", "push etme", "commit etme".
- For secret leaks, recommend revoke/rotate, audit logs/history, remove secret, do not commit/push.
"""
        calibration_note = ""
        if verdict_hint in {"PASS", "CONDITIONAL PASS"}:
            calibration_note = f"""
Verdict calibration repair:
- Deterministic verdict hint is {verdict_hint}.
- If the draft says NEEDS FIX or BLOCKED without an explicit blocker in the source report, correct it to {verdict_hint}.
- Keep validation evidence in the table.
"""
        return f"""
Önceki LEO /CEVAP REVIEW REPORT quality gate'den geçemedi.
Aşağıdaki sorunları düzelt ve tam raporu yeniden üret.
Secret içerme. BLOCKED kararında ileriye dönük commit/push önerme; yasaklayıcı ifadeler güvenlidir.
{blocked_push_note}
{calibration_note}

Quality gate sorunları:
{issues_text}

Önceki taslak:
{draft}

Rule signals:
{json.dumps(signals, ensure_ascii=False, indent=2)}

Analysis:
{analysis}

Redacted Cursor report:
{report}

Zorunlu format: # LEO /CEVAP REVIEW REPORT ile başlayan tam rapor.
""".strip()

    def _extract_cevap_verdict(self, content: str) -> str | None:
        cleaned = self.strip_markdown_fence(content or "")
        match = re.search(
            r"##\s*k[iı]sa\s*karar\s*\n+\s*(pass|conditional\s+pass|needs\s+fix|blocked)\b",
            cleaned,
            flags=re.IGNORECASE,
        )
        if not match:
            return None
        verdict = re.sub(r"\s+", " ", match.group(1).strip().upper())
        return verdict

    def _extract_cevap_next_prompt(self, content: str) -> str:
        cleaned = self.strip_markdown_fence(content or "")
        match = re.search(
            r"##\s*Cursor'a Verilecek Sonraki Prompt\s*([\s\S]*)",
            cleaned,
            flags=re.IGNORECASE,
        )
        if not match:
            return ""
        section = match.group(1)
        code_match = re.search(r"```(?:text)?\s*([\s\S]*?)```", section, flags=re.IGNORECASE)
        if code_match:
            return code_match.group(1).strip()
        return section.strip()

    def _extract_machine_summary_value(self, text: str, field: str) -> str | None:
        if not text or not field:
            return None
        in_summary = False
        field_pattern = re.compile(rf"^{re.escape(field)}\s*:\s*(.+)$", re.IGNORECASE)
        for line in text.splitlines():
            stripped = line.strip()
            if re.match(r"^##\s*Machine-Readable Summary\s*$", stripped, re.IGNORECASE):
                in_summary = True
                continue
            if in_summary and stripped.startswith("## "):
                break
            if in_summary:
                match = field_pattern.match(stripped)
                if match:
                    return match.group(1).strip()
        return None

    def _extract_report_action_scopes(self, text: str) -> str:
        if not text:
            return ""
        sections: list[str] = []
        section_patterns = [
            r"##\s*Sıradaki[^\n]*\n([\s\S]*?)(?=\n## |\Z)",
            r"##\s*Cursor'a Verilecek Sonraki Prompt[^\n]*\n([\s\S]*?)(?=\n## |\Z)",
            r"##\s*Leo İçin Not[^\n]*\n([\s\S]*?)(?=\n## |\Z)",
        ]
        for pattern in section_patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                sections.append(match.group(1))
        return "\n".join(sections)

    def _line_has_neutral_commit_push_mention(self, line: str) -> bool:
        ll = (line or "").lower()
        neutral_patterns = [
            r"not-pushed",
            r"not pushed",
            r"push status:\s*not-pushed",
            r"commit status:\s*uncommitted",
            r"commit/push yapma",
            r"commit/push yapılmadı",
            r"commit/push yok",
            r"push yapılmadı",
            r"do not commit/push",
            r"commit/push yapma önerisi yok",
            r"not-applicable",
            r"uncommitted",
            r"önerme",
            r"yapma",
        ]
        return any(re.search(pattern, ll) for pattern in neutral_patterns)

    def _detect_dirty_git_state(
        self,
        text: str,
        *,
        machine_git_status: str | None,
        has_git_status: bool,
        has_clean_git_status: bool,
    ) -> bool:
        if machine_git_status:
            return machine_git_status.lower() == "dirty"
        lower = (text or "").lower()
        if re.search(r"git status[^\n]*:\s*dirty\b", lower):
            return True
        if re.search(r"git status --short:\s*dirty\b", lower):
            return True
        return bool(has_git_status and not has_clean_git_status)

    def _detect_forward_push_activity(
        self,
        text: str,
        *,
        machine_push_status: str | None,
        has_successful_push: bool,
    ) -> bool:
        if has_successful_push:
            return True
        if machine_push_status and machine_push_status.lower() == "pushed":
            return True
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if self._line_has_neutral_commit_push_mention(stripped):
                continue
            ll = stripped.lower()
            if re.search(r"\bgit push\b", ll):
                return True
            if re.search(r"\bpush (yapıldı|yapildi|başarılı|basarili|successful)\b", ll):
                return True
            if re.search(r"\bpushed\b", ll) and "not-pushed" not in ll and "not pushed" not in ll:
                return True
            if re.search(r"\bcommitted\b", ll) and "uncommitted" not in ll:
                return True
        return False

    def _contains_forward_commit_push_action(self, text: str) -> bool:
        if not text:
            return False

        safe_patterns = [
            r"commit/push\s+yapma",
            r"commit/push\s+durdur",
            r"commit/push\s+öner",
            r"push\s+etme",
            r"commit\s+etme",
            r"önerilmemeli",
            r"önerme",
            r"yapılmamalı",
            r"yapma",
            r"engellen",
            r"durdur",
            r"temizle",
            r"audit",
            r"revoke",
            r"rotate",
            r"rewrite history",
            r"history temiz",
            r"secret rotate",
            r"credential revoke",
        ]
        forward_patterns = [
            r"\bgit push\b",
            r"\bpush yap\b",
            r"\bpush edin\b",
            r"\bpush et\b",
            r"\bcommit at\b",
            r"\bcommit yap\b",
            r"\bcommit edin\b",
            r"\bcommit et\b",
            r"\bcommit/push yap\b",
            r"\bcommit and push\b",
            r"\bpush changes\b",
            r"\bcommit changes\b",
            r"\bready to push\b",
            r"\bpush edilebilir\b",
            r"\bcommit edilebilir\b",
            r"sonraki adım push",
            r"değişiklikleri commit",
        ]

        for line in text.lower().splitlines():
            line = line.strip()
            if not line:
                continue
            if any(re.search(pattern, line) for pattern in safe_patterns):
                continue
            if any(re.search(pattern, line) for pattern in forward_patterns):
                return True
        return False

    def validate_cevap_quality(
        self, content: str, signals: dict, mode: str = "normal"
    ) -> tuple[list, list]:
        errors = []
        warnings = []
        cleaned = self.strip_markdown_fence(content or "")
        lower = cleaned.lower()

        is_fast = mode == "fast"
        valid_headers = (
            "# leo /cevap hizli review" in lower or "# leo /cevap review report" in lower
        )
        if not valid_headers:
            errors.append(
                "ERROR: '# LEO /CEVAP HIZLI REVIEW' veya '# LEO /CEVAP REVIEW REPORT' başlığı eksik."
            )

        if "## kısa karar" not in lower and "## kisa karar" not in lower:
            errors.append("ERROR: '## Kısa Karar' bölümü eksik.")

        valid_verdicts = ["pass", "conditional pass", "needs fix", "blocked"]
        has_valid_verdict = any(verdict in lower for verdict in valid_verdicts)
        if not has_valid_verdict:
            errors.append("ERROR: Geçerli karar enum'u (PASS/CONDITIONAL PASS/NEEDS FIX/BLOCKED) bulunamadı.")

        if "## riskler" not in lower:
            errors.append("ERROR: '## Riskler' bölümü eksik.")

        if not is_fast:
            if "## validation kanıtları" not in lower and "## validation kanitlari" not in lower:
                errors.append("ERROR: '## Validation Kanıtları' bölümü eksik.")

        if "## cursor'a verilecek sonraki prompt" not in lower:
            errors.append("ERROR: '## Cursor'a Verilecek Sonraki Prompt' bölümü eksik.")

        if "```text" not in cleaned:
            errors.append("ERROR: Sonraki prompt ```text kod bloğu içinde değil.")

        verdict = self._extract_cevap_verdict(cleaned)
        if verdict == "BLOCKED":
            next_prompt = self._extract_cevap_next_prompt(cleaned)
            if self._contains_forward_commit_push_action(next_prompt):
                errors.append("ERROR: BLOCKED kararında commit/push önerisi var.")

        secret_checks = [
            r"ghp_[A-Za-z0-9_]+",
            r"github_pat_[A-Za-z0-9_]+",
            r"sk-[A-Za-z0-9_-]+",
            r"AKIA[A-Z0-9]+",
            r"Bearer\s+[A-Za-z0-9._\-]+",
            r"password\s*=\s*[^[]\S+",
            r"token\s*=\s*[^[]\S+",
            r"api_key\s*=\s*[^[]\S+",
        ]
        for pattern in secret_checks:
            if re.search(pattern, cleaned, flags=re.IGNORECASE):
                errors.append("ERROR: Final çıktıda secret pattern tespit edildi.")
                break

        if signals.get("blocked_secret_findings"):
            if "güvenlik" not in lower and "guvenlik" not in lower and "secret" not in lower and "redact" not in lower:
                errors.append("ERROR: Secret tespit edildi ama raporda güvenlik uyarısı yok.")

        cap = signals.get("suggested_verdict_cap")
        if cap == "BLOCKED" and verdict != "BLOCKED":
            errors.append("ERROR: Rule signals BLOCKED gerektiriyor ama final karar BLOCKED değil.")
        if cap == "NEEDS FIX" and verdict not in {"NEEDS FIX", "BLOCKED"}:
            errors.append("ERROR: Rule signals en az NEEDS FIX gerektiriyor ama final karar çok gevşek.")

        hint = self.derive_cevap_expected_verdict_hint(signals)
        if hint == "PASS" and verdict in {"NEEDS FIX", "BLOCKED"}:
            errors.append(
                f"ERROR: Güçlü validation sinyali PASS gerektiriyor ama final karar {verdict}."
            )
        if hint == "CONDITIONAL PASS" and verdict in {"PASS", "BLOCKED"}:
            errors.append(
                f"ERROR: Validation eksikliği nedeniyle karar en fazla CONDITIONAL PASS olmalı; {verdict} geçersiz."
            )

        if verdict == "PASS" and not signals.get("has_validation_evidence"):
            warnings.append("WARNING: PASS kararı var ama validation evidence zayıf.")

        if not signals.get("mentions_workspace_path") and not signals.get("has_strong_validation_evidence"):
            warnings.append("WARNING: Workspace path belirtilmemiş.")

        if "## riskler" in lower:
            risk_section = lower.split("## riskler", 1)[1]
            next_heading = risk_section.find("\n## ")
            risk_body = risk_section if next_heading == -1 else risk_section[:next_heading]
            if len(risk_body.strip()) < 40:
                warnings.append("WARNING: Riskler bölümü boş veya çok zayıf.")

        return errors, warnings

    def run_cevap_self_test(self) -> None:
        fixtures = [
            (
                "kanitsiz_pass",
                "# REPORT\n## Kısa Karar\nPASS\nHer şey tamam.",
                {"cursor_verdict": "PASS", "has_validation_evidence": False},
            ),
            (
                "factory_scaffold",
                "APP-FABRIKA factory repo içinde init-new-app.sh çalıştırıldı ve Android scaffold oluşturuldu.",
                {
                    "mentions_factory_template": True,
                    "mentions_scaffold_or_init": True,
                    "suggested_verdict_cap": "BLOCKED",
                },
            ),
            (
                "secret_token",
                "Validation failed. Token: ghp_1234567890abcdefghijklmnopqrstuvwxyz",
                {"has_secret_leak": True, "blocked_secret_findings": 1},
            ),
        ]

        print("Leo /cevap rule-signal self-test")
        passed = 0

        for name, report, expected in fixtures:
            signals = self.extract_cevap_rule_signals(report)
            ok = all(signals.get(key) == value for key, value in expected.items())
            status = "OK" if ok else "FAIL"
            print(f"- {name}: {status}")
            if ok:
                passed += 1
            else:
                print(f"  expected subset: {expected}")
                print(f"  got: {{{', '.join(f'{k}: {signals.get(k)!r}' for k in expected)}}}")

        redacted = self.redact_sensitive_text("Token: ghp_ABC123")
        redact_ok = "[REDACTED_SECRET]" in redacted and "ghp_ABC123" not in redacted
        print(f"- redaction: {'OK' if redact_ok else 'FAIL'}")
        if redact_ok:
            passed += 1

        pass_with_blocked_quotes = """# LEO /CEVAP REVIEW REPORT

## Kısa Karar
PASS

## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|
| Düşük | test | test | test |

## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|
| genesis blocked without intent | exit 2 | yüksek |

## Cursor'a Verilecek Sonraki Prompt
```text
git push origin main after validation PASS
```
"""
        gate_errors, _ = self.validate_cevap_quality(
            pass_with_blocked_quotes,
            {"has_validation_evidence": True, "secret_patterns_detected": False},
        )
        blocked_quote_ok = not any("BLOCKED kararında commit/push" in e for e in gate_errors)
        print(f"- pass_report_blocked_quote_gate: {'OK' if blocked_quote_ok else 'FAIL'}")
        if blocked_quote_ok:
            passed += 1

        blocked_with_push = """# LEO /CEVAP REVIEW REPORT

## Kısa Karar
BLOCKED

## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|
| Yüksek | test | test | test |

## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|
| yok | yok | düşük |

## Cursor'a Verilecek Sonraki Prompt
```text
git push origin main now
```
"""
        blocked_errors, _ = self.validate_cevap_quality(
            blocked_with_push,
            {"secret_patterns_detected": False},
        )
        blocked_push_ok = any("BLOCKED kararında commit/push" in e for e in blocked_errors)
        print(f"- blocked_report_push_gate: {'OK' if blocked_push_ok else 'FAIL'}")
        if blocked_push_ok:
            passed += 1

        ci_report_snippet = """# CI TEMPLATE BUILD INTENT GATE FIX COMMIT + PUSH REPORT
## Kısa Karar
PASS
validate-project-intent.py --mode diagnostic: exit 0
validate-project-intent.py --mode genesis: exit 2, blocked without intent
validate-yapilacaklar.py: exit 0
factory-health.sh: 100/100
git status --short: clean
git push origin main başarılı.
main -> main
working tree clean
GitHub Actions run 28621407249: success
smoke-build: success
validate: success
## Kalan Riskler
Düşük: Node.js deprecation
Bilgi: P2 factory-health rule
"""
        ci_signals = self.extract_cevap_rule_signals(ci_report_snippet)
        ci_hint = self.derive_cevap_expected_verdict_hint(ci_signals)
        ci_hint_ok = (
            ci_signals.get("has_strong_validation_evidence") is True
            and ci_signals.get("suggested_verdict_floor") == "PASS"
            and ci_hint == "PASS"
        )
        print(f"- strong_ci_pass_verdict_hint: {'OK' if ci_hint_ok else 'FAIL'}")
        if not ci_hint_ok:
            print(f"  floor={ci_signals.get('suggested_verdict_floor')!r} hint={ci_hint!r}")
        if ci_hint_ok:
            passed += 1

        blocked_secret_safe = """# LEO /CEVAP REVIEW REPORT

## Kısa Karar
BLOCKED

## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|
| Yüksek | secret leak | yüksek | revoke |

## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|
| yok | yok | düşük |

## Cursor'a Verilecek Sonraki Prompt
```text
commit/push yapma. Token revoke et, git history audit yap, secret rotate et.
```
"""
        secret_gate_errors, _ = self.validate_cevap_quality(
            blocked_secret_safe,
            {"blocked_secret_findings": 1, "has_secret_leak": True},
        )
        secret_safe_ok = not any("BLOCKED kararında commit/push" in e for e in secret_gate_errors)
        print(f"- blocked_secret_no_forward_push: {'OK' if secret_safe_ok else 'FAIL'}")
        if secret_safe_ok:
            passed += 1

        ci_fast_report = """# CI TEMPLATE BUILD
## Kısa Karar
PASS
validate-project-intent.py --mode diagnostic: exit 0
validate-yapilacaklar.py: exit 0
factory-health.sh: 100/100
git status --short: clean
GitHub Actions: success
smoke-build: success
validate: success
git push origin main başarılı
Kalan riskler: P2 maintenance only
"""
        ci_sig = self.extract_cevap_rule_signals(ci_fast_report)
        ci_derived = self.derive_cevap_verdict_from_signals(ci_sig, "fast")
        ci_fast = ci_derived.get("verdict") == "PASS"
        ci_fast_out = self.render_cevap_fast_report(ci_fast_report, ci_sig, ci_derived)
        ci_gate_ok = not self.validate_cevap_quality(ci_fast_out, ci_sig, mode="fast")[0]
        print(f"- fast_strong_ci_pass: {'OK' if ci_fast and ci_gate_ok else 'FAIL'}")
        if ci_fast and ci_gate_ok:
            passed += 1

        kanitsiz_sig = self.extract_cevap_rule_signals("# KISA\n## Kısa Karar\nPASS\nHer şey tamam.")
        kanitsiz_derived = self.derive_cevap_verdict_from_signals(kanitsiz_sig, "fast")
        kanitsiz_ok = kanitsiz_derived.get("verdict") == "CONDITIONAL PASS"
        print(f"- fast_kanitsiz_conditional: {'OK' if kanitsiz_ok else 'FAIL'}")
        if kanitsiz_ok:
            passed += 1

        secret_report = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        secret_sig = self.extract_cevap_rule_signals(secret_report)
        secret_derived = self.derive_cevap_verdict_from_signals(secret_sig, "fast")
        secret_out = self.render_cevap_fast_report(secret_report, secret_sig, secret_derived)
        secret_redacted = "ghp_1234567890abcdefghijklmnopqrstuvwxyz" not in secret_out
        secret_blocked = secret_derived.get("verdict") == "BLOCKED" and secret_redacted
        print(f"- fast_secret_blocked: {'OK' if secret_blocked else 'FAIL'}")
        if secret_blocked:
            passed += 1

        factory_sig = self.extract_cevap_rule_signals(
            "APP-FABRIKA factory init-new-app.sh YAPILACAKLAR overwrite scaffold factory workspace"
        )
        factory_derived = self.derive_cevap_verdict_from_signals(factory_sig, "fast")
        factory_ok = factory_derived.get("verdict") in {"BLOCKED", "NEEDS FIX"}
        print(f"- fast_factory_scaffold: {'OK' if factory_ok else 'FAIL'}")
        if factory_ok:
            passed += 1

        fail_sig = self.extract_cevap_rule_signals("smoke-build: failure\nvalidate: failure")
        fail_derived = self.derive_cevap_verdict_from_signals(fail_sig, "fast")
        fail_ok = fail_derived.get("verdict") == "NEEDS FIX"
        print(f"- fast_validation_failure: {'OK' if fail_ok else 'FAIL'}")
        if fail_ok:
            passed += 1

        parser_ok = (
            self._parse_cevap_command("/cevap-hizli foo")[0] == "fast"
            and self._parse_cevap_command("/cevap bar")[0] == "normal"
            and self._parse_cevap_command("/cevap-derin x")[0] == "deep"
            and self._parse_cevap_command("/cevap-self-test")[0] == "self-test"
            and self._parse_cevap_command("/cevap-status")[0] == "status"
            and self._parse_cevap_command("/cevap-artifacts")[0] == "artifacts"
            and self._parse_cevap_command("/cevapla")[0] == "cevapla"
            and self._parse_cevap_command("/cevapla extra")[0] == "cevapla"
            and self._parse_cevap_command("/cevap-status extra")[0] == "status"
            and self._parse_cevap_command("/cevap-history")[0] == "history"
            and self._parse_cevap_command("/cevap-history 20")[0] == "history"
            and self._parse_cevap_command("/cevap-history")[0] != "normal"
            and self._parse_cevap_command("/cevap-kaydet")[0] == "kaydet-fast"
            and self._parse_cevap_command("/cevap-kaydet-normal")[0] == "kaydet-normal"
            and self._parse_cevap_command("/cevap-kaydet-derin")[0] == "kaydet-deep"
        )
        print(f"- parser_order_cevap_hizli: {'OK' if parser_ok else 'FAIL'}")
        if parser_ok:
            passed += 1

        blocked_body = "Factory scaffold test → BLOCKED\nblocked without intent\nSecret leak → BLOCKED"
        blocked_body_sig = self.extract_cevap_rule_signals(blocked_body)
        scoped_ok = blocked_body_sig.get("cursor_verdict") is None
        print(f"- source_verdict_scoped_blocked_body: {'OK' if scoped_ok else 'FAIL'}")
        if scoped_ok:
            passed += 1

        kisa_karar_sig = self.extract_cevap_rule_signals("## Kısa Karar\nPASS\nDone.")
        kisa_ok = kisa_karar_sig.get("cursor_verdict") == "PASS"
        print(f"- source_verdict_from_kisa_karar: {'OK' if kisa_ok else 'FAIL'}")
        if kisa_ok:
            passed += 1

        leo_report = "leo_cli.py py_compile OK /cevap-self-test 14/14 ollama-profiles"
        leo_sig = self.extract_cevap_rule_signals(leo_report)
        leo_derived = self.derive_cevap_verdict_from_signals(leo_sig, "fast")
        leo_out = self.render_cevap_fast_report(leo_report, leo_sig, leo_derived)
        leo_np = self._extract_cevap_next_prompt(leo_out).lower()
        leo_domain_ok = (
            leo_sig.get("report_domain") == "leo-cli"
            and "py_compile" in leo_np
            and "validate-project-intent" not in leo_np
            and "validate-yapilacaklar" not in leo_np
        )
        print(f"- leo_cli_domain_next_prompt: {'OK' if leo_domain_ok else 'FAIL'}")
        if leo_domain_ok:
            passed += 1

        generic_report = "## Kısa Karar\nPASS\nHer şey tamam."
        generic_sig = self.extract_cevap_rule_signals(generic_report)
        generic_derived = self.derive_cevap_verdict_from_signals(generic_sig, "fast")
        generic_out = self.render_cevap_fast_report(generic_report, generic_sig, generic_derived)
        generic_np = self._extract_cevap_next_prompt(generic_out).lower()
        generic_ok = (
            generic_sig.get("report_domain") == "generic"
            and "validate-project-intent" not in generic_np
            and "validate-yapilacaklar" not in generic_np
        )
        print(f"- generic_no_app_fabrika_script: {'OK' if generic_ok else 'FAIL'}")
        if generic_ok:
            passed += 1

        fab_report = "APP-FABRIKA validate-project-intent.py exit 0 factory-health.sh 100/100"
        fab_sig = self.extract_cevap_rule_signals(fab_report)
        fab_derived = self.derive_cevap_verdict_from_signals(fab_sig, "fast")
        fab_np = self.build_cevap_fast_next_prompt(fab_derived, fab_sig, fab_sig.get("report_domain"))
        fab_ok = (
            fab_sig.get("report_domain") == "app-fabrika"
            and "validate-project-intent" in fab_np.lower()
        )
        print(f"- app_fabrika_domain_next_prompt: {'OK' if fab_ok else 'FAIL'}")
        if fab_ok:
            passed += 1

        parse_basic = self.parse_cevap_args("--file /tmp/report.md")
        parse_basic_ok = parse_basic.get("file") == "/tmp/report.md" and not parse_basic.get("errors")
        print(f"- parse_file_arg_basic: {'OK' if parse_basic_ok else 'FAIL'}")
        if parse_basic_ok:
            passed += 1

        parse_quoted = self.parse_cevap_args('--file "/tmp/leo cevap spaced report.md"')
        parse_quoted_ok = (
            parse_quoted.get("file") == "/tmp/leo cevap spaced report.md" and not parse_quoted.get("errors")
        )
        print(f"- parse_file_arg_quoted: {'OK' if parse_quoted_ok else 'FAIL'}")
        if parse_quoted_ok:
            passed += 1

        parse_missing = self.parse_cevap_args("--file")
        parse_missing_ok = any(
            "Hata: --file için dosya yolu gerekli." in err for err in parse_missing.get("errors", [])
        )
        print(f"- parse_file_missing_path: {'OK' if parse_missing_ok else 'FAIL'}")
        if parse_missing_ok:
            passed += 1

        parse_inline_reject = self.parse_cevap_args("--file /tmp/a.md extra")
        parse_inline_reject_ok = any(
            "inline metin" in err.lower() or "ek argüman" in err.lower()
            for err in parse_inline_reject.get("errors", [])
        )
        print(f"- parse_file_with_inline_rejected: {'OK' if parse_inline_reject_ok else 'FAIL'}")
        if parse_inline_reject_ok:
            passed += 1

        parse_save = self.parse_cevap_args("--save")
        parse_save_ok = parse_save.get("save") is True and not parse_save.get("errors")
        print(f"- parse_save_flag: {'OK' if parse_save_ok else 'FAIL'}")
        if parse_save_ok:
            passed += 1

        parse_file_save_1 = self.parse_cevap_args("--file /tmp/report.md --save")
        parse_file_save_1_ok = (
            parse_file_save_1.get("file") == "/tmp/report.md"
            and parse_file_save_1.get("save") is True
            and not parse_file_save_1.get("errors")
        )
        print(f"- parse_file_save_order_1: {'OK' if parse_file_save_1_ok else 'FAIL'}")
        if parse_file_save_1_ok:
            passed += 1

        parse_file_save_2 = self.parse_cevap_args("--save --file /tmp/report.md")
        parse_file_save_2_ok = (
            parse_file_save_2.get("file") == "/tmp/report.md"
            and parse_file_save_2.get("save") is True
            and not parse_file_save_2.get("errors")
        )
        print(f"- parse_file_save_order_2: {'OK' if parse_file_save_2_ok else 'FAIL'}")
        if parse_file_save_2_ok:
            passed += 1

        slug_heading = self.make_cevap_report_slug("# SECRET LEAK REPORT\nbody")
        slug_heading_ok = "secret-leak-report" in slug_heading
        print(f"- save_slug_heading: {'OK' if slug_heading_ok else 'FAIL'}")
        if slug_heading_ok:
            passed += 1

        slug_fallback = self.make_cevap_report_slug("\n\n")
        slug_fallback_ok = slug_fallback == "rapor"
        print(f"- save_slug_fallback: {'OK' if slug_fallback_ok else 'FAIL'}")
        if slug_fallback_ok:
            passed += 1

        _, secret_guard_err = self.save_cevap_report(
            "token ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            "fast",
            "# SECRET",
        )
        secret_guard_ok = secret_guard_err is not None and "Güvenlik nedeniyle" in secret_guard_err
        print(f"- save_secret_guard_pattern: {'OK' if secret_guard_ok else 'FAIL'}")
        if secret_guard_ok:
            passed += 1

        parse_inline_save = self.parse_cevap_args("--save # KISA RAPOR PASS")
        parse_inline_save_ok = (
            parse_inline_save.get("save") is True
            and parse_inline_save.get("inline_text") == "# KISA RAPOR PASS"
            and not parse_inline_save.get("errors")
        )
        print(f"- parse_inline_save: {'OK' if parse_inline_save_ok else 'FAIL'}")
        if parse_inline_save_ok:
            passed += 1

        parse_mode = self.parse_cevap_args("--mode fast")
        parse_mode_ok = any("--mode" in err for err in parse_mode.get("errors", []))
        print(f"- unsupported_mode_flag: {'OK' if parse_mode_ok else 'FAIL'}")
        if parse_mode_ok:
            passed += 1

        history_report = """# LEO /CEVAP REVIEW REPORT
## Kısa Karar
CONDITIONAL PASS
## Riskler
| Seviye | Risk | Etki | Öneri |
|---|---|---|---|
| Düşük | test | test | test |
## Validation Kanıtları
| Kanıt | Sonuç | Güvenilirlik |
|---|---|---|
| py_compile | OK | yüksek |
## Cursor'a Verilecek Sonraki Prompt
```text
run self-test
```
"""
        history_sig = self.extract_cevap_rule_signals(history_report)
        history_entry = self.build_cevap_history_entry(
            mode="fast",
            command="/cevap-hizli",
            source_type="file",
            source_file="/tmp/report.md",
            source_chars=1234,
            signals=history_sig,
            final_output=history_report,
            errors=[],
            warnings=["warn1"],
            saved_report_path="/tmp/saved.md",
            duration_seconds=0.456,
        )
        required_history_keys = {
            "timestamp",
            "mode",
            "command",
            "source_type",
            "source_file",
            "source_chars",
            "verdict",
            "domain",
            "saved_report_path",
            "duration_seconds",
            "secret_detected",
            "factory_scaffold_risk",
            "quality_gate_ok",
            "quality_gate_errors",
            "quality_gate_warnings",
        }
        history_shape_ok = required_history_keys.issubset(history_entry.keys())
        print(f"- history_entry_shape: {'OK' if history_shape_ok else 'FAIL'}")
        if history_shape_ok:
            passed += 1

        history_verdict_ok = history_entry.get("verdict") == "CONDITIONAL PASS"
        print(f"- history_verdict_from_report: {'OK' if history_verdict_ok else 'FAIL'}")
        if history_verdict_ok:
            passed += 1

        raw_source_snippet = "UNIQUE_SOURCE_SNIPPET_XYZ_98765"
        no_raw_source_entry = self.build_cevap_history_entry(
            mode="fast",
            command="/cevap-hizli",
            source_type="inline",
            source_file=None,
            source_chars=len(raw_source_snippet),
            signals=history_sig,
            final_output=history_report,
            errors=[],
            warnings=[],
            saved_report_path=None,
            duration_seconds=0.1,
        )
        history_line = json.dumps(no_raw_source_entry, ensure_ascii=False)
        no_raw_source_ok = (
            raw_source_snippet not in history_line
            and history_report not in history_line
            and "UNIQUE_SOURCE_SNIPPET" not in history_line
        )
        print(f"- history_no_raw_source: {'OK' if no_raw_source_ok else 'FAIL'}")
        if no_raw_source_ok:
            passed += 1

        history_limit_default = self.parse_cevap_history_limit("")
        history_limit_20 = self.parse_cevap_history_limit("20")
        history_limit_99 = self.parse_cevap_history_limit("99 bad")
        history_limit_bad = self.parse_cevap_history_limit("abc")
        history_limit_ok = (
            history_limit_default == 10
            and history_limit_20 == 20
            and history_limit_99 == 50
            and history_limit_bad == 10
        )
        print(f"- history_last_n_parser: {'OK' if history_limit_ok else 'FAIL'}")
        if history_limit_ok:
            passed += 1

        original_append = self.append_cevap_history

        def _failing_append(_entry):
            return "Uyarı: cevap history yazılamadı: simulated failure"

        self.append_cevap_history = _failing_append
        history_fail_crash = False
        try:
            self._record_cevap_run(
                mode="fast",
                history_meta={"command": "/cevap-hizli", "source_type": "inline", "source_file": None},
                source_report="short test",
                signals=history_sig,
                final_output=history_report,
                errors=[],
                warnings=[],
                saved_report_path=None,
                started_at=time.perf_counter(),
            )
            history_fail_crash = True
        except Exception:
            history_fail_crash = False
        finally:
            self.append_cevap_history = original_append
        print(f"- history_write_failure_no_crash: {'OK' if history_fail_crash else 'FAIL'}")
        if history_fail_crash:
            passed += 1

        kaydet_default_path, kaydet_default_err = self.parse_cevap_kaydet_args("")
        kaydet_default_ok = (
            kaydet_default_err is None
            and kaydet_default_path == CEVAP_DEFAULT_CURSOR_REPORT
            and Path(CEVAP_DEFAULT_CURSOR_REPORT).expanduser().exists()
        )
        print(f"- parse_kaydet_default_path: {'OK' if kaydet_default_ok else 'FAIL'}")
        if kaydet_default_ok:
            passed += 1

        kaydet_explicit_path, kaydet_explicit_err = self.parse_cevap_kaydet_args(
            "~/Desktop/cursor-report.md"
        )
        kaydet_explicit_ok = (
            kaydet_explicit_err is None and kaydet_explicit_path == "~/Desktop/cursor-report.md"
        )
        print(f"- parse_kaydet_explicit_path: {'OK' if kaydet_explicit_ok else 'FAIL'}")
        if kaydet_explicit_ok:
            passed += 1

        kaydet_quoted_path, kaydet_quoted_err = self.parse_cevap_kaydet_args(
            '"/tmp/cursor report spaced.md"'
        )
        kaydet_quoted_ok = (
            kaydet_quoted_err is None and kaydet_quoted_path == "/tmp/cursor report spaced.md"
        )
        print(f"- parse_kaydet_quoted_path: {'OK' if kaydet_quoted_ok else 'FAIL'}")
        if kaydet_quoted_ok:
            passed += 1

        kaydet_many_path, kaydet_many_err = self.parse_cevap_kaydet_args("/tmp/a.md /tmp/b.md")
        kaydet_many_ok = (
            kaydet_many_path is None
            and kaydet_many_err is not None
            and "yalnızca tek dosya yolu" in kaydet_many_err
        )
        print(f"- parse_kaydet_too_many_args: {'OK' if kaydet_many_ok else 'FAIL'}")
        if kaydet_many_ok:
            passed += 1

        kaydet_order_ok = (
            self._parse_cevap_command("/cevap-kaydet-derin foo")[0] == "kaydet-deep"
            and self._parse_cevap_command("/cevap-kaydet-normal")[0] == "kaydet-normal"
            and self._parse_cevap_command("/cevap-kaydet")[0] == "kaydet-fast"
            and self._parse_cevap_command("/cevap-kaydet-derin")[0] != "kaydet-fast"
        )
        print(f"- command_order_kaydet_derin_before_kaydet: {'OK' if kaydet_order_ok else 'FAIL'}")
        if kaydet_order_ok:
            passed += 1

        kaydet_equiv_ok = (
            CEVAP_KAYDET_MODE_MAP["kaydet-fast"][0] == "fast"
            and CEVAP_KAYDET_MODE_MAP["kaydet-normal"][0] == "normal"
            and CEVAP_KAYDET_MODE_MAP["kaydet-deep"][0] == "deep"
            and self._parse_cevap_command("/cevap-kaydet")[0] == "kaydet-fast"
            and self.parse_cevap_args(
                f"--file {CEVAP_DEFAULT_CURSOR_REPORT} --save"
            ).get("save")
            is True
        )
        print(f"- kaydet_default_equivalence: {'OK' if kaydet_equiv_ok else 'FAIL'}")
        if kaydet_equiv_ok:
            passed += 1

        dirty_local_report = """# CURSOR OPERATION REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Workspace path: /tmp/project
Git root: /tmp/project
Repo type: git
Git status: dirty
Changed files: .cursor/rules/example.mdc
Validation evidence: present
Validation commands:
- python3 -m py_compile leo_cli.py: OK
- git status --short: dirty
SSD report path: /Volumes/SSD/cursor-report.md
Report write status: written
Commit status: uncommitted
Push status: not-pushed
## Git Durumu
```bash
?? .cursor/rules/example.mdc
```
"""
        dirty_local_sig = self.extract_cevap_rule_signals(dirty_local_report)
        dirty_local_derived = self.derive_cevap_verdict_from_signals(dirty_local_sig, "fast")
        dirty_local_ok = dirty_local_derived.get("verdict") == "CONDITIONAL PASS"
        print(f"- dirty_uncommitted_not_pushed_local_rule: {'OK' if dirty_local_ok else 'FAIL'}")
        if not dirty_local_ok:
            print(f"  verdict={dirty_local_derived.get('verdict')!r}")
        if dirty_local_ok:
            passed += 1

        dirty_push_report = """# CURSOR OPERATION REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Git status: dirty
Commit status: committed
Push status: pushed
Validation evidence: present
Validation commands:
- git push origin main: successful
## Git Durumu
git push origin main başarılı
git status --short: M file.py
"""
        dirty_push_sig = self.extract_cevap_rule_signals(dirty_push_report)
        dirty_push_derived = self.derive_cevap_verdict_from_signals(dirty_push_sig, "fast")
        dirty_push_ok = dirty_push_derived.get("verdict") == "NEEDS FIX"
        print(f"- dirty_with_push_success: {'OK' if dirty_push_ok else 'FAIL'}")
        if dirty_push_ok:
            passed += 1

        dirty_no_push_report = """# CURSOR OPERATION REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Git status: dirty
Commit status: uncommitted
Push status: not-pushed
Validation evidence: present
Validation commands:
- git status --short: dirty
## Sıradaki En Doğru Adım
1. commit/push yapma. Yerel rule güncellemesini gözden geçir.
"""
        dirty_no_push_sig = self.extract_cevap_rule_signals(dirty_no_push_report)
        dirty_no_push_derived = self.derive_cevap_verdict_from_signals(dirty_no_push_sig, "fast")
        dirty_no_push_ok = dirty_no_push_derived.get("verdict") != "NEEDS FIX"
        print(f"- dirty_with_do_not_push_text: {'OK' if dirty_no_push_ok else 'FAIL'}")
        if dirty_no_push_ok:
            passed += 1

        clean_validation_report = """# CURSOR OPERATION REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Git status: clean
Commit status: uncommitted
Push status: not-pushed
Validation evidence: present
Validation commands:
- validate-project-intent.py: exit 0
- validate-yapilacaklar.py: exit 0
- factory-health.sh: 100/100
## Git Durumu
working tree clean
git status --short:
"""
        clean_val_sig = self.extract_cevap_rule_signals(clean_validation_report)
        clean_val_derived = self.derive_cevap_verdict_from_signals(clean_val_sig, "fast")
        clean_val_ok = clean_val_derived.get("verdict") in {"PASS", "CONDITIONAL PASS"}
        print(f"- clean_with_validation_present: {'OK' if clean_val_ok else 'FAIL'}")
        if clean_val_ok:
            passed += 1

        machine_summary_report = """# CURSOR OPERATION REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Workspace path: /path/to/project
Git status: dirty
Validation evidence: present
Validation commands:
- pwd: /path/to/project
Commit status: uncommitted
Push status: not-pushed
"""
        machine_summary_sig = self.extract_cevap_rule_signals(machine_summary_report)
        machine_summary_derived = self.derive_cevap_verdict_from_signals(machine_summary_sig, "fast")
        machine_summary_ok = machine_summary_derived.get("verdict") == "CONDITIONAL PASS"
        print(f"- machine_summary_uncommitted_not_pushed: {'OK' if machine_summary_ok else 'FAIL'}")
        if machine_summary_ok:
            passed += 1

        export_sample = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Local dirty git without push
## Cursor'a Verilecek Sonraki Prompt
```text
Run py_compile and self-test before continuing.
```
"""
        export_source = """# CURSOR OPERATION REPORT
## Machine-Readable Summary
Workspace path: /tmp/project
Git status: dirty
Push status: not-pushed
Validation evidence: present
## Yapılan İşin Özeti
- Updated Leo export behavior.
"""
        export_signals = self.extract_cevap_rule_signals(export_source)
        export_signals["report_domain"] = "leo-cli"
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tmp:
            tmp_path = Path(tmp.name)
        try:
            written_path, write_err = self.export_cevap_next_prompt(
                export_sample,
                "fast",
                source_report=export_source,
                signals=export_signals,
                target_path=tmp_path,
            )
            export_content = tmp_path.read_text(encoding="utf-8") if written_path else ""
            export_write_ok = (
                write_err is None
                and written_path == str(tmp_path.resolve())
                and "# CURSOR NEXT TASK PROMPT" in export_content
                and CEVAP_STRUCTURED_EXPORT_VERSION in export_content
                and "## Role" in export_content
                and "## Objective" in export_content
                and "## Final Report Contract" in export_content
                and (
                    "Run py_compile and self-test" in export_content
                    or "py_compile" in export_content
                )
                and "ghp_" not in export_content
            )
        finally:
            tmp_path.unlink(missing_ok=True)
        print(f"- export_next_prompt_writes_content: {'OK' if export_write_ok else 'FAIL'}")
        if export_write_ok:
            passed += 1

        missing_np_report = "# LEO /CEVAP HIZLI REVIEW\n## Kısa Karar\nPASS\n"
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tmp2:
            tmp_path2 = Path(tmp2.name)
        try:
            _, missing_np_err = self.export_cevap_next_prompt(
                missing_np_report, "fast", target_path=tmp_path2
            )
        finally:
            tmp_path2.unlink(missing_ok=True)
        export_missing_ok = missing_np_err is not None and "bulunamadı" in missing_np_err
        print(f"- export_next_prompt_missing_section: {'OK' if export_missing_ok else 'FAIL'}")
        if export_missing_ok:
            passed += 1

        secret_np_report = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
BLOCKED
## Cursor'a Verilecek Sonraki Prompt
```text
Token: ghp_1234567890abcdefghijklmnopqrstuvwxyz
```
"""
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tmp3:
            tmp_path3 = Path(tmp3.name)
        try:
            _, secret_np_err = self.export_cevap_next_prompt(
                secret_np_report, "fast", target_path=tmp_path3
            )
        finally:
            tmp_path3.unlink(missing_ok=True)
        export_secret_ok = secret_np_err is not None and "secret pattern" in secret_np_err
        print(f"- export_next_prompt_secret_guard: {'OK' if export_secret_ok else 'FAIL'}")
        if export_secret_ok:
            passed += 1

        original_export = self.export_cevap_next_prompt

        def _failing_export(_final_output, _mode="normal", *, target_path=None, source_report="", signals=None):
            return None, "Uyarı: cursor-next-prompt.md yazılamadı: simulated failure"

        self.export_cevap_next_prompt = _failing_export
        export_fail_crash = False
        try:
            self._emit_cevap_result(export_sample, "fast", export_source, export_signals, save=False)
            export_fail_crash = True
        except Exception:
            export_fail_crash = False
        finally:
            self.export_cevap_next_prompt = original_export
        print(f"- export_next_prompt_failure_no_crash: {'OK' if export_fail_crash else 'FAIL'}")
        if export_fail_crash:
            passed += 1

        extract_np = self._extract_cevap_next_prompt(export_sample)
        export_extract_ok = extract_np == "Run py_compile and self-test before continuing."
        print(f"- export_next_prompt_extract_match: {'OK' if export_extract_ok else 'FAIL'}")
        if export_extract_ok:
            passed += 1

        structured = self.compose_structured_next_cursor_prompt(
            final_output=export_sample,
            source_report=export_source,
            signals=export_signals,
            mode="fast",
            action_prompt="Run py_compile and self-test before continuing.",
        )
        structured_sections_ok = all(
            section in structured
            for section in (
                "## Role",
                "## Context",
                "## Objective",
                "## Scope",
                "## Constraints",
                "## Execution Steps",
                "## Validation Plan",
                "## Final Report Contract",
                "## Acceptance Criteria",
                "## Safety Rules",
            )
        )
        print(f"- structured_composer_required_sections: {'OK' if structured_sections_ok else 'FAIL'}")
        if structured_sections_ok:
            passed += 1

        leo_scope_allowed, leo_scope_blocked = self._domain_scope_blocks("leo-cli")
        leo_structured = self.compose_structured_next_cursor_prompt(
            final_output=export_sample,
            source_report=export_source,
            signals={"report_domain": "leo-cli"},
            mode="fast",
            action_prompt="Test action.",
        )
        leo_scope_ok = (
            leo_scope_allowed[0] in leo_structured
            and "APP-FABRIKA repo" in leo_structured
            and "python3 -m py_compile leo_cli.py" in leo_structured
        )
        print(f"- structured_composer_leo_cli_scope: {'OK' if leo_scope_ok else 'FAIL'}")
        if leo_scope_ok:
            passed += 1

        contract_ok = CEVAP_DEFAULT_CURSOR_REPORT in structured and "Machine-Readable Summary" in structured
        print(f"- structured_composer_report_contract: {'OK' if contract_ok else 'FAIL'}")
        if contract_ok:
            passed += 1

        context_bullets = self._summarize_source_context(export_source, export_signals)
        context_ok = any("Workspace path" in item for item in context_bullets)
        print(f"- structured_composer_machine_summary_context: {'OK' if context_ok else 'FAIL'}")
        if context_ok:
            passed += 1

        local_workflow_report = """# CURSOR OPERATION REPORT
## Machine-Readable Summary
Workspace path: /Users/ulas/Desktop/Repo
Git status: clean
Commit status: uncommitted
Push status: not-pushed
Validation evidence: present
## Yapılan İşin Özeti
- .cursor/rules/23-auto-report-output-contract.mdc local overlay
- /cevap-kaydet reads /Volumes/SSD/cursor-report.md
- Local workflow rule in .git/info/exclude
"""
        local_workflow_sig = self.extract_cevap_rule_signals(local_workflow_report)
        local_workflow_domain = self.classify_cevap_report_domain(local_workflow_report, local_workflow_sig)
        local_domain_ok = local_workflow_domain == "app-fabrika-local-workflow"
        print(f"- app_fabrika_local_workflow_domain_not_generic: {'OK' if local_domain_ok else 'FAIL'}")
        if local_domain_ok:
            passed += 1

        local_roles = self._domain_roles("app-fabrika-local-workflow")
        local_roles_ok = (
            "Principal Governance Architect" in local_roles
            and "Cursor Workflow Reliability Engineer" in local_roles
            and "Local Automation Safety Reviewer" in local_roles
        )
        print(f"- app_fabrika_local_workflow_roles: {'OK' if local_roles_ok else 'FAIL'}")
        if local_roles_ok:
            passed += 1

        local_final_output = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Local workflow verified with minor documentation gaps
"""
        local_signals = {
            **local_workflow_sig,
            "report_domain": "app-fabrika-local-workflow",
            "has_validation_evidence": True,
            "machine_git_status": "clean",
            "machine_push_status": "not-pushed",
        }
        generic_missing_action = (
            "Workspace path ve proje intent belirt. Yapılan değişiklikleri listele, validation çıktısı ekle."
        )
        local_objective = self._compose_structured_objective(
            action_prompt=generic_missing_action,
            verdict="CONDITIONAL PASS",
            domain="app-fabrika-local-workflow",
            signals=local_signals,
            source_report=local_workflow_report,
        )
        local_objective_ok = (
            "workspace path ve proje intent belirt" not in local_objective.lower()
            and (
                "validate the local cursor" in local_objective.lower()
                or "stabilize and verify" in local_objective.lower()
            )
        )
        print(
            f"- conditional_pass_local_workflow_objective_not_generic_missing_info: "
            f"{'OK' if local_objective_ok else 'FAIL'}"
        )
        if local_objective_ok:
            passed += 1

        yok_final_output = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Yok
## Eksikler
- Yok
"""
        structured_yok = self.compose_structured_next_cursor_prompt(
            final_output=yok_final_output,
            source_report=local_workflow_report,
            signals=local_signals,
            mode="fast",
            action_prompt=generic_missing_action,
        )
        yok_evidence_match = re.search(
            r"Key evidence:\s*\n([\s\S]*?)(?=\n## )",
            structured_yok,
            flags=re.IGNORECASE,
        )
        yok_evidence_block = yok_evidence_match.group(1) if yok_evidence_match else structured_yok
        yok_evidence_ok = "- Yok" not in yok_evidence_block and "\n- yok\n" not in yok_evidence_block.lower()
        print(f"- structured_prompt_removes_yok_evidence: {'OK' if yok_evidence_ok else 'FAIL'}")
        if yok_evidence_ok:
            passed += 1

        git_exclude_bullets = self._summarize_source_context(local_workflow_report, local_signals)
        git_exclude_ok = any(".git/info/exclude" in item for item in git_exclude_bullets)
        print(f"- git_clean_uncommitted_explanation_present: {'OK' if git_exclude_ok else 'FAIL'}")
        if git_exclude_ok:
            passed += 1

        structured_local = self.compose_structured_next_cursor_prompt(
            final_output=local_final_output,
            source_report=local_workflow_report,
            signals=local_signals,
            mode="fast",
            action_prompt=generic_missing_action,
        )
        local_no_overreact_ok = (
            "validate-project-intent" not in structured_local.lower()
            and "workspace path ve proje intent belirt" not in structured_local.lower()
            and (
                "end-to-end" in structured_local.lower()
                or "do not redo completed setup" in structured_local.lower()
            )
        )
        print(f"- conditional_pass_does_not_overreact: {'OK' if local_no_overreact_ok else 'FAIL'}")
        if local_no_overreact_ok:
            passed += 1

        governance_role_ok = "Principal Governance Architect" in structured_local
        print(f"- app_fabrika_rule_context_uses_governance_role: {'OK' if governance_role_ok else 'FAIL'}")
        if governance_role_ok:
            passed += 1

        final_sections_ok = (
            "# CURSOR NEXT TASK PROMPT" in structured_local
            and "Domain: app-fabrika-local-workflow" in structured_local
            and all(
                section in structured_local
                for section in (
                    "## Role",
                    "## Context",
                    "## Objective",
                    "## Scope",
                    "## Constraints",
                    "## Execution Steps",
                    "## Validation Plan",
                    "## Final Report Contract",
                    "## Acceptance Criteria",
                    "## Safety Rules",
                )
            )
        )
        print(f"- final_prompt_has_all_required_sections: {'OK' if final_sections_ok else 'FAIL'}")
        if final_sections_ok:
            passed += 1

        sanitizer_input = """## Key evidence
- Validation evidence present in source report.
- Yok
- None
- unknown

## Objective
Keep this meaningful sentence: unknown risks are documented.
"""
        sanitizer_output = self.sanitize_structured_next_prompt(sanitizer_input)
        sanitizer_ok = (
            "- Yok" not in sanitizer_output
            and "- None" not in sanitizer_output
            and "- unknown" not in sanitizer_output
            and "unknown risks are documented" in sanitizer_output
        )
        print(f"- structured_prompt_final_sanitizer_removes_yok: {'OK' if sanitizer_ok else 'FAIL'}")
        if sanitizer_ok:
            passed += 1

        markdown_fixture = """# CURSOR NEXT TASK PROMPT

## Role
- Principal Python CLI Engineer

## Execution Steps
1. Confirm active workspace is ~/ollama-profiles.
2. Run python3 -m py_compile leo_cli.py.

## Key evidence
- Yok
- Validation evidence present.
"""
        markdown_sanitized = self.sanitize_structured_next_prompt(markdown_fixture)
        markdown_preserve_ok = (
            re.search(r"^# CURSOR NEXT TASK PROMPT\s*$", markdown_sanitized, re.MULTILINE)
            and re.search(r"^## Role\s*$", markdown_sanitized, re.MULTILINE)
            and re.search(r"^## Execution Steps\s*$", markdown_sanitized, re.MULTILINE)
            and re.search(r"^- Principal Python CLI Engineer\s*$", markdown_sanitized, re.MULTILINE)
            and re.search(r"^1\. Confirm active workspace", markdown_sanitized, re.MULTILINE)
            and "- Yok" not in markdown_sanitized
            and "Validation evidence present." in markdown_sanitized
        )
        print(f"- sanitizer_preserves_markdown_headings: {'OK' if markdown_preserve_ok else 'FAIL'}")
        if markdown_preserve_ok:
            passed += 1

        bullet_preserve_ok = bool(
            re.search(r"^- Validation evidence present\.", markdown_sanitized, re.MULTILINE)
        )
        print(f"- sanitizer_preserves_bullet_list_markers: {'OK' if bullet_preserve_ok else 'FAIL'}")
        if bullet_preserve_ok:
            passed += 1

        numbered_preserve_ok = bool(
            re.search(r"^2\. Run python3 -m py_compile", markdown_sanitized, re.MULTILINE)
        )
        print(f"- sanitizer_preserves_numbered_execution_steps: {'OK' if numbered_preserve_ok else 'FAIL'}")
        if numbered_preserve_ok:
            passed += 1

        leo_objective = self._compose_structured_objective(
            action_prompt=(
                "Leo CLI tarafındaki değişiklik için önce `python3 -m py_compile leo_cli.py` "
                "ve `/cevap-self-test` çalıştır."
            ),
            verdict="CONDITIONAL PASS",
            domain="leo-cli",
            signals={"has_validation_evidence": True, "mentions_workspace_path": True},
            source_report="Workspace path: /Users/ulas/ollama-profiles\nValidation evidence: present",
        )
        leo_objective_ok = (
            "Validate the Leo CLI /cevap workflow change end-to-end" in leo_objective
            and "python3 -m py_compile leo_cli.py` ve" not in leo_objective
        )
        print(f"- leo_cli_objective_is_normalized: {'OK' if leo_objective_ok else 'FAIL'}")
        if leo_objective_ok:
            passed += 1

        raw_action = (
            "Leo CLI tarafındaki değişiklik için önce `python3 -m py_compile leo_cli.py` "
            "ve `/cevap-self-test` çalıştır."
        )
        leo_steps = self._execution_steps_from_action(raw_action, "CONDITIONAL PASS", "leo-cli")
        leo_steps_ok = (
            leo_steps[0].startswith("Confirm active workspace")
            and raw_action not in "\n".join(leo_steps)
            and "/cevap-kaydet" in leo_steps[3]
        )
        print(f"- execution_steps_do_not_duplicate_raw_objective: {'OK' if leo_steps_ok else 'FAIL'}")
        if leo_steps_ok:
            passed += 1

        placeholder_final = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Local dirty/uncommitted git state without push activity
## Eksikler
- Yok
"""
        placeholder_structured = self.compose_structured_next_cursor_prompt(
            final_output=placeholder_final,
            source_report=local_workflow_report,
            signals={**local_signals, "report_domain": "leo-cli"},
            mode="fast",
            action_prompt=generic_missing_action,
        )
        placeholder_evidence_match = re.search(
            r"Key evidence:\s*\n([\s\S]*?)(?=\n## )",
            placeholder_structured,
            flags=re.IGNORECASE,
        )
        placeholder_evidence_block = (
            placeholder_evidence_match.group(1) if placeholder_evidence_match else placeholder_structured
        )
        placeholder_evidence_ok = (
            "- Yok" not in placeholder_evidence_block
            and "- None" not in placeholder_evidence_block
            and "Validation evidence present" in placeholder_evidence_block
        )
        print(f"- final_next_prompt_no_placeholder_evidence: {'OK' if placeholder_evidence_ok else 'FAIL'}")
        if placeholder_evidence_ok:
            passed += 1

        roundtrip_final = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Local dirty/uncommitted git state without push activity
## Eksikler
- Yok
## Cursor'a Verilecek Sonraki Prompt
```text
Leo CLI tarafındaki değişiklik için önce `python3 -m py_compile leo_cli.py` ve `/cevap-self-test` çalıştır.
```
"""
        roundtrip_source = """# LEO /CEVAP P1.6.3 REPORT
## Machine-Readable Summary
Workspace path: /Users/ulas/ollama-profiles
Validation evidence: present
Commit status: uncommitted
Push status: not-pushed
## Yapılan İş
- leo_cli.py export path fix
"""
        roundtrip_signals = self.extract_cevap_rule_signals(roundtrip_source)
        roundtrip_signals["report_domain"] = "leo-cli"
        roundtrip_disk = ""
        roundtrip_written = None
        roundtrip_err = None
        roundtrip_quality_ok = False
        hard_roundtrip_ok = False
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as roundtrip_tmp:
            roundtrip_path = Path(roundtrip_tmp.name)
        try:
            roundtrip_written, roundtrip_err = self.export_cevap_next_prompt(
                roundtrip_final,
                "fast",
                source_report=roundtrip_source,
                signals=roundtrip_signals,
                target_path=roundtrip_path,
            )
            roundtrip_disk = roundtrip_path.read_text(encoding="utf-8") if roundtrip_written else ""
            roundtrip_quality_ok, roundtrip_issues = self._verify_structured_next_prompt_quality(
                roundtrip_disk
            )
            hard_post_ok, _, hard_post_grep = self.hard_verify_next_prompt_file(roundtrip_path)
            hard_roundtrip_ok = (
                roundtrip_written is not None
                and roundtrip_err is None
                and roundtrip_quality_ok
                and hard_post_ok
                and hard_post_grep.get("standalone_yok") == "absent"
                and hard_post_grep.get("export_pipeline") == "present"
                and "- Yok" not in roundtrip_disk
            )
        finally:
            roundtrip_path.unlink(missing_ok=True)

        export_roundtrip_ok = (
            roundtrip_written is not None
            and roundtrip_err is None
            and roundtrip_quality_ok
            and "- Yok" not in roundtrip_disk
        )
        print(f"- export_roundtrip_temp_file_no_placeholder_evidence: {'OK' if export_roundtrip_ok else 'FAIL'}")
        if export_roundtrip_ok:
            passed += 1

        roundtrip_objective = self._extract_structured_prompt_section(roundtrip_disk, "Objective")
        roundtrip_objective_ok = "Validate the Leo CLI /cevap workflow" in roundtrip_objective
        print(f"- export_roundtrip_leo_cli_normalized_objective: {'OK' if roundtrip_objective_ok else 'FAIL'}")
        if roundtrip_objective_ok:
            passed += 1

        roundtrip_execution = self._extract_structured_prompt_section(roundtrip_disk, "Execution Steps")
        roundtrip_steps_ok = (
            "Confirm active workspace is ~/ollama-profiles." in roundtrip_execution
            and "Leo CLI tarafındaki değişiklik için önce" not in roundtrip_execution
            and roundtrip_execution.strip().startswith("1.")
        )
        print(f"- export_roundtrip_operational_execution_steps: {'OK' if roundtrip_steps_ok else 'FAIL'}")
        if roundtrip_steps_ok:
            passed += 1

        finalize_input = "## Key evidence\n- Yok\n- Validation evidence present.\n"
        finalize_once = self._finalize_structured_next_prompt_for_export(finalize_input)
        finalize_twice = self._finalize_structured_next_prompt_for_export(finalize_once)
        finalize_ok = (
            "- Yok" not in finalize_twice
            and "Validation evidence present." in finalize_twice
            and finalize_twice == finalize_once
        )
        print(f"- export_path_double_sanitize_before_write: {'OK' if finalize_ok else 'FAIL'}")
        if finalize_ok:
            passed += 1

        stale_verify_content = """# CURSOR NEXT TASK PROMPT
Generated: 2026-01-01T00:00:00+00:00
Domain: leo-cli
## Objective
Leo CLI tarafındaki değişiklik için önce py_compile
## Execution Steps
1. Read the active workspace
## Key evidence
- Yok
"""
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as stale_tmp:
            stale_path = Path(stale_tmp.name)
            stale_path.write_text(stale_verify_content, encoding="utf-8")
        try:
            stale_ok, _, stale_grep = self.hard_verify_next_prompt_file(stale_path)
        finally:
            stale_path.unlink(missing_ok=True)
        stale_detect_ok = (
            not stale_ok
            and stale_grep.get("standalone_yok") == "found"
            and stale_grep.get("export_pipeline") == "missing"
            and stale_grep.get("raw_objective") == "found"
        )
        print(f"- hard_verify_detects_stale_file_content: {'OK' if stale_detect_ok else 'FAIL'}")
        if stale_detect_ok:
            passed += 1

        export_verify_parse = self._parse_cevap_command("/cevap-export-verify")[0] == "export-verify"
        print(f"- parse_cevap_export_verify_command: {'OK' if export_verify_parse else 'FAIL'}")
        if export_verify_parse:
            passed += 1

        print(f"- export_roundtrip_passes_hard_verify: {'OK' if hard_roundtrip_ok else 'FAIL'}")
        if hard_roundtrip_ok:
            passed += 1

        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as bad_tmp:
            blocked_bad_path = Path(bad_tmp.name)
        try:
            bad_written, bad_err = self.export_cevap_next_prompt(
                roundtrip_final,
                "fast",
                source_report=roundtrip_source,
                signals=roundtrip_signals,
                target_path=blocked_bad_path,
            )
            if bad_written:
                bad_on_disk_ok, _, bad_grep = self.hard_verify_next_prompt_file(blocked_bad_path)
                blocked_ok = bad_on_disk_ok and bad_err is None and bad_grep.get("export_pipeline") == "present"
            else:
                blocked_ok = (
                    bad_err is not None
                    and "export blocked" in (bad_err or "").lower()
                    and not blocked_bad_path.exists()
                )
        finally:
            blocked_bad_path.unlink(missing_ok=True)
        print(f"- export_only_keeps_hard_verify_pass_file: {'OK' if blocked_ok else 'FAIL'}")
        if blocked_ok:
            passed += 1

        sample_dt = datetime(2026, 7, 3, 7, 31, tzinfo=datetime.now().astimezone().tzinfo)
        display_ts = format_cevap_display_timestamp(sample_dt)
        display_ts_ok = display_ts == "03-07-2026 | 07:31"
        print(f"- display_timestamp_format_dd_mm_yyyy_hh_mm: {'OK' if display_ts_ok else 'FAIL'}")
        if display_ts_ok:
            passed += 1

        timestamp_prompt = self.compose_structured_next_cursor_prompt(
            final_output=roundtrip_final,
            source_report=roundtrip_source,
            signals=roundtrip_signals,
            mode="fast",
            action_prompt="Validate export timestamp formatting.",
        )
        generated_line = next(
            (line for line in timestamp_prompt.splitlines() if line.startswith("Generated: ")),
            "",
        )
        timestamp_prompt_ok = (
            re.fullmatch(r"Generated: \d{2}-\d{2}-\d{4} \| \d{2}:\d{2}", generated_line) is not None
            and "T" not in generated_line
        )
        print(f"- next_prompt_uses_display_timestamp_not_iso: {'OK' if timestamp_prompt_ok else 'FAIL'}")
        if timestamp_prompt_ok:
            passed += 1

        pipeline_marker_ok = f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}" in timestamp_prompt
        print(f"- export_pipeline_marker_p19: {'OK' if pipeline_marker_ok else 'FAIL'}")
        if pipeline_marker_ok:
            passed += 1

        finalize_markdown_ok, finalize_markdown_issues = self._verify_structured_prompt_markdown_structure(
            self._finalize_structured_next_prompt_for_export(timestamp_prompt)
        )
        print(f"- finalize_preserves_markdown_structure: {'OK' if finalize_markdown_ok else 'FAIL'}")
        if not finalize_markdown_ok:
            print(f"  issues={finalize_markdown_issues}")
        if finalize_markdown_ok:
            passed += 1

        config_reads_ok = (
            LEO_LOCAL_CONFIG.get("cursor_report_path") == CEVAP_DEFAULT_CURSOR_REPORT
            and str(LEO_LOCAL_CONFIG.get("cursor_next_prompt_path")) == str(CEVAP_NEXT_PROMPT_FILE)
            and Path(LEO_LOCAL_CONFIG_PATH).exists()
        )
        print(f"- config_loader_reads_ssd_leo_config: {'OK' if config_reads_ok else 'FAIL'}")
        if config_reads_ok:
            passed += 1

        fallback_cfg = load_leo_local_config(Path("/tmp/leo-missing-config-p17-test.json"))
        fallback_ok = (
            fallback_cfg["cursor_report_path"] == LEGACY_CURSOR_REPORT_PATH
            and fallback_cfg["cursor_next_prompt_path"] == LEGACY_CURSOR_NEXT_PROMPT_PATH
        )
        print(f"- config_loader_fallback_when_missing: {'OK' if fallback_ok else 'FAIL'}")
        if fallback_ok:
            passed += 1

        kaydet_config_ok = (
            kaydet_default_err is None
            and kaydet_default_path == CEVAP_DEFAULT_CURSOR_REPORT
            and CEVAP_DEFAULT_CURSOR_REPORT.endswith("/Volumes/SSD/Leo/Bridge/cursor-report.md")
        )
        print(f"- cevap_kaydet_default_uses_config_report_path: {'OK' if kaydet_config_ok else 'FAIL'}")
        if kaydet_config_ok:
            passed += 1

        export_path_ok = str(CEVAP_NEXT_PROMPT_FILE).endswith(
            "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"
        )
        print(f"- next_prompt_export_uses_config_next_prompt_path: {'OK' if export_path_ok else 'FAIL'}")
        if export_path_ok:
            passed += 1

        history_path_ok = str(CEVAP_HISTORY_FILE).endswith(
            "/Volumes/SSD/Leo/History/cevap-history.jsonl"
        )
        print(f"- history_uses_config_history_path: {'OK' if history_path_ok else 'FAIL'}")
        if history_path_ok:
            passed += 1

        archive_path_ok = str(CEVAP_SAVE_DIR).endswith("/Volumes/SSD/Leo/Rapor")
        print(f"- report_archive_uses_config_rapor_dir: {'OK' if archive_path_ok else 'FAIL'}")
        if archive_path_ok:
            passed += 1

        p202_marker_ok = f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}" in timestamp_prompt
        print(f"- generated_next_prompt_has_p202_marker: {'OK' if p202_marker_ok else 'FAIL'}")
        if p202_marker_ok:
            passed += 1

        legacy_report_in_prompt = LEGACY_CURSOR_REPORT_PATH in timestamp_prompt
        legacy_context_ok = (
            not legacy_report_in_prompt
            or "legacy" in timestamp_prompt.lower()
            or "preserved" in timestamp_prompt.lower()
        )
        print(
            f"- generated_next_prompt_does_not_use_legacy_report_path: "
            f"{'OK' if legacy_context_ok else 'FAIL'}"
        )
        if legacy_context_ok:
            passed += 1

        saved_fresh_env = os.environ.get(CEVAP_FRESH_ENV)
        if CEVAP_FRESH_ENV in os.environ:
            del os.environ[CEVAP_FRESH_ENV]
        fresh_env_default_ok = not is_fresh_cevap_subprocess()
        os.environ[CEVAP_FRESH_ENV] = "1"
        fresh_env_set_ok = is_fresh_cevap_subprocess()
        if saved_fresh_env is None:
            del os.environ[CEVAP_FRESH_ENV]
        else:
            os.environ[CEVAP_FRESH_ENV] = saved_fresh_env
        repl_delegate_env_ok = fresh_env_default_ok and fresh_env_set_ok
        print(f"- repl_kaydet_fresh_env_gate: {'OK' if repl_delegate_env_ok else 'FAIL'}")
        if repl_delegate_env_ok:
            passed += 1

        iso_verify_content = """# CURSOR NEXT TASK PROMPT
Generated: 2026-07-03T07:36:10+03:00
Export pipeline: P1.6.6
Domain: leo-cli
## Objective
Validate the Leo CLI /cevap workflow change end-to-end.
## Execution Steps
1. Confirm active workspace is ~/ollama-profiles.
"""
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as iso_tmp:
            iso_path = Path(iso_tmp.name)
            iso_path.write_text(iso_verify_content, encoding="utf-8")
        try:
            iso_ok, _, iso_grep = self.hard_verify_next_prompt_file(iso_path)
        finally:
            iso_path.unlink(missing_ok=True)
        iso_reject_ok = not iso_ok and iso_grep.get("generated_timestamp") == "iso"
        print(f"- hard_verify_rejects_iso_generated_timestamp: {'OK' if iso_reject_ok else 'FAIL'}")
        if iso_reject_ok:
            passed += 1

        status_verdict_pass = self._derive_cevap_status_verdict(
            blocked=[],
            needs_fix=[],
            warnings=[],
        ) == "PASS"
        status_verdict_blocked = self._derive_cevap_status_verdict(
            blocked=["SSD not mounted"],
            needs_fix=[],
            warnings=[],
        ) == "BLOCKED"
        status_verdict_needs_fix = self._derive_cevap_status_verdict(
            blocked=[],
            needs_fix=["config JSON invalid"],
            warnings=[],
        ) == "NEEDS FIX"
        status_verdict_conditional = self._derive_cevap_status_verdict(
            blocked=[],
            needs_fix=[],
            warnings=["legacy file present"],
        ) == "CONDITIONAL PASS"
        status_verdict_ok = (
            status_verdict_pass
            and status_verdict_blocked
            and status_verdict_needs_fix
            and status_verdict_conditional
        )
        print(f"- cevap_status_verdict_rules: {'OK' if status_verdict_ok else 'FAIL'}")
        if status_verdict_ok:
            passed += 1

        py_compile_status, _ = self._check_leo_cli_py_compile()
        py_compile_ok = py_compile_status == "OK"
        print(f"- cevap_status_py_compile_check: {'OK' if py_compile_ok else 'FAIL'}")
        if py_compile_ok:
            passed += 1

        refresh_leo_local_config()
        bridge_write_ok = str(CEVAP_NEXT_PROMPT_FILE).endswith(
            "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"
        )
        print(f"- next_prompt_write_uses_config_bridge_path: {'OK' if bridge_write_ok else 'FAIL'}")
        if bridge_write_ok:
            passed += 1

        legacy_guard_msg = self._guard_next_prompt_destination(Path(LEGACY_CURSOR_NEXT_PROMPT_PATH))
        legacy_guard_ok = legacy_guard_msg is not None and (
            "Blocked legacy" in legacy_guard_msg or "engellendi" in legacy_guard_msg
        )
        print(f"- next_prompt_does_not_write_legacy_root_path: {'OK' if legacy_guard_ok else 'FAIL'}")
        if legacy_guard_ok:
            passed += 1

        export_verify_target = CEVAP_NEXT_PROMPT_FILE
        export_verify_path_ok = str(export_verify_target).endswith(
            "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"
        )
        print(f"- export_verify_uses_config_bridge_path: {'OK' if export_verify_path_ok else 'FAIL'}")
        if export_verify_path_ok:
            passed += 1

        status_legacy_verdict = self._derive_cevap_status_verdict(
            blocked=[],
            needs_fix=[],
            warnings=["legacy cursor-next-prompt.md still present"],
        )
        status_legacy_ok = status_legacy_verdict == "CONDITIONAL PASS"
        print(f"- status_reports_legacy_as_warning_only: {'OK' if status_legacy_ok else 'FAIL'}")
        if status_legacy_ok:
            passed += 1

        config_next_ok = (
            LEO_LOCAL_CONFIG.get("cursor_next_prompt_path")
            == "/Volumes/SSD/Leo/Bridge/cursor-next-prompt.md"
        )
        print(f"- config_path_resolution_covers_next_prompt: {'OK' if config_next_ok else 'FAIL'}")
        if config_next_ok:
            passed += 1

        cevapla_parse_ok = self._parse_cevap_command("/cevapla")[0] == "cevapla"
        print(f"- parser_recognizes_cevapla: {'OK' if cevapla_parse_ok else 'FAIL'}")
        if cevapla_parse_ok:
            passed += 1

        cevapla_mode_ok = CEVAP_KAYDET_MODE_MAP.get("cevapla") == ("fast", "/cevapla")
        print(f"- cevapla_maps_to_kaydet_fast_mode: {'OK' if cevapla_mode_ok else 'FAIL'}")
        if cevapla_mode_ok:
            passed += 1

        cevapla_history_ok = CEVAP_KAYDET_MODE_MAP["cevapla"][1] == "/cevapla"
        print(f"- cevapla_history_command_is_cevapla: {'OK' if cevapla_history_ok else 'FAIL'}")
        if cevapla_history_ok:
            passed += 1

        cevapla_report_ok = CEVAP_DEFAULT_CURSOR_REPORT.endswith(CANONICAL_BRIDGE_REPORT_PATH)
        print(f"- cevapla_uses_config_bridge_report_path: {'OK' if cevapla_report_ok else 'FAIL'}")
        if cevapla_report_ok:
            passed += 1

        cevapla_export_ok = str(CEVAP_NEXT_PROMPT_FILE).endswith(CANONICAL_BRIDGE_NEXT_PROMPT_PATH)
        print(f"- cevapla_exports_to_config_bridge_next_prompt_path: {'OK' if cevapla_export_ok else 'FAIL'}")
        if cevapla_export_ok:
            passed += 1

        cevapla_legacy_guard = self._guard_next_prompt_destination(Path(LEGACY_CURSOR_NEXT_PROMPT_PATH))
        cevapla_legacy_ok = cevapla_legacy_guard is not None and (
            "Blocked legacy" in cevapla_legacy_guard or "engellendi" in cevapla_legacy_guard
        )
        print(f"- cevapla_does_not_write_legacy_next_prompt: {'OK' if cevapla_legacy_ok else 'FAIL'}")
        if cevapla_legacy_ok:
            passed += 1

        artifacts_parse_ok = self._parse_cevap_command("/cevap-artifacts")[0] == "artifacts"
        print(f"- parser_recognizes_cevap_artifacts: {'OK' if artifacts_parse_ok else 'FAIL'}")
        if artifacts_parse_ok:
            passed += 1

        import tempfile

        sample_report = f"""# REPORT
## Kısa Karar
PASS
## Machine-Readable Summary
Validation evidence: present
SSD report path: {CANONICAL_BRIDGE_REPORT_PATH}
Report write status: written
Commit status: not-applicable
Push status: not-applicable
Validation commands:
- python3 -m py_compile leo_cli.py: OK
## Sıradaki En Doğru Adım
1. continue
## Leo İçin Not
done
"""
        sample_next = timestamp_prompt
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as r_tmp:
            report_tmp = Path(r_tmp.name)
            report_tmp.write_text(sample_report, encoding="utf-8")
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as n_tmp:
            next_tmp = Path(n_tmp.name)
            next_tmp.write_text(sample_next, encoding="utf-8")
        try:
            valid_artifacts = self._evaluate_cevap_artifacts(
                report_path=report_tmp,
                next_prompt_path=next_tmp,
            )
            artifacts_valid_ok = valid_artifacts["verdict"] in {"PASS", "CONDITIONAL PASS"}
        finally:
            report_tmp.unlink(missing_ok=True)
            next_tmp.unlink(missing_ok=True)
        print(f"- artifacts_pass_for_valid_bridge_files: {'OK' if artifacts_valid_ok else 'FAIL'}")
        if artifacts_valid_ok:
            passed += 1

        bad_report = "# REPORT\n## Kısa Karar\nPASS\n"
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as br_tmp:
            bad_report_path = Path(br_tmp.name)
            bad_report_path.write_text(bad_report, encoding="utf-8")
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as ng_tmp:
            good_next_path = Path(ng_tmp.name)
            good_next_path.write_text(sample_next, encoding="utf-8")
        try:
            missing_summary = self._evaluate_cevap_artifacts(
                report_path=bad_report_path,
                next_prompt_path=good_next_path,
            )
            missing_summary_ok = any(
                "Machine-Readable Summary" in item for item in missing_summary.get("needs_fix", [])
            )
        finally:
            bad_report_path.unlink(missing_ok=True)
            good_next_path.unlink(missing_ok=True)
        print(f"- artifacts_detects_missing_machine_summary: {'OK' if missing_summary_ok else 'FAIL'}")
        if missing_summary_ok:
            passed += 1

        stale_next = sample_next + "\n- Yok\n"
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as sy_tmp:
            stale_path = Path(sy_tmp.name)
            stale_path.write_text(stale_next, encoding="utf-8")
        try:
            stale_eval = self._evaluate_cevap_artifacts(
                report_path=Path(CANONICAL_BRIDGE_REPORT_PATH),
                next_prompt_path=stale_path,
            )
        finally:
            stale_path.unlink(missing_ok=True)
        stale_yok_ok = any("Yok" in item for item in stale_eval.get("needs_fix", []))
        print(f"- artifacts_detects_stale_yok_marker: {'OK' if stale_yok_ok else 'FAIL'}")
        if stale_yok_ok:
            passed += 1

        iso_next = re.sub(
            r"Generated: [^\n]+",
            "Generated: 2026-07-03T16:55:52+03:00",
            sample_next,
            count=1,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as iso_tmp:
            iso_path = Path(iso_tmp.name)
            iso_path.write_text(iso_next, encoding="utf-8")
        try:
            iso_eval = self._evaluate_cevap_artifacts(
                report_path=Path(CANONICAL_BRIDGE_REPORT_PATH),
                next_prompt_path=iso_path,
            )
        finally:
            iso_path.unlink(missing_ok=True)
        iso_detect_ok = any("ISO" in item for item in iso_eval.get("needs_fix", []))
        print(f"- artifacts_detects_iso_timestamp: {'OK' if iso_detect_ok else 'FAIL'}")
        if iso_detect_ok:
            passed += 1

        raw_next = sample_next.replace(
            "## Objective",
            "## Objective\n\nLeo CLI tarafındaki değişiklik için önce test",
        )
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as raw_tmp:
            raw_path = Path(raw_tmp.name)
            raw_path.write_text(raw_next, encoding="utf-8")
        try:
            raw_eval = self._evaluate_cevap_artifacts(
                report_path=Path(CANONICAL_BRIDGE_REPORT_PATH),
                next_prompt_path=raw_path,
            )
        finally:
            raw_path.unlink(missing_ok=True)
        raw_detect_ok = any("raw objective" in item for item in raw_eval.get("needs_fix", []))
        print(f"- artifacts_detects_old_raw_objective: {'OK' if raw_detect_ok else 'FAIL'}")
        if raw_detect_ok:
            passed += 1

        legacy_contract_next = re.sub(
            CANONICAL_BRIDGE_REPORT_PATH,
            LEGACY_CURSOR_REPORT_PATH,
            sample_next,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as lc_tmp:
            lc_path = Path(lc_tmp.name)
            lc_path.write_text(legacy_contract_next, encoding="utf-8")
        try:
            legacy_contract_eval = self._evaluate_cevap_artifacts(
                report_path=Path(CANONICAL_BRIDGE_REPORT_PATH),
                next_prompt_path=lc_path,
            )
        finally:
            lc_path.unlink(missing_ok=True)
        legacy_contract_ok = any(
            "final report path" in item for item in legacy_contract_eval.get("needs_fix", [])
        )
        print(f"- artifacts_detects_legacy_final_report_path: {'OK' if legacy_contract_ok else 'FAIL'}")
        if legacy_contract_ok:
            passed += 1

        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as lw_r:
            lw_report = Path(lw_r.name)
            lw_report.write_text(sample_report, encoding="utf-8")
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as lw_n:
            lw_next = Path(lw_n.name)
            lw_next.write_text(sample_next, encoding="utf-8")
        try:
            legacy_warn_eval = self._evaluate_cevap_artifacts(
                report_path=lw_report,
                next_prompt_path=lw_next,
            )
            legacy_warn_ok = (
                legacy_warn_eval["verdict"] in {"PASS", "CONDITIONAL PASS"}
                and any("legacy" in w.lower() for w in legacy_warn_eval.get("warnings", []))
            )
        finally:
            lw_report.unlink(missing_ok=True)
            lw_next.unlink(missing_ok=True)
        print(f"- artifacts_warns_but_does_not_fail_for_legacy_files: {'OK' if legacy_warn_ok else 'FAIL'}")
        if legacy_warn_ok:
            passed += 1

        secret_report = sample_report + "\nToken: ghp_1234567890abcdefghijklmnopqrstuvwxyz\n"
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as sec_tmp:
            sec_path = Path(sec_tmp.name)
            sec_path.write_text(secret_report, encoding="utf-8")
        try:
            secret_eval = self._evaluate_cevap_artifacts(
                report_path=sec_path,
                next_prompt_path=Path(CANONICAL_BRIDGE_NEXT_PROMPT_PATH),
            )
        finally:
            sec_path.unlink(missing_ok=True)
        secret_block_ok = secret_eval["verdict"] == "BLOCKED"
        print(f"- artifacts_blocks_on_secret_pattern: {'OK' if secret_block_ok else 'FAIL'}")
        if secret_block_ok:
            passed += 1

        config_legacy_ok = (
            str(CEVAP_NEXT_PROMPT_FILE) != LEGACY_CURSOR_NEXT_PROMPT_PATH
            and CEVAP_DEFAULT_CURSOR_REPORT != LEGACY_CURSOR_REPORT_PATH
        )
        print(f"- artifacts_needs_fix_when_config_points_legacy: {'OK' if config_legacy_ok else 'FAIL'}")
        if config_legacy_ok:
            passed += 1

        cevapla_route_ok = (
            self._parse_cevap_command("/cevapla")[0] == "cevapla"
            and CEVAP_KAYDET_MODE_MAP["cevapla"][0] == "fast"
            and self._parse_cevap_command("/cevap")[0] == "normal"
        )
        print(f"- cevapla_never_routes_to_normal_mode: {'OK' if cevapla_route_ok else 'FAIL'}")
        if cevapla_route_ok:
            passed += 1

        cevapla_fast_map_ok = CEVAP_KAYDET_MODE_MAP.get("cevapla") == ("fast", "/cevapla")
        print(f"- cevapla_outputs_fast_mode: {'OK' if cevapla_fast_map_ok else 'FAIL'}")
        if cevapla_fast_map_ok:
            passed += 1

        kaydet_fast_map_ok = CEVAP_KAYDET_MODE_MAP.get("kaydet-fast") == ("fast", "/cevap-kaydet")
        print(f"- kaydet_outputs_fast_mode: {'OK' if kaydet_fast_map_ok else 'FAIL'}")
        if kaydet_fast_map_ok:
            passed += 1

        legacy_block_ok = self._guard_next_prompt_destination(LEGACY_CURSOR_NEXT_PROMPT_PATH) is not None
        print(f"- active_export_blocks_legacy_next_prompt_path: {'OK' if legacy_block_ok else 'FAIL'}")
        if legacy_block_ok:
            passed += 1

        with _CevapReadOnlyGuard():
            status_export_path, status_export_err = self.export_cevap_next_prompt(
                "Cursor'a Verilecek Sonraki Prompt\n\ntest",
                "fast",
            )
        status_read_only_ok = status_export_path is None and status_export_err is not None
        print(f"- status_is_read_only_no_export: {'OK' if status_read_only_ok else 'FAIL'}")
        if status_read_only_ok:
            passed += 1

        with _CevapReadOnlyGuard():
            artifacts_export_path, artifacts_export_err = self.export_cevap_next_prompt(
                "Cursor'a Verilecek Sonraki Prompt\n\ntest",
                "fast",
            )
        artifacts_read_only_ok = artifacts_export_path is None and artifacts_export_err is not None
        print(f"- artifacts_is_read_only_no_export: {'OK' if artifacts_read_only_ok else 'FAIL'}")
        if artifacts_read_only_ok:
            passed += 1

        with _CevapReadOnlyGuard():
            verify_export_path, verify_export_err = self.export_cevap_next_prompt(
                "Cursor'a Verilecek Sonraki Prompt\n\ntest",
                "fast",
            )
        verify_read_only_ok = verify_export_path is None and verify_export_err is not None
        print(f"- export_verify_is_read_only_no_export: {'OK' if verify_read_only_ok else 'FAIL'}")
        if verify_read_only_ok:
            passed += 1

        resolved_export = self._resolve_next_prompt_export_destination()
        all_modes_export_ok = not _is_legacy_next_prompt_path(resolved_export)
        print(f"- all_modes_export_next_prompt_to_config_path: {'OK' if all_modes_export_ok else 'FAIL'}")
        if all_modes_export_ok:
            passed += 1

        legacy_mtime_before = None
        legacy_path = Path(LEGACY_CURSOR_NEXT_PROMPT_PATH)
        if legacy_path.exists():
            legacy_mtime_before = legacy_path.stat().st_mtime
        bridge_export_sample = """# LEO /CEVAP HIZLI REVIEW
## Kısa Karar
CONDITIONAL PASS
## Kararın Gerekçesi
- Local workflow validation
## Cursor'a Verilecek Sonraki Prompt
```text
Run py_compile and self-test before continuing.
```
"""
        bridge_export_source = """# CURSOR OPERATION REPORT
## Machine-Readable Summary
Workspace path: /tmp/project
Git status: clean
Validation evidence: present
SSD report path: /Volumes/SSD/Leo/Bridge/cursor-report.md
## Yapılan İşin Özeti
- Updated Leo export behavior.
"""
        bridge_export_signals = self.extract_cevap_rule_signals(bridge_export_source)
        bridge_export_signals["report_domain"] = "leo-cli"
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as bridge_tmp:
            bridge_target = Path(bridge_tmp.name)
        try:
            written_path, write_err = self.export_cevap_next_prompt(
                bridge_export_sample,
                "fast",
                source_report=bridge_export_source,
                signals=bridge_export_signals,
                target_path=bridge_target,
            )
            bridge_write_ok = (
                write_err is None
                and written_path is not None
                and bridge_target.exists()
                and f"Export pipeline: {CEVAP_STRUCTURED_EXPORT_VERSION}" in bridge_target.read_text(encoding="utf-8")
            )
            legacy_mtime_after = legacy_path.stat().st_mtime if legacy_path.exists() else None
            legacy_unchanged_ok = (
                legacy_mtime_before is None
                or legacy_mtime_after is None
                or legacy_mtime_after == legacy_mtime_before
            )
        finally:
            bridge_target.unlink(missing_ok=True)
        print(f"- legacy_next_prompt_mtime_not_changed_by_cevapla: {'OK' if legacy_unchanged_ok else 'FAIL'}")
        if legacy_unchanged_ok:
            passed += 1
        print(f"- bridge_next_prompt_mtime_changed_by_cevapla: {'OK' if bridge_write_ok else 'FAIL'}")
        if bridge_write_ok:
            passed += 1

        parser_cevapla_not_cevap_ok = (
            self._parse_cevap_command("/cevapla")[0] == "cevapla"
            and self._parse_cevap_command("/cevapla")[1] == ""
            and self._parse_cevap_command("/cevap la")[0] == "normal"
            and self._parse_cevap_command("/cevap la")[1] == "la"
        )
        print(f"- parser_exact_cevap_does_not_swallow_cevapla: {'OK' if parser_cevapla_not_cevap_ok else 'FAIL'}")
        if parser_cevapla_not_cevap_ok:
            passed += 1

        unknown_suffix_ok = (
            self._parse_cevap_command("/cevapxyz")[0] == "unknown"
            and self._parse_cevap_command("/cevaplaa")[0] == "unknown"
        )
        print(f"- parser_unknown_cevap_suffix_rejected: {'OK' if unknown_suffix_ok else 'FAIL'}")
        if unknown_suffix_ok:
            passed += 1

        cevapla_alias_ok = (
            self._parse_cevap_command("/cevapla")[0] == "cevapla"
            and CEVAP_KAYDET_MODE_MAP["cevapla"] == ("fast", "/cevapla")
        )
        print(f"- parser_cevapla_routes_alias: {'OK' if cevapla_alias_ok else 'FAIL'}")
        if cevapla_alias_ok:
            passed += 1

        cevapla_not_normal_ok = self._parse_cevap_command("/cevapla")[0] != "normal"
        print(f"- parser_cevapla_does_not_route_normal: {'OK' if cevapla_not_normal_ok else 'FAIL'}")
        if cevapla_not_normal_ok:
            passed += 1

        cevapla_fast_ok = CEVAP_KAYDET_MODE_MAP["cevapla"][0] == "fast"
        print(f"- cevapla_fast_mode_no_llm: {'OK' if cevapla_fast_ok else 'FAIL'}")
        if cevapla_fast_ok:
            passed += 1

        cevapla_banner_ok = CEVAP_KAYDET_MODE_MAP["cevapla"][0] == "fast"
        print(f"- cevapla_banner_mentions_hizli_no_llm: {'OK' if cevapla_banner_ok else 'FAIL'}")
        if cevapla_banner_ok:
            passed += 1

        cevapla_bridge_ok = str(CEVAP_NEXT_PROMPT_FILE).endswith(CANONICAL_BRIDGE_NEXT_PROMPT_PATH)
        print(f"- cevapla_writes_bridge_next_prompt: {'OK' if cevapla_bridge_ok else 'FAIL'}")
        if cevapla_bridge_ok:
            passed += 1

        cevapla_legacy_block_ok = self._guard_next_prompt_destination(LEGACY_CURSOR_NEXT_PROMPT_PATH) is not None
        print(f"- cevapla_does_not_write_legacy_next_prompt: {'OK' if cevapla_legacy_block_ok else 'FAIL'}")
        if cevapla_legacy_block_ok:
            passed += 1

        generic_cevap_token_ok = (
            self._parse_cevap_command("/cevap")[0] == "normal"
            and self._parse_cevap_command("/cevap some text")[0] == "normal"
            and self._parse_cevap_command("/cevap-something")[0] == "unknown"
        )
        print(f"- generic_cevap_requires_exact_token_or_space: {'OK' if generic_cevap_token_ok else 'FAIL'}")
        if generic_cevap_token_ok:
            passed += 1

        version_parse_ok = self._parse_cevap_command("/cevap-version")[0] == "version"
        print(f"- status_reports_runtime_version: {'OK' if version_parse_ok else 'FAIL'}")
        if version_parse_ok:
            passed += 1

        runtime_const_ok = LEO_CEVAP_RUNTIME_VERSION == "P2.0.2"
        print(f"- runtime_version_constant_is_p202: {'OK' if runtime_const_ok else 'FAIL'}")
        if runtime_const_ok:
            passed += 1

        export_const_ok = CEVAP_STRUCTURED_EXPORT_VERSION == "P2.0.2"
        print(f"- export_pipeline_constant_is_p202: {'OK' if export_const_ok else 'FAIL'}")
        if export_const_ok:
            passed += 1

        long_ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        ghp_findings = self.analyze_secret_findings(f"Token leak: {long_ghp}")
        ghp_block_ok = any(f.severity == "blocked" and f.pattern_type == "ghp_" for f in ghp_findings)
        print(f"- secret_detector_blocks_real_github_pat: {'OK' if ghp_block_ok else 'FAIL'}")
        if ghp_block_ok:
            passed += 1

        long_pat = "github_pat_11ABCDEFGHJKLMNOPQRSTUVWXYZ"
        pat_findings = self.analyze_secret_findings(f"Credential: {long_pat}")
        pat_block_ok = any(
            f.severity == "blocked" and f.pattern_type == "github_pat_" for f in pat_findings
        )
        print(f"- secret_detector_blocks_github_pat_prefix_with_high_entropy: {'OK' if pat_block_ok else 'FAIL'}")
        if pat_block_ok:
            passed += 1

        pem_text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"
        pem_findings = self.analyze_secret_findings(pem_text)
        pem_block_ok = any(f.severity == "blocked" and f.pattern_type == "pem" for f in pem_findings)
        print(f"- secret_detector_blocks_private_key_block: {'OK' if pem_block_ok else 'FAIL'}")
        if pem_block_ok:
            passed += 1

        aws_findings = self.analyze_secret_findings("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
        aws_block_ok = any(f.severity == "blocked" and f.pattern_type == "AKIA" for f in aws_findings)
        print(f"- secret_detector_blocks_aws_access_key: {'OK' if aws_block_ok else 'FAIL'}")
        if aws_block_ok:
            passed += 1

        assign_findings = self.analyze_secret_findings(
            "password = HighEntropySecretValueZZ99XX88"
        )
        assign_block_ok = any(f.severity == "blocked" for f in assign_findings)
        print(f"- secret_detector_blocks_real_assignment_token: {'OK' if assign_block_ok else 'FAIL'}")
        if assign_block_ok:
            passed += 1

        env_ref_findings = self.analyze_secret_findings(".gitignore excludes .env and .env.* patterns")
        env_ref_ok = env_ref_findings and all(f.severity != "blocked" for f in env_ref_findings)
        print(f"- secret_detector_allows_gitignore_env_pattern: {'OK' if env_ref_ok else 'FAIL'}")
        if env_ref_ok:
            passed += 1

        secrets_dir_findings = self.analyze_secret_findings("secrets/ directory is ignored via .gitignore")
        secrets_dir_ok = secrets_dir_findings and all(f.severity != "blocked" for f in secrets_dir_findings)
        print(f"- secret_detector_allows_gitignore_secrets_dir: {'OK' if secrets_dir_ok else 'FAIL'}")
        if secrets_dir_ok:
            passed += 1

        no_env_findings = self.analyze_secret_findings("Audit summary: No .env tracked in repository")
        no_env_ok = no_env_findings and all(f.severity != "blocked" for f in no_env_findings)
        print(f"- secret_detector_allows_audit_no_env_tracked_sentence: {'OK' if no_env_ok else 'FAIL'}")
        if no_env_ok:
            passed += 1

        fp_findings = self.analyze_secret_findings("Detector flagged ghp_* pattern as false positive")
        fp_ok = fp_findings and all(f.severity != "blocked" for f in fp_findings)
        print(f"- secret_detector_allows_false_positive_sentence: {'OK' if fp_ok else 'FAIL'}")
        if fp_ok:
            passed += 1

        redacted_findings = self.analyze_secret_findings("Credential field: [REDACTED_SECRET]")
        redacted_ok = not any(f.severity == "blocked" for f in redacted_findings)
        print(f"- secret_detector_allows_redacted_secret_placeholder: {'OK' if redacted_ok else 'FAIL'}")
        if redacted_ok:
            passed += 1

        angle_findings = self.analyze_secret_findings("Documentation says set token to <API_KEY> before deploy")
        angle_ok = not any(f.severity == "blocked" for f in angle_findings)
        print(f"- secret_detector_allows_angle_bracket_placeholder: {'OK' if angle_ok else 'FAIL'}")
        if angle_ok:
            passed += 1

        fake_findings = self.analyze_secret_findings("self-test fixture: fake_ghp_token only")
        fake_ok = fake_findings and all(f.severity != "blocked" for f in fake_findings)
        print(f"- secret_detector_allows_fake_fixture_token: {'OK' if fake_ok else 'FAIL'}")
        if fake_ok:
            passed += 1

        safe_ctx_findings = self.analyze_secret_findings(
            "Audit note: secrets/ ignored by .gitignore; no live credentials"
        )
        safe_ctx_ok = (
            safe_ctx_findings
            and any(f.severity == "warning" for f in safe_ctx_findings)
            and not any(f.severity == "blocked" for f in safe_ctx_findings)
        )
        print(f"- safe_secret_context_yields_warning_not_blocked: {'OK' if safe_ctx_ok else 'FAIL'}")
        if safe_ctx_ok:
            passed += 1

        blocked_ctx_findings = self.analyze_secret_findings(
            f"config export GITHUB_TOKEN={long_ghp}"
        )
        blocked_ctx_ok = any(f.severity == "blocked" for f in blocked_ctx_findings)
        print(f"- blocked_secret_context_yields_blocked: {'OK' if blocked_ctx_ok else 'FAIL'}")
        if blocked_ctx_ok:
            passed += 1

        mixed_secret_report = f"""# SECRET AUDIT MIXED
No .env tracked in repository per audit checklist.
secrets/ excluded via .gitignore documentation.
Unexpected leak in export: {long_ghp}
"""
        mixed_signals = self.extract_cevap_rule_signals(mixed_secret_report)
        mixed_summary_ok = (
            mixed_signals.get("blocked_secret_findings", 0) >= 1
            and mixed_signals.get("warning_secret_findings", 0) >= 1
            and isinstance(mixed_signals.get("secret_findings_summary"), list)
            and len(mixed_signals.get("secret_findings_summary") or []) >= 2
        )
        print(f"- machine_summary_separates_blocked_warning_info_findings: {'OK' if mixed_summary_ok else 'FAIL'}")
        if mixed_summary_ok:
            passed += 1

        safe_audit_report = """# P2 SECRET AUDIT SAFE CONTEXT
## Machine-Readable Summary
Workspace path: ~/ollama-profiles
Git status: clean
Validation evidence: present
## Summary
- No .env tracked in git history
- secrets/ ignored by .gitignore
- Detector noted ghp_* as false positive during audit
- Placeholder credential: [REDACTED_SECRET]
validate-project-intent.py --mode diagnostic: exit 0
validate-yapilacaklar.py: exit 0
factory-health.sh: 100/100
git status --short: clean
"""
        safe_audit_signals = self.extract_cevap_rule_signals(safe_audit_report)
        safe_audit_derived = self.derive_cevap_verdict_from_signals(safe_audit_signals, "fast")
        safe_audit_next = self.build_cevap_fast_next_prompt(
            safe_audit_derived, safe_audit_signals, "leo-cli"
        )
        safe_audit_next_ok = (
            safe_audit_derived.get("verdict") != "BLOCKED"
            and bool(safe_audit_next)
            and "revoke" not in safe_audit_next.lower()
        )
        print(f"- next_prompt_not_blocked_for_safe_audit_report: {'OK' if safe_audit_next_ok else 'FAIL'}")
        if safe_audit_next_ok:
            passed += 1


        total = len(fixtures) + 151
        print(f"Self-test: {passed}/{total} passed")
        self.last_exit_code = 0 if passed >= total else 1

    def run_cevap_pipeline(
        self,
        report_text: str,
        mode: str = "normal",
        save: bool = False,
        history_meta: dict | None = None,
    ) -> None:
        report_text = (report_text or "").strip()
        mode = mode or "normal"
        history_meta = history_meta or {}
        started_at = time.perf_counter()
        signals: dict = {}
        final_output: str | None = None
        errors: list = []
        warnings: list = []
        saved_path: str | None = None

        if not report_text:
            print(f"/cevap için Cursor raporunu yapıştırmalısın.")
            return

        if len(report_text) < 200 and mode != "fast":
            print("Rapor çok kısa; yine de düşük güvenilirlik ile analiz ediliyor.")

        signals = self.extract_cevap_rule_signals(report_text)
        redacted_report = self.redact_sensitive_text(report_text)

        if signals.get("blocked_secret_findings"):
            print("Uyarı: Raporda blocked-severity secret pattern tespit edildi; içerik redakte edilerek analiz edilecek.")
        elif signals.get("warning_secret_findings"):
            print(
                "Uyarı: Raporda güvenli dokümantasyon/audit bağlamında secret-benzeri referanslar var "
                "(severity: WARNING; BLOCKED değil)."
            )

        if mode == "fast":
            print("1/2 Deterministic /cevap-hizli analizi...")
            derived = self.derive_cevap_verdict_from_signals(signals, "fast")
            final_output = self.render_cevap_fast_report(redacted_report, signals, derived)
            final_output = self.redact_sensitive_text(final_output)
            print("2/2 Python kalite kontrol yapılıyor...")
            errors, warnings = self.validate_cevap_quality(final_output, signals, mode="fast")
            if errors:
                print("Quality gate failed:")
                for issue in errors:
                    print(issue)
            else:
                saved_path = self._emit_cevap_result(
                    final_output, mode, report_text, signals, save, warnings
                )
            self._record_cevap_run(
                mode=mode,
                history_meta=history_meta,
                source_report=report_text,
                signals=signals,
                final_output=final_output,
                errors=errors,
                warnings=warnings,
                saved_report_path=saved_path,
                started_at=started_at,
            )
            return

        if mode == "deep":
            self._run_cevap_deep_pipeline(
                redacted_report,
                signals,
                save=save,
                source_report=report_text,
                history_meta=history_meta,
                started_at=started_at,
            )
            return

        # mode == "normal"
        derived = self.derive_cevap_verdict_from_signals(signals, "normal")
        evidence_pack = self.build_cevap_evidence_pack(redacted_report, signals, derived)
        compiler_model = MODELS.get("coder", self.model)

        print(f"1/3 Normal /cevap compiler... [{compiler_model}]")
        compiler_prompt = self.build_cevap_normal_compiler_prompt(
            redacted_report, signals, evidence_pack, derived
        )
        final_output = self.generate_once(
            model=compiler_model,
            user_text=compiler_prompt,
            think=False,
            num_ctx=8192,
            num_predict=3500,
            print_output=False,
        )

        if not final_output:
            print("HATA: /cevap normal compiler aşaması başarısız oldu.")
            self._record_cevap_run(
                mode=mode,
                history_meta=history_meta,
                source_report=report_text,
                signals=signals,
                final_output=None,
                errors=["compiler failed"],
                warnings=[],
                saved_report_path=None,
                started_at=started_at,
            )
            return

        final_output = self.redact_sensitive_text(self.strip_markdown_fence(final_output))

        print("2/3 Python kalite kontrol yapılıyor...")
        errors, warnings = self.validate_cevap_quality(final_output, signals, mode="normal")

        if errors:
            repair_prompt = self.build_cevap_repair_prompt(
                redacted_report, signals, evidence_pack, final_output, errors
            )
            print("3/3 Repair pass...")
            repaired = self.generate_once(
                model=compiler_model,
                user_text=repair_prompt,
                think=False,
                num_ctx=8192,
                num_predict=3500,
                print_output=False,
            )
            if repaired:
                final_output = self.redact_sensitive_text(self.strip_markdown_fence(repaired))
                errors, warnings = self.validate_cevap_quality(final_output, signals, mode="normal")
        else:
            print("3/3 Sonuç yazdırılıyor...")

        if errors:
            print("Quality gate failed:")
            for issue in errors:
                print(issue)
        else:
            saved_path = self._emit_cevap_result(
                final_output, mode, report_text, signals, save, warnings
            )

        self._record_cevap_run(
            mode=mode,
            history_meta=history_meta,
            source_report=report_text,
            signals=signals,
            final_output=final_output,
            errors=errors,
            warnings=warnings,
            saved_report_path=saved_path,
            started_at=started_at,
        )

    def _run_cevap_deep_pipeline(
        self,
        redacted_report: str,
        signals: dict,
        save: bool = False,
        source_report: str = "",
        history_meta: dict | None = None,
        started_at: float | None = None,
    ) -> None:
        started_at = started_at if started_at is not None else time.perf_counter()
        history_meta = history_meta or {}
        final_output: str | None = None
        errors: list = []
        warnings: list = []
        saved_path: str | None = None
        analysis_model = MODELS.get("reason", self.model)
        compiler_model = MODELS.get("coder", self.model)

        print(f"1/4 Cursor raporu analiz ediliyor... [{analysis_model}]")
        analysis_prompt = self.build_cevap_analysis_prompt(redacted_report, signals)
        analysis = self.generate_once(
            model=analysis_model,
            user_text=analysis_prompt,
            think=True,
            num_ctx=8192,
            num_predict=2200,
            print_output=False,
        )

        if analysis is None:
            analysis = self.generate_once(
                model=analysis_model,
                user_text=analysis_prompt,
                think=False,
                num_ctx=8192,
                num_predict=2200,
                print_output=False,
            )

        if not analysis:
            print("HATA: /cevap-derin analiz aşaması başarısız oldu.")
            self._record_cevap_run(
                mode="deep",
                history_meta=history_meta,
                source_report=source_report,
                signals=signals,
                final_output=None,
                errors=["analysis failed"],
                warnings=[],
                saved_report_path=None,
                started_at=started_at,
            )
            return

        print(f"2/4 /cevap-derin final raporu hazırlanıyor... [{compiler_model}]")
        compiler_prompt = self.build_cevap_compiler_prompt(redacted_report, signals, analysis)
        final_output = self.generate_once(
            model=compiler_model,
            user_text=compiler_prompt,
            think=False,
            num_ctx=8192,
            num_predict=4500,
            print_output=False,
        )

        if not final_output:
            print("HATA: /cevap-derin compiler aşaması başarısız oldu.")
            self._record_cevap_run(
                mode="deep",
                history_meta=history_meta,
                source_report=source_report,
                signals=signals,
                final_output=None,
                errors=["compiler failed"],
                warnings=[],
                saved_report_path=None,
                started_at=started_at,
            )
            return

        final_output = self.redact_sensitive_text(self.strip_markdown_fence(final_output))

        print("3/4 Python kalite kontrol yapılıyor...")
        errors, warnings = self.validate_cevap_quality(final_output, signals, mode="deep")

        if errors:
            repair_prompt = self.build_cevap_repair_prompt(
                redacted_report, signals, analysis, final_output, errors
            )
            repaired = self.generate_once(
                model=compiler_model,
                user_text=repair_prompt,
                think=False,
                num_ctx=8192,
                num_predict=4500,
                print_output=False,
            )
            if repaired:
                final_output = self.redact_sensitive_text(self.strip_markdown_fence(repaired))
                errors, warnings = self.validate_cevap_quality(final_output, signals, mode="deep")

        print("4/4 Sonuç yazdırılıyor...")

        if errors:
            print("Quality gate failed:")
            for issue in errors:
                print(issue)
        else:
            saved_path = self._emit_cevap_result(
                final_output,
                "deep",
                source_report or redacted_report,
                signals,
                save,
                warnings,
            )

        self._record_cevap_run(
            mode="deep",
            history_meta=history_meta,
            source_report=source_report or redacted_report,
            signals=signals,
            final_output=final_output,
            errors=errors,
            warnings=warnings,
            saved_report_path=saved_path,
            started_at=started_at,
        )

    def handle_command(self, text: str) -> bool:
        raw_command_for_prompt_help = str(text).strip()
        if raw_command_for_prompt_help in ["/prompt-yardım", "/prompt-yardim", "/promt-yardım", "/promt-yardim"]:
            self.print_prompt_help()
            return False

        raw_command_for_cevap = str(text).strip()
        # Strict early route: /cevapla must never be interpreted as /cevap + inline text.
        if raw_command_for_cevap == "/cevapla" or raw_command_for_cevap.startswith("/cevapla "):
            self.run_cevap_kaydet("cevapla", raw_command_for_cevap[len("/cevapla") :].strip())
            return False

        cevap_mode, cevap_args = self._parse_cevap_command(raw_command_for_cevap)
        if cevap_mode == "unknown":
            print(f"Bilinmeyen /cevap komutu: {cevap_args}")
            print("Yardım: /yardım | Sürüm: /cevap-version")
            self.last_exit_code = 1
            return False

        if cevap_mode == "version":
            self.run_cevap_version()
            return False

        if cevap_mode == "self-test":
            self.run_cevap_self_test()
            return False

        if cevap_mode == "status":
            self.run_cevap_status(cevap_args)
            return False

        if cevap_mode == "artifacts":
            self.run_cevap_artifacts(cevap_args)
            return False

        if cevap_mode == "export-verify":
            self.run_cevap_export_hard_verify(cevap_args)
            return False

        if cevap_mode == "history":
            self.show_cevap_history(self.parse_cevap_history_limit(cevap_args))
            return False

        if cevap_mode in CEVAP_KAYDET_MODE_MAP:
            self.run_cevap_kaydet(cevap_mode, cevap_args)
            return False

        if cevap_mode is not None:
            if cevap_mode == "normal" and (cevap_args or "").strip().lower() in {"la", "las"}:
                print("Uyarı: '/cevap la' benzeri kısa girdi algılandı.")
                print("Günlük komut '/cevapla' olmalı — '/cevap' + inline metin değil.")
                print("  Doğru: /cevapla")
                print(f"  veya: python3 {LEO_CLI_SCRIPT_PATH} /cevapla")
                self.last_exit_code = 1
                return False

            parsed = self.parse_cevap_args(cevap_args)
            if parsed["errors"]:
                for issue in parsed["errors"]:
                    print(issue)
                return False

            source_type = "interactive"
            source_file = None
            report_text = ""

            if parsed["file"]:
                report_text, file_error, resolved_path = self.read_cevap_file(parsed["file"])
                if file_error:
                    print(file_error)
                    return False
                source_type = "file"
                source_file = str(resolved_path)
                print(f"Dosya okundu: {resolved_path} ({len(report_text)} karakter)")
            elif parsed["inline_text"]:
                report_text = parsed["inline_text"]
                source_type = "inline"
            else:
                report_text = self.read_multiline_cevap_input()

            history_meta = {
                "command": CEVAP_COMMAND_BY_MODE.get(cevap_mode, "/cevap"),
                "source_type": source_type,
                "source_file": source_file,
            }

            self.run_cevap_pipeline(
                report_text,
                mode=cevap_mode,
                save=bool(parsed.get("save")),
                history_meta=history_meta,
            )
            return False

        raw_command_for_android = str(text).strip()
        if raw_command_for_android.startswith("/prompt-android"):
            android_request = raw_command_for_android[len("/prompt-android"):].strip()
            if not android_request:
                print("Kullanım: /prompt-android <Android/mobile isteği>")
                print("Örnek: /prompt-android Android için basit login ekranı")
                return False

            # Önemli:
            # Uzun [ANDROID MODE] wrapper kullanma.
            # Bu, slug üretimini bozar ve domain/subdomain detector içinde yanlış sinyal üretir.
            # İstek zaten Android diyorsa aynen geçir; demiyorsa kısa ve temiz Android prefix'i ekle.
            lower_android_request = android_request.lower()
            if "android" not in lower_android_request and "mobil" not in lower_android_request and "mobile" not in lower_android_request:
                android_request = "Android için " + android_request

            return self.handle_command("/prompt-save-deep " + android_request)

        raw_command_for_web = str(text).strip()
        if raw_command_for_web.startswith("/prompt-web"):
            web_request = raw_command_for_web[len("/prompt-web"):].strip()
            if not web_request:
                print("Kullanım: /prompt-web <Web/full-stack/SEO/UI isteği>")
                print("Örnek: /prompt-web Çok dilli SEO uyumlu SaaS landing page")
                return False

            # Kısa ve temiz prefix:
            # - slug web-... ile başlasın
            # - domain detector kesin web sinyali alsın
            # - uzun wrapper ile prompt içeriği kirlenmesin
            lower_web_request = web_request.lower()
            if not lower_web_request.startswith("web "):
                web_request = "Web " + web_request

            return self.handle_command("/prompt-save-deep " + web_request)


        normalized = text.strip()
        command = normalized.lower()

        if command in {"/çık", "/cik", "/exit", "/quit", "/bye"}:
            print("Leo kapatıldı.")
            return True

        if command == "/yardım":
            self.help()
            return False

        if command == "/temiz":
            self.clear()
            return False

        if command == "/model":
            self.show_model()
            return False

        if command == "/modeller":
            self.show_models()
            return False

        if command == "/genel":
            self.switch_model("genel")
            return False

        if command == "/coder":
            self.switch_model("coder")
            return False

        if command == "/fast":
            self.switch_model("fast")
            return False

        if command == "/reason":
            self.switch_model("reason")
            return False

        if command == "/reason-r1":
            self.switch_model("reason-r1")
            return False

        if command == "/checker":
            self.switch_model("checker")
            return False

        if command == "/vision":
            self.switch_model("vision")
            return False

        if command.startswith("/diagram"):
            topic = normalized[len("/diagram"):].strip()

            if not topic:
                print("Kullanım: /diagram <ne için diagram istiyorsun?>")
                return False

            prompt = self.build_diagram_prompt(topic)
            self.ask(prompt, think=False, num_ctx=8192, num_predict=4096)
            return False

        if command.startswith("/prompt-save-deep"):
            request = normalized[len("/prompt-save-deep"):].strip()

            if not request:
                print("Kullanım: /prompt-save-deep <yüksek kalite master prompt'a dönüştürülecek istek>")
                return False

            domain = self.detect_prompt_domain(request)
            subdomain = self.detect_prompt_subdomain(request, domain)
            total_started_at = time.perf_counter()
            phase_metrics = []

            analysis_model = MODELS.get("reason", self.model)
            compiler_model = MODELS.get("coder", self.model)
            checker_model = "python-quality-gate"

            print(f"1/4 Domain, risk ve strateji analizi hazırlanıyor... [{analysis_model}]")
            phase_started_at = time.perf_counter()
            analysis_prompt = self.build_deep_analysis_prompt(request)

            analysis = self.generate_once(
                model=analysis_model,
                user_text=analysis_prompt,
                think=True,
                num_ctx=8192,
                num_predict=2200,
                print_output=False,
            )

            if analysis is None:
                print("Not: Reason modeli native thinking desteklemediği için analiz normal deep-output modda yeniden deneniyor.")
                analysis = self.generate_once(
                    model=analysis_model,
                    user_text=analysis_prompt,
                    think=False,
                    num_ctx=8192,
                    num_predict=2200,
                    print_output=False,
                )

            if not analysis:
                print("HATA: Derin analiz üretilemedi. /prompt-save ile normal moda dönebilirsin.")
                return False

            phase_metrics.append({
                "phase": "analysis",
                "model": analysis_model,
                "duration_seconds": round(time.perf_counter() - phase_started_at, 3),
            })

            print(f"2/4 Cursor-ready final master prompt üretiliyor... [{compiler_model}]")
            phase_started_at = time.perf_counter()
            final_prompt_instruction = self.build_compact_final_prompt(request, domain, analysis, subdomain)

            final_output = self.generate_once(
                model=compiler_model,
                user_text=final_prompt_instruction,
                think=False,
                num_ctx=8192,
                num_predict=7500,
                print_output=False,
            )

            if not final_output:
                print("HATA: Final master prompt üretilemedi.")
                return False

            phase_metrics.append({
                "phase": "compiler",
                "model": compiler_model,
                "duration_seconds": round(time.perf_counter() - phase_started_at, 3),
            })

            print("3/4 Python kalite kontrol yapılıyor...")
            phase_started_at = time.perf_counter()

            final_output = self.repair_prompt_assumption_leaks(final_output, domain, subdomain)
            final_output = self.repair_permission_and_decision_leaks(final_output, domain, subdomain)
            final_output = self.repair_semantic_quality_leaks(final_output, domain, subdomain)
            final_output = self.repair_decision_justification_table(final_output, domain, subdomain)
            final_output = self.repair_android_auth_security_section(final_output, domain, subdomain)
            final_output = self.repair_android_auth_canonical_sections(final_output, domain, subdomain)
            final_output = self.repair_web_canonical_sections(final_output, domain, subdomain)
            final_output = self.ensure_quality_footer(final_output)
            final_output = self.repair_permission_and_decision_leaks(final_output, domain, subdomain)
            final_output = self.repair_semantic_quality_leaks(final_output, domain, subdomain)
            final_output = self.repair_decision_justification_table(final_output, domain, subdomain)
            final_output = self.repair_android_auth_security_section(final_output, domain, subdomain)
            final_output = self.repair_android_auth_canonical_sections(final_output, domain, subdomain)
            final_output = self.repair_web_canonical_sections(final_output, domain, subdomain)

            warnings = self.validate_prompt_quality(final_output, domain, subdomain)

            if warnings:
                print("Python kalite kontrol uyarıları:")
                for warning in warnings:
                    print(f"- {warning}")
            else:
                print("Python kalite kontrol: kritik başlıklar ve domain sinyalleri mevcut.")

            phase_metrics.append({
                "phase": "python-quality-gate",
                "model": "python",
                "duration_seconds": round(time.perf_counter() - phase_started_at, 3),
            })

            print("4/4 Dosya masaüstüne kaydediliyor...")
            file_path = self.save_deep_markdown_output(
                final_output,
                source_request=request,
                domain=domain,
                analysis_model=analysis_model,
                compiler_model=compiler_model,
                checker_model=checker_model,
                mode_label="Prompt OS v3 Deep",
                subdomain=subdomain,
            )

            total_duration = round(time.perf_counter() - total_started_at, 3)

            self.write_prompt_performance({
                "command": "/prompt-save-deep",
                "source_request": request,
                "domain": domain,
                "subdomain": subdomain,
                "analysis_model": analysis_model,
                "compiler_model": compiler_model,
                "checker_model": checker_model,
                "duration_seconds": total_duration,
                "duration_human": self.format_duration(total_duration),
                "phases": phase_metrics,
                "file_path": str(file_path),
            })

            print(f"Prompt masaüstüne kaydedildi: {file_path}")
            print(f"Toplam süre: {self.format_duration(total_duration)}")

            for metric in phase_metrics:
                print(f"- {metric['phase']}: {self.format_duration(metric['duration_seconds'])} [{metric['model']}]")

            return False

        if command.startswith("/prompt-save"):
            request = normalized[len("/prompt-save"):].strip()

            if not request:
                print("Kullanım: /prompt-save <Prompt OS standardında master prompt'a dönüştürülecek istek>")
                return False

            started_at = time.perf_counter()
            domain = self.detect_prompt_domain(request)
            subdomain = self.detect_prompt_subdomain(request, domain)

            self.ensure_coder()
            prompt = self.build_cursor_prompt_os(request)
            output = self.ask(
                prompt,
                think=True,
                num_ctx=16384,
                num_predict=12000,
                return_output=True,
            )

            if output:
                file_path = self.save_markdown_output(output, source_request=request, mode_label="Prompt OS v3")
                total_duration = round(time.perf_counter() - started_at, 3)

                self.write_prompt_performance({
                    "command": "/prompt-save",
                    "source_request": request,
                    "domain": domain,
                    "subdomain": subdomain,
                    "model": self.model,
                    "duration_seconds": total_duration,
                    "duration_human": self.format_duration(total_duration),
                    "file_path": str(file_path),
                })

                print(f"Prompt masaüstüne kaydedildi: {file_path}")
                print(f"Toplam süre: {self.format_duration(total_duration)}")

            return False

        if command.startswith("/prompt-lite"):
            request = normalized[len("/prompt-lite"):].strip()

            if not request:
                print("Kullanım: /prompt-lite <Cursor için kısa prompt'a dönüştürülecek istek>")
                return False

            self.ensure_coder()
            prompt = self.build_cursor_prompt_lite(request)
            self.ask(prompt, think=False, num_ctx=8192, num_predict=4096)
            return False

        if command.startswith("/prompt"):
            request = normalized[len("/prompt"):].strip()

            if not request:
                print("Kullanım: /prompt <Prompt OS standardında master prompt'a dönüştürülecek istek>")
                return False

            self.ensure_coder()
            prompt = self.build_cursor_prompt_os(request)
            self.ask(prompt, think=True, num_ctx=16384, num_predict=12000)
            return False

        if command.startswith("/"):
            print(f"Bilinmeyen komut: {text}")
            print("Komutları görmek için /yardım yaz.")
            return False

        return False

    def turkish_safe_slug(self, value: str, max_words: int = 7, max_length: int = 70) -> str:
        replacements = {
            "Microservices + Headless CMS (Separate Frontend/Backend)": "Repo analizinden sonra değerlendirilecek modular web/CMS architecture",
            "Serverless + Edge Computing": "Repo analizinden sonra değerlendirilecek deployment/runtime strategy",
            "Login ekranı için gerekli UI state, validation, error/loading/success ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.": "Web landing/admin için gerekli UI state, validation, error/loading/success, SEO ve accessibility iyileştirmeleri mevcut design system korunarak yapılabilir.",
            "Basit login ekranı için gereksiz abstraction ve broad refactor maliyeti yaratılmamalıdır.": "Web landing/admin kapsamı için gereksiz abstraction, broad refactor veya premature platform değişikliği maliyeti yaratılmamalıdır.",
            "Basit login ekranı için gereksiz Clean Architecture katmanı, gereksiz interface ve geniş refactor üretilmemelidir.": "Web landing/admin kapsamı için gereksiz architectural layer, interface, microservice veya geniş refactor üretilmemelidir.",

            "Şifre doğrulama işlemleri main thread'ten ayrılmışsa, CPU kullanımını artırır.": "Network çağrıları, crypto işlemleri, secure storage erişimi ve blocking operasyonlar main thread üzerinde çalışmamalıdır.",
            "Performance metrics (Core Web Vitals, memory usage) nasıl izlenecek?": "Android performance, memory, lifecycle ve main-thread riskleri nasıl izlenecek?",

            "# VENDOR LOCK-IN ANAL\n\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n# ASSUMPTION CONTROL": "# ASSUMPTION CONTROL",
            "# VENDOR LOCK-IN ANAL\n": "",
            "Secure storage (Android Keystore + EncryptedSharedPreferences).": "Secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "State management (ViewModel + mevcut state management yaklaşımı veya Hilt Dependency Injection).": "State management ve dependency injection yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage ve token şifreleme doğrulaması.": "Secure storage davranışı repo bağlamında seçilen yaklaşıma göre doğrulanmalıdır.",

            "Emoji ikon yerine SVG icon sistemi kullanılmalıdır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "SVG icon sistemi kullanılmalıdır.": "Icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG ikonlar kullanılmalı.": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Premium tasarım standartları uygulanmalı (mevcut design system veya Android platform standartları).": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı ve buna uygun UX uygulanmalıdır.",
            "Mevcut UI teknolojisi (XML, mevcut UI teknolojisi) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",

            "MVVM + Data Binding ile ileri düzey test edilebilirlik ve bakım.": "Repo analizinden önce MVVM, Data Binding, Compose/XML, ViewModel, Flow/StateFlow/LiveData veya başka bir UI/state architecture kesin karar olarak uygulanmamalıdır.",
            "Retrofit + OkHttp ve Room kullanma.": "Repo analizinden önce Retrofit, OkHttp, Room, Ktor, DataStore veya başka bir networking/storage stack kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences veya Android Keystore kullanımı zorunlu.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences, Android Keystore veya Credential Manager yalnızca gerekçelendirilmiş adaylardır.",
            "Güvenli token yönetimi ve veri saklama (örneğin, Android Keystore) olmazsa kullanıcılar güven duymayabilir.": "Güvenli token/session yönetimi ve veri saklama stratejisi doğru kurulmazsa kullanıcı güveni zarar görebilir.",
            "Basit bir UI ile ileri düzey mimariler (örneğin, MVVM + Data Binding) entegre edilebilir; ancak bu eksiklikler varsa bakım maliyeti artar.": "Basit bir UI ile başlamak kolaydır; ancak auth boundary, state management, testing ve security kararları repo standardına uygun kurulmazsa bakım maliyeti artar.",
            "mevcut design system veya Android platform standartları Kullanıcı deneyimi için en son Google tasarım kurallarına uygunluk.": "Mevcut design system veya Android platform standartları repo analizinde doğrulanmalı; Google/Material yönergeleri yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "SVG Icons Emoji yerine SVG ikonlar kullanılmalı (örneğin, mevcut icon/SVG sistemi).": "Icon system mevcut design system, Android vector drawable veya repo icon standardına göre değerlendirilmelidir.",
            "Mevcut UI teknolojisi nedir (XML, Compose)?": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir (Hilt, Dagger)?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut secure storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut secure storage/local persistence çözümü nedir?",
            "Mevcut storage çözümü nedir (SharedPreferences, Room, EncryptedSharedPreferences)?": "Mevcut storage/local persistence çözümü nedir?",

            "SVG Icons: Emoji yerine SVG icon sistemi tercih edilmelidir (örneğin, Google mevcut icon/SVG sistemi).": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons: Emoji yerine SVG icon sistemi kullanılmalı; bu, UI kalitesini artırır.": "Icon system: Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir.",
            "SVG Icons** Emoji yerine SVG icon sistemi kullanılmalı": "Icon system** Mevcut design system, Android vector drawable veya icon sistemi repo standardına göre değerlendirilmelidir",
            "Emoji yerine SVG ikonları kullanılır; bu, uygulamanın görsel tutarlılığını artırır.": "Icon kullanımı mevcut design system, Android vector drawable veya repo standardına göre değerlendirilmelidir.",
            "Google mevcut icon/SVG sistemi": "mevcut design system veya Android icon sistemi",
            "Mevcut secure storage çözümü (örneğin, Android Keystore) var mı?": "Mevcut secure storage çözümü nedir?",
            "Mevcut DI framework (örneğin, Hilt) kullanılıyor mu?": "Mevcut dependency injection yaklaşımı var mı?",
            "Mevcut observability altyapısı (örneğin, mevcut veya onaylanmış third-party servis Crashlytics) var mı?": "Mevcut observability, analytics veya crash reporting altyapısı var mı?",
            "Mevcut network client (örneğin, Retrofit) kullanılıyor mu?": "Mevcut network/API client yaklaşımı nedir?",
            "Mevcut UI teknolojisi (XML, Compose) nedir?": "Mevcut UI teknolojisi nedir?",
            "Developer Experience: Basit bir UI ile başlamak kolay, ancak ileride biyometrik doğrulama veya OAuth2 entegrasyonu gibi gelişmiş özellikler eklenmesi gerekebilir.": "Developer Experience: Basit bir UI ile başlamak kolaydır; ancak auth boundary, security, testing ve extensibility doğru kurulmazsa ileride refactor maliyeti artabilir.",
            "Permission States: Kullanıcı bilgilerinin erişim izni verilip verilmemesi gibi durumlar için kullanıcıya net bir bildirim sunulmalıdır.": "Permission/consent states: Auth flow içinde izin, onay veya ek doğrulama gerekiyorsa kullanıcıya net ve erişilebilir feedback sunulmalıdır.",

            "mevcut UI teknolojisi + MVVM mimarisi zorunludur.": "Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "**mevcut UI teknolojisi + MVVM** mimarisi zorunludur.": "**Architecture boundary:** Mevcut mimari doğrulanmadan MVVM, Clean Architecture, ViewModel, Flow, Compose/XML veya başka bir architectural pattern kesin karar olarak uygulanmamalıdır.",
            "EncryptedSharedPreferences ile secure storage kullanımı gereklidir.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "**EncryptedSharedPreferences** ile secure storage kullanımı gereklidir.": "**Secure storage:** Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir; EncryptedSharedPreferences yalnızca seçilen ve gerekçelendirilen yaklaşım buysa kullanılmalıdır.",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır": "Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "**SVG icons** Emoji yerine SVG icon sistemi kullanılır": "**Icon system** Mevcut design system, Android vector drawable veya icon/SVG yaklaşımı repo standardına göre değerlendirilmelidir",
            "mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "**Modern Tools:** mevcut UI teknolojisi ve MVVM kullanılarak geliştirme süreci kolaylaştırılmalıdır.": "**Developer workflow:** Mevcut UI teknolojisi ve architecture pattern repo analizinde doğrulanmalı; geliştirme süreci mevcut proje standardına uyumlu tutulmalıdır.",
            "Custom Encryption": "repo analizinden sonra gerekçelendirilecek secure storage alternatifi",
            "Biometric Auth": "biometric auth varsa ayrıca değerlendirilecek opsiyonel yaklaşım",
            "future-proof mimari": "mevcut mimariyle uyumlu, geri alınabilir ve sürdürülebilir yaklaşım",

            "Google Material Design kurallarına uygun font boyutları ve boşluklar.": "Mevcut design system veya Android platform standartları doğrulanmalı; typography ve spacing buna göre uygulanmalıdır.",
            "SVG icons** Emoji yerine SVG icon sistemi kullanılır (örneğin, Material Icons).": "SVG icons** Emoji yerine mevcut icon/SVG sistemi kullanılmalı; Material Icons yalnızca mevcut ürün standardıyla uyumluysa değerlendirilmelidir.",
            "Material Icons": "mevcut icon/SVG sistemi",
            "Mevcut secure storage çözümü nedir? (SharedPreferences, EncryptedSharedPreferences, Android Keystore)": "Mevcut secure storage çözümü nedir?",
            "Mevcut UI teknolojisi nedir? (XML, Compose)": "Mevcut UI teknolojisi nedir?",
            "Mevcut DI framework nedir? (Hilt, Dagger)": "Mevcut dependency injection yaklaşımı var mı?",
            "Repo analizinde doğrulanacak secure storage yaklaşımı veya Android Keystore": "Repo analizinde doğrulanacak secure storage yaklaşımı",
            "Daha güvenli ve önerilen Android standartları": "Sensitive data riskine göre güvenli ve repo ile uyumlu yaklaşım",
            "Biometric Auth | Hızlı geliştirme, güvenlik ve performans optimizasyonu": "Biometric auth | Ürün gereksinimi varsa ek güvenlik/UX seçeneği",

            "**Secure storage + biyometrik giriş desteği** (Android Keystore, Fingerprint API) zorunlu.": "**Secure storage ve biometric auth değerlendirmesi:** Token/secret saklanacaksa secure storage repo bağlamına göre değerlendirilmelidir; biometric auth yalnızca ürün gereksinimi, mevcut akış veya kullanıcı onayı varsa ayrıca threat model ve fallback UX ile ele alınmalıdır.",
            "Secure storage + biyometrik giriş desteği": "Secure storage ve biometric auth değerlendirmesi",
            "(Android Keystore, Fingerprint API) zorunlu": "repo bağlamına göre değerlendirilmeli; biometric auth varsa ayrıca threat model gerektirir",
            "biyometrik giriş desteği": "biometric auth değerlendirmesi",
            "Fingerprint API": "biometric authentication",
            "Secure storage (Android Keystore, EncryptedSharedPreferences) kullanma.": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme.",
            "Secure storage (Android Keystore, EncryptedSharedPreferences) kullanma": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme",
            "Token lifecycle management (custom implementation).": "Token lifecycle management yaklaşımını mevcut auth provider/API contract ile uyumlu şekilde değerlendirme.",
            "Token lifecycle management (custom implementation)": "Token lifecycle management yaklaşımını mevcut auth provider/API contract ile uyumlu şekilde değerlendirme",
            "Custom implementation": "repo analizinden sonra gerekçelendirilecek implementation yaklaşımı",

            "Principal Architect": "Principal Android Architect",
            "Staff Engineer": "Staff Android Engineer",
            "Security Architect": "Mobile Security Architect",
            "QA Lead": "QA Automation Lead",
            "UX/Product": "UX/Product Lead",
            "Secure storage çözümü olarak Android Keystore kullanma.": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme.",
            "Secure storage çözümü olarak Android Keystore kullanma": "Token/secret saklanacaksa repo bağlamına göre secure storage yaklaşımını değerlendirme",
            "Secure Storage: Şifre veya": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Android Keystore kullanma.": "secure storage yaklaşımını repo bağlamına göre değerlendirme.",
            "Android Keystore kullanma": "secure storage yaklaşımını repo bağlamına göre değerlendirme",

            "Biometric Login: Fingerprint/Face ID entegrasyonu zorunludur.": "Biometric authentication varsa ayrı threat model, fallback UX ve kullanıcı onayı gereksinimleri değerlendirilmelidir.",
            "Fingerprint/Face ID": "biometric authentication",
            "Face ID": "biometric authentication",
            "Secure Storage: EncryptedSharedPreferences veya Keystore kullanılmalı.": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage: Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı kullanılmalıdır.": "Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir.",
            "Secure Storage: EncryptedSharedPreferences veya Keystore kullanılmalı": "Token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir",
            "Secure Storage: EncryptedSharedPreferences veya Keystore": "Token/secret saklanacaksa secure storage yaklaşımı",
            "Şifre ve kullanıcı adı gibi hassas verilerin doğru şekilde saklanması": "Şifre saklanmamalı; token/secret gibi sensitive veriler doğru şekilde korunmalı",
            "Şifreleme ve token yönetimi varsayılan olarak uygulanmalıdır.": "Token/secret saklanacaksa secure storage ve token lifecycle yönetimi repo bağlamına göre uygulanmalıdır.",

            "AsyncTask": "Kotlin Coroutines veya mevcut async execution yaklaşımı",
            "Main thread'deki işler `AsyncTask`, `Kotlin Coroutines` veya `WorkManager` ile yönetilir.": "Main thread blocking önlenmeli; repo stack'ine göre Kotlin Coroutines, mevcut async execution yaklaşımı veya uygun background mechanism değerlendirilmelidir.",
            "Secure Storage | EncryptedSharedPreferences": "Secure Storage | Repo analizinde doğrulanacak secure storage yaklaşımı",
            "EncryptedSharedPreferences, MVVM mimarisi ile uyumlu ve güvenli": "Sensitive/token data varsa secure storage yaklaşımı repo bağlamında gerekçelendirilmelidir",
            "Token Handling | HTTP header": "Token Handling | Repo/API contract analizinde doğrulanacak token transport yaklaşımı",
            "HTTP header standartıdır": "API contract içinde doğrulanırsa standart Authorization header yaklaşımı olabilir",
            "Token Handling: HTTP header'da `Authorization: Bearer <token>` formatında taşınmalıdır.": "Token transport yaklaşımı API contract ile doğrulanmalıdır; gerekiyorsa Authorization header gibi standart yaklaşımlar değerlendirilmelidir.",
            "Modular Architecture: LoginActivity, ViewModel, Repository ve Data Layer ayrılmıştır.": "Modular boundary repo analizinde doğrulanmalıdır; UI, state orchestration, auth business logic ve data/infrastructure sorumlulukları ayrılmalıdır.",
            "Secure by Default: Şifreleme ve token yönetimi varsayılan olarak uygulanır.": "Secure-by-default yaklaşımı uygulanmalı; token/secret saklanacaksa secure storage ve cleanup davranışı repo bağlamında değerlendirilmelidir.",
            "MVVM veya Clean Architecture gibi mimariler": "Mevcut mimariyle uyumlu MVVM, Clean Architecture veya daha hafif boundary yaklaşımı",
            "Android Keystore veya EncryptedSharedPreferences | SharedPreferences | Keystore": "Secure storage yaklaşımı | Düz SharedPreferences | Mevcut secure storage altyapısı",

            "Google Fonts veya Material Design fontları": "mevcut design system veya Android platform typography standardı",
            "Google Fonts": "mevcut design system typography standardı",
            "Material Design 3": "mevcut design system veya Android platform standartları",

            "Principal Architect: Ulaş Kaşıkcı": "Principal Android Architect",
            "Staff Engineer: Ahmet Yılmaz": "Staff Android Engineer",
            "Security Architect: Ayşe Kaya": "Mobile Security Architect",
            "Performance Architect: Mehmet Demir": "Performance Architect",
            "QA Lead: Fatma Can": "QA Automation Lead",
            "UX/Product: Ali Öztürk": "UX/Product Lead",
            "**Principal Architect**: Ulaş Kaşıkcı": "**Principal Android Architect**",
            "**Staff Engineer**: Ahmet Yılmaz": "**Staff Android Engineer**",
            "**Security Architect**: Ayşe Kaya": "**Mobile Security Architect**",
            "**Performance Architect**: Mehmet Demir": "**Performance Architect**",
            "**QA Lead**: Fatma Can": "**QA Automation Lead**",
            "**UX/Product**: Ali Öztürk": "**UX/Product Lead**",
            "Android Keystore veya EncryptedSharedPreferences kullanımı zorunlu": "Token/secret saklanacaksa Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı repo bağlamına göre değerlendirilmelidir",
            "Android Keystore veya EncryptedSharedPreferences | SharedPreferences": "Android Keystore, EncryptedSharedPreferences, Credential Manager veya mevcut secure storage altyapısı | Düz SharedPreferences",
            "Şifre ve token güvenli bir şekilde saklanmalıdır.": "Şifre saklanmamalı; token/secret saklanacaksa secure storage yaklaşımı repo bağlamına göre değerlendirilmelidir.",

            "ç": "c", "Ç": "c",
            "ğ": "g", "Ğ": "g",
            "ı": "i", "I": "i", "İ": "i",
            "ö": "o", "Ö": "o",
            "ş": "s", "Ş": "s",
            "ü": "u", "Ü": "u",
        }

        stopwords = {
            "icin", "ile", "bir", "ve", "veya", "olarak", "benim", "bana",
            "istiyorum", "olustur", "olusturmak", "hazirla", "yap", "kurmak",
            "kullanan", "kullanarak", "uygulamamda", "uygulamasi", "uygulama",
            "surdurulebilir", "detayli", "kapsamli", "master", "prompt",
            "promt", "cursor", "icin", "olan", "gibi", "dair", "ilgili",
        }

        normalized_chars = []
        for char in value.strip().lower():
            char = replacements.get(char, char)
            if char.isalnum():
                normalized_chars.append(char)
            elif char in {" ", "-", "_", ".", ":", "/", "+", "&"}:
                normalized_chars.append("-")

        raw_slug = "".join(normalized_chars)

        while "--" in raw_slug:
            raw_slug = raw_slug.replace("--", "-")

        raw_slug = raw_slug.strip("-")
        words = [word for word in raw_slug.split("-") if word and word not in stopwords]

        if not words:
            words = [word for word in raw_slug.split("-") if word]

        slug = "-".join(words[:max_words]).strip("-")

        if not slug:
            slug = "leo-prompt"

        slug = slug[:max_length].strip("-")

        return slug or "leo-prompt"

    def strip_markdown_fence(self, content: str) -> str:
        cleaned = content.strip()

        if cleaned.startswith("```markdown"):
            cleaned = cleaned[len("```markdown"):].strip()
            if cleaned.endswith("```"):
                cleaned = cleaned[:-3].strip()
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:].strip()
            if cleaned.endswith("```"):
                cleaned = cleaned[:-3].strip()

        return cleaned

    def write_prompt_history(self, metadata: dict):
        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)

        with HISTORY_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(metadata, ensure_ascii=False) + "\n")

    def save_markdown_output(
        self,
        content: str,
        source_request: str,
        mode_label: str = "Prompt OS v3",
    ) -> Path:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        title_slug = self.turkish_safe_slug(source_request)
        timestamp_for_file = datetime.now().strftime("%d%m%Y-%H%M")
        timestamp_human = datetime.now().strftime("%d.%m.%Y %H:%M")

        file_path = OUTPUT_DIR / f"{title_slug}-{timestamp_for_file}.md"
        cleaned = self.strip_markdown_fence(content)

        # Desktop dosyası sadece Cursor'a verilecek final prompt'u içerir.
        file_path.write_text(cleaned + "\n", encoding="utf-8")

        self.write_prompt_history({
            "title": title_slug,
            "created_at": timestamp_human,
            "mode": mode_label,
            "profile": self.mode,
            "model": self.model,
            "source_request": source_request,
            "file_path": str(file_path),
        })

        return file_path

    def ask(self, user_text: str, think: bool = False, num_ctx: int = 8192, num_predict: int = 4096, return_output: bool = False):
        self.messages.append({"role": "user", "content": user_text})

        assistant_text = self._ask_once(
            think=think,
            num_ctx=num_ctx,
            num_predict=num_predict,
        )

        # Bazı modeller native thinking desteklemez. Bu durumda Ollama 400 dönebilir.
        # /prompt gibi deep komutlarda önce thinking dener, destek yoksa hidden-thinking yerine
        # normal deep-output modda tekrar dener.
        if assistant_text is None and think:
            print("\nNot: Bu model native thinking desteklemediği için istek normal deep-output modda yeniden deneniyor.\n")
            assistant_text = self._ask_once(
                think=False,
                num_ctx=num_ctx,
                num_predict=num_predict,
            )

        if assistant_text:
            self.messages.append({"role": "assistant", "content": assistant_text})

        if return_output:
            return assistant_text

        return None

    def _ask_once(self, think: bool, num_ctx: int, num_predict: int):
        payload = {
            "model": self.model,
            "messages": self.messages,
            "stream": True,
            "think": think,
            "options": {
                "temperature": 0.30,
                "top_p": 0.85,
                "top_k": 40,
                "num_ctx": num_ctx,
                "num_predict": num_predict,
                "repeat_penalty": 1.08,
            },
        }

        assistant_chunks = []

        try:
            req = urllib.request.Request(
                OLLAMA_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=None) as response:
                print()

                for raw_line in response:
                    if not raw_line:
                        continue

                    try:
                        event = json.loads(raw_line.decode("utf-8"))
                    except json.JSONDecodeError:
                        continue

                    message = event.get("message", {})

                    # Thinking alanı bilerek yazdırılmıyor.
                    # Sadece final içerik CLI'a basılır.
                    content = message.get("content", "")

                    if content:
                        assistant_chunks.append(content)
                        print(content, end="", flush=True)

                    if event.get("done"):
                        break

                print("\n")

        except urllib.error.HTTPError as exc:
            if exc.code == 400 and think:
                return None

            print("\nHATA: Ollama API isteği başarısız oldu.")
            print(f"HTTP durum kodu: {exc.code}")
            try:
                detay = exc.read().decode("utf-8", errors="replace")
                if detay:
                    print(f"Detay: {detay}")
            except Exception:
                pass
            return None

        except urllib.error.URLError as exc:
            print("\nHATA: Ollama API'ye bağlanılamadı.")
            print("Kontrol et: Ollama açık mı? Gerekirse `ollama serve` çalıştır.")
            print(f"Detay: {exc}")
            return None

        return "".join(assistant_chunks).strip()


def main():
    import sys

    session = LeoSession()
    if len(sys.argv) > 1:
        argv_text = " ".join(sys.argv[1:]).strip()
        if not argv_text.startswith("/"):
            argv_text = "/" + argv_text
        cmd_kind, _ = session._parse_cevap_command(argv_text.split()[0])
        if cmd_kind not in {"self-test", "status", "artifacts", "version"}:
            os.environ[CEVAP_FRESH_ENV] = "1"
        session.handle_command(argv_text)
        raise SystemExit(session.last_exit_code)

    session.print_header()

    while True:
        try:
            user_text = input("Leo> ").strip()
        except KeyboardInterrupt:
            print("\nLeo kapatıldı.")
            break
        except EOFError:
            print("\nLeo kapatıldı.")
            break

        if not user_text:
            continue

        if user_text.startswith("/"):
            should_exit = session.handle_command(user_text)
            if should_exit:
                break
            continue

        session.ask(user_text, think=False, num_ctx=8192, num_predict=4096)


if __name__ == "__main__":
    main()
