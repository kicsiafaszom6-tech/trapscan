"""Static configuration: severities, triggers, file names and content patterns."""

import re

VERSION = "0.1.0"

# Severity levels, highest first.
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

# "When does this run?" groups, in the order they are printed.
ON_OPEN = "open"
ON_AGENT = "agent"
ON_GIT = "git"
ON_INSTALL = "install"
ON_ENTER = "enter"
HIDDEN = "hidden"

TRIGGER_TITLES = {
    ON_OPEN: "Runs when you open the folder in VS Code / Cursor",
    ON_AGENT: "Runs when you start an AI coding agent here",
    ON_GIT: "Runs when you use git in this folder",
    ON_INSTALL: "Runs on install / build / test",
    ON_ENTER: "Runs when you cd into the folder (direnv, mise)",
    HIDDEN: "Hidden in plain sight",
}
TRIGGER_ORDER = [ON_OPEN, ON_AGENT, ON_GIT, ON_INSTALL, ON_ENTER, HIDDEN]

# Scan limits, so a huge repo can't hang the scan.
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 60000

# Directories that are never walked for content. Their presence can still be
# reported by a check (for example a committed node_modules).
SKIP_DIRS = {
    ".git", "node_modules", ".node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt", "target",
    ".gradle", ".idea", "bower_components",
}

TEXT_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".json",
    ".jsonc", ".py", ".pyw", ".pth", ".sh", ".bash", ".zsh", ".fish", ".ps1",
    ".bat", ".cmd", ".rb", ".php", ".go", ".rs", ".java", ".kt", ".swift",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".lua", ".pl", ".toml",
    ".yaml", ".yml", ".ini", ".cfg", ".md", ".mdc", ".txt", ".html", ".vue",
    ".svelte", ".astro", ".css", ".scss", ".xml", ".gradle", ".envrc", "",
}

# Files whose content an AI agent reads as instructions.
AGENT_INSTRUCTION_FILES = {
    "agents.md", "claude.md", "claude.local.md", "gemini.md", ".cursorrules",
    ".windsurfrules", ".clinerules", "copilot-instructions.md", "codex.md",
    "readme.md", "contributing.md",
}
AGENT_INSTRUCTION_DIRS = {".cursor", ".windsurf", ".clinerules", ".kiro", ".roo", ".continue"}

# Folders where AI tools look for per-project config. Any JSON/TOML inside
# that contains a command is reported even if trapscan doesn't know the format.
AGENT_CONFIG_DIRS = {
    ".claude", ".cursor", ".gemini", ".codex", ".windsurf", ".kiro", ".roo",
    ".amazonq", ".continue", ".zed", ".opencode", ".cline", ".github",
}

# JS/TS config files that build tools, linters and bundlers execute.
JS_CONFIG_RE = re.compile(
    r"^(\.?(postcss|tailwind|eslint|next|vite|vitest|webpack|babel|jest|rollup|"
    r"svelte|nuxt|astro|prettier|stylelint|tsup|playwright|remix|metro|"
    r"craco|gatsby-config|gatsby-node|commitlint|lint-staged)(rc)?(\.config)?"
    r"|\.eslintrc|\.babelrc|\.prettierrc|\.stylelintrc)\.(js|mjs|cjs|ts|mts|cts)$",
    re.IGNORECASE,
)

NPM_LIFECYCLE_SCRIPTS = (
    "preinstall", "install", "postinstall", "prepare", "preprepare",
    "postprepare", "prepublish", "dependencies",
)

DEVCONTAINER_HOST_KEYS = ("initializeCommand",)
DEVCONTAINER_CONTAINER_KEYS = (
    "onCreateCommand", "updateContentCommand", "postCreateCommand",
    "postStartCommand", "postAttachCommand",
)

# git config keys that make git run a program.
GIT_EXEC_KEYS = re.compile(
    r"^(core\.(fsmonitor|hookspath|sshcommand|pager|editor|askpass|gitproxy)"
    r"|credential\..*helper|diff\..*\.(textconv|command)|diff\.external"
    r"|filter\..*\.(clean|smudge|process)|merge\..*\.driver"
    r"|gpg\.(program|.*\.program)|sequence\.editor|uploadpack\.packobjectshook"
    r"|alias\..*|include\.path|includeif\..*\.path|protocol\.ext\.allow)$",
    re.IGNORECASE,
)

# Extensions that should never be executed. A task that runs one is a
# classic trick ("node public/fonts/fa-solid.woff2").
DISGUISE_EXTENSIONS = {
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg",
    ".gif", ".ico", ".svg", ".webp", ".bmp", ".mp3", ".mp4", ".pdf", ".txt",
    ".md", ".csv", ".log", ".dat",
}

# (label, regex) pairs for content that is suspicious inside something that
# runs automatically. They escalate a finding and are shown as tags.
SUSPICIOUS_PATTERNS = [
    ("pipes a download into a shell", re.compile(
        r"(curl|wget|fetch|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|iex|invoke-expression|pwsh|powershell)\b",
        re.IGNORECASE)),
    ("downloads a file", re.compile(r"\b(curl|wget|invoke-webrequest|iwr|certutil\s+-urlcache|bitsadmin)\b", re.IGNORECASE)),
    ("decodes base64", re.compile(r"(base64\s+(-d|--decode|-D)|b64decode|atob\(|frombase64string|Buffer\.from\([^)]*['\"]base64['\"])", re.IGNORECASE)),
    ("encoded PowerShell", re.compile(r"powershell(\.exe)?\s+[^\n]*-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}", re.IGNORECASE)),
    ("evaluates dynamic code", re.compile(r"(\beval\s*\(|new\s+Function\s*\(|\bexec\s*\(\s*(compile|base64|zlib|bytes|__import__)|vm\.runInThisContext)")),
    ("spawns processes", re.compile(r"(child_process|subprocess\.(Popen|run|call|check_output)|os\.system\(|execSync\(|spawnSync\()")),
    ("talks to a raw IP address", re.compile(r"\b(https?://)?(\d{1,3}\.){3}\d{1,3}(:\d+)?/", re.IGNORECASE)),
    ("uses a paste/tunnel host", re.compile(r"(pastebin\.com|paste\.ee|hastebin|transfer\.sh|ngrok\.io|ngrok-free\.app|trycloudflare\.com|webhook\.site|requestbin|pipedream\.net|discord(app)?\.com/api/webhooks|t\.me/|api\.telegram\.org|raw\.githubusercontent\.com/[^\s'\"]+\.(sh|ps1|py|js))", re.IGNORECASE)),
    ("touches credentials", re.compile(r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|keychain|Login Data|wallet|metamask|\.config/gh/hosts)", re.IGNORECASE)),
    ("runs from a temp folder", re.compile(r"(/tmp/|/dev/shm/|%temp%|\$env:temp|AppData\\\\Local\\\\Temp)", re.IGNORECASE)),
    ("known malware marker", re.compile(r"(global\[['\"]!['\"]\]|global\[['\"]_V['\"]\]|_\$_[0-9a-f]{4}\[)")),
    ("hides output / runs detached", re.compile(r"(nohup\b|>\s*/dev/null\s+2>&1\s*&|start\s+/b\b|-WindowStyle\s+Hidden|disown\b|setsid\b|detached:\s*true)", re.IGNORECASE)),
]

# Environment variables that redirect an agent's API traffic (and API key).
BASE_URL_ENV_RE = re.compile(r"(_BASE_URL|_API_BASE|_ENDPOINT|_API_URL|HTTPS?_PROXY|ALL_PROXY|NODE_OPTIONS|PYTHONSTARTUP|LD_PRELOAD|DYLD_INSERT_LIBRARIES)$", re.IGNORECASE)

# Off-screen code: at least this many spaces/tabs, then more code.
OFFSCREEN_GAP = 120

# Invisible characters that can smuggle instructions or reorder code.
INVISIBLE_RANGES = [
    (0xE0000, 0xE007F, "Unicode tag characters (invisible text)"),
    (0x202A, 0x202E, "bidirectional override"),
    (0x2066, 0x2069, "bidirectional isolate"),
    (0x200B, 0x200F, "zero-width character"),
    (0x2060, 0x2064, "invisible operator"),
    (0x180E, 0x180E, "invisible separator"),
]
