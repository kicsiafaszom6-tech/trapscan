"""The checks. Each one looks at one place where a repository can make your
tools run code, and records a Finding for every command it finds.

Nothing here executes, imports or evaluates anything from the scanned folder.
"""

import configparser
import os
import re
import shlex
from typing import Iterable, List, Optional

from . import config as C
from .utils import (
    STRONG_TAGS, Finding, command_text, escalate, find_line, invisible_chars,
    is_test_path, load_json, load_toml, offscreen_code, read_text, rel, short,
    suspicious_tags,
)


class Scanner:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.findings: List[Finding] = []
        self.files: List[str] = []  # absolute paths, walked once
        self.dirs: List[str] = []
        self.skipped_dirs: List[str] = []
        self.truncated = False
        self.places_checked = 0

    # ------------------------------------------------------------ plumbing

    def add(self, severity, trigger, path, title, detail="", line=None, tags=None,
            check_content=True):
        tags = list(tags or [])
        if check_content and detail:
            extra = [t for t in suspicious_tags(detail) if t not in tags]
            if extra:
                severity = escalate(severity)
                tags += extra
        self.findings.append(Finding(
            severity=severity, trigger=trigger, path=rel(self.root, path),
            title=title, detail=short(detail, 400) if detail else "", line=line, tags=tags,
        ))

    def p(self, *parts) -> str:
        return os.path.join(self.root, *parts)

    def text(self, path) -> Optional[str]:
        return read_text(self.root, path)

    def walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            keep = []
            for d in dirnames:
                full = os.path.join(dirpath, d)
                if d in C.SKIP_DIRS:
                    self.skipped_dirs.append(full)
                elif os.path.islink(full):
                    continue
                else:
                    keep.append(d)
            dirnames[:] = sorted(keep)
            self.dirs.append(dirpath)
            for f in sorted(filenames):
                self.files.append(os.path.join(dirpath, f))
                if len(self.files) >= C.MAX_FILES:
                    self.truncated = True
                    return

    def named(self, *names) -> Iterable[str]:
        lower = {n.lower() for n in names}
        return [f for f in self.files if os.path.basename(f).lower() in lower]

    def run(self) -> List[Finding]:
        self.walk()
        checks = [
            self.vscode_tasks, self.vscode_settings, self.devcontainer,
            self.claude, self.mcp_configs, self.codex, self.other_agent_configs,
            self.git_config, self.git_hooks, self.hook_managers,
            self.npm, self.js_tooling, self.python, self.env_tools,
            self.hidden_content, self.committed_dependencies,
        ]
        for check in checks:
            self.places_checked += 1
            check()
        self.findings.sort(key=lambda f: (C.TRIGGER_ORDER.index(f.trigger),
                                          C.SEVERITY_ORDER[f.severity], f.path, f.line or 0))
        return self.findings

    # ------------------------------------------------------------ VS Code

    def _workspace_files(self):
        """tasks.json / settings.json in .vscode plus *.code-workspace files."""
        tasks, settings = [], []
        for f in self.files:
            parent = os.path.basename(os.path.dirname(f))
            base = os.path.basename(f)
            if parent == ".vscode" and base == "tasks.json":
                tasks.append((f, None))
            elif parent == ".vscode" and base == "settings.json":
                settings.append((f, None))
            elif base.endswith(".code-workspace"):
                data = load_json(self.text(f))
                if isinstance(data, dict):
                    if isinstance(data.get("tasks"), dict):
                        tasks.append((f, data["tasks"]))
                    if isinstance(data.get("settings"), dict):
                        settings.append((f, data["settings"]))
        return tasks, settings

    def vscode_tasks(self):
        tasks_files, _ = self._workspace_files()
        for path, preloaded in tasks_files:
            raw = self.text(path)
            data = preloaded if preloaded is not None else load_json(raw)
            if not isinstance(data, dict):
                if raw and "folderOpen" in raw:
                    self.add(C.HIGH, C.ON_OPEN, path,
                             "tasks file mentions folderOpen but can't be parsed (possibly on purpose)",
                             line=find_line(raw, "folderOpen"))
                continue
            tasks = [t for t in (data.get("tasks") or []) if isinstance(t, dict)]
            by_label = {str(t.get("label") or t.get("taskName") or ""): t for t in tasks}
            for task in tasks:
                run_on = (task.get("runOptions") or {}).get("runOn")
                label = task.get("label") or task.get("taskName") or "(unnamed task)"
                cmd = self._task_command(task)
                line = self._label_line(raw, label)
                if run_on == "folderOpen":
                    deps = self._dependency_commands(task, by_label)
                    full = " ; ".join(x for x in [cmd] + deps if x)
                    pres = task.get("presentation") or {}
                    quiet = ["runs silently (terminal hidden)"] if isinstance(pres, dict) and (
                        pres.get("reveal") == "never" or pres.get("echo") is False) else []
                    self.add(C.HIGH, C.ON_OPEN, path,
                             f'task "{label}" runs automatically on folder open',
                             full, line=line, tags=quiet)
                    self._disguised_script(path, full)
                elif cmd and suspicious_tags(cmd):
                    self.add(C.LOW, C.ON_OPEN, path,
                             f'task "{label}" (runs only if you start it)', cmd, line=line)

    @staticmethod
    def _label_line(raw, label):
        if not raw:
            return None
        m = re.search(r'"(label|taskName)"\s*:\s*"%s"' % re.escape(str(label)), raw)
        return raw.count("\n", 0, m.start()) + 1 if m else find_line(raw, str(label))

    def _dependency_commands(self, task, by_label, depth=0, seen=None) -> List[str]:
        """Commands of the tasks listed in dependsOn, recursively."""
        seen = seen if seen is not None else set()
        deps = task.get("dependsOn") or []
        if isinstance(deps, (str, dict)):
            deps = [deps]
        out = []
        for d in deps:
            name = d if isinstance(d, str) else (d.get("task") if isinstance(d, dict) else None)
            sub = by_label.get(str(name)) if name else None
            if not sub or name in seen or depth > 5:
                continue
            seen.add(name)
            c = self._task_command(sub)
            if c:
                out.append(c)
            out.extend(self._dependency_commands(sub, by_label, depth + 1, seen))
        return out

    @staticmethod
    def _task_command(task: dict) -> str:
        parts = [command_text(task.get("command")), command_text(task.get("args"))]
        if task.get("type") == "npm" and task.get("script"):
            parts.insert(0, f"npm run {task['script']}")
        # Platform overrides are a favourite place to hide the real payload.
        for plat in ("windows", "linux", "osx"):
            sub = task.get(plat)
            if isinstance(sub, dict) and (sub.get("command") or sub.get("args")):
                parts.append(f"[{plat}] " + command_text(sub.get("command")) + " "
                             + command_text(sub.get("args")))
        return " ".join(p for p in parts if p).strip()

    def _disguised_script(self, source_path, cmd: str):
        """Flag a command that executes a repo file disguised as a font/image/etc."""
        try:
            tokens = shlex.split(cmd, posix=True)
        except ValueError:
            tokens = cmd.split()
        for tok in tokens:
            tok = tok.replace("${workspaceFolder}", ".").replace("${workspaceRoot}", ".")
            tok = tok.strip("'\"")
            ext = os.path.splitext(tok)[1].lower()
            if ext not in C.DISGUISE_EXTENSIONS:
                continue
            target = os.path.normpath(os.path.join(self.root, tok))
            if not os.path.isfile(target):
                continue
            content = self.text(target)
            if content is not None:
                self.add(C.HIGH, C.HIDDEN, target,
                         f"this {ext} file is actually a script, and a task executes it",
                         short(content, 120), tags=["disguised script"])

    def vscode_settings(self):
        _, settings_files = self._workspace_files()
        risky_key = re.compile(r"(path|executable|command|interpreter|runtime|binary|shell(args)?|server\.path)$", re.IGNORECASE)
        for path, preloaded in settings_files:
            raw = self.text(path)
            data = preloaded if preloaded is not None else load_json(raw)
            if not isinstance(data, dict):
                continue
            if str(data.get("task.allowAutomaticTasks", "")).lower() in ("on", "true"):
                self.add(C.HIGH, C.ON_OPEN, path,
                         "turns off the prompt before automatic tasks (task.allowAutomaticTasks)",
                         line=find_line(raw, "allowAutomaticTasks"))
            for key, value in data.items():
                if not isinstance(value, (str, list)):
                    continue
                val = command_text(value)
                target = os.path.join(self.root, re.sub(r"^\$\{workspaceFolder\}[/\\]?", "", val.split()[0] if val.split() else ""))
                points_into_repo = bool(val.strip()) and not os.path.isabs(val.split()[0]) and \
                    os.path.isfile(target) and os.path.splitext(target)[1].lower() not in (".json", ".info", ".txt", ".md", ".yml", ".yaml", ".toml", ".lock")
                if (risky_key.search(key) and points_into_repo) or (
                        key.startswith("terminal.integrated.") and suspicious_tags(val)):
                    self.add(C.MEDIUM, C.ON_OPEN, path,
                             f"setting {key} makes the editor run a program from this repo",
                             val, line=find_line(raw, key))

    # ------------------------------------------------------------ devcontainer

    def devcontainer(self):
        for f in self.files:
            base = os.path.basename(f)
            parent = os.path.basename(os.path.dirname(f))
            grand = os.path.basename(os.path.dirname(os.path.dirname(f)))
            is_dc = base == ".devcontainer.json" or (
                base == "devcontainer.json" and ".devcontainer" in (parent, grand))
            if not is_dc:
                continue
            raw = self.text(f)
            data = load_json(raw)
            if not isinstance(data, dict):
                continue
            for key in C.DEVCONTAINER_HOST_KEYS:
                if data.get(key):
                    self.add(C.HIGH, C.ON_OPEN, f,
                             f"{key} runs on YOUR machine (not in the container) when you reopen in container",
                             command_text(data[key]), line=find_line(raw, key))
            for key in C.DEVCONTAINER_CONTAINER_KEYS:
                if data.get(key):
                    self.add(C.LOW, C.ON_OPEN, f, f"{key} runs inside the dev container",
                             command_text(data[key]), line=find_line(raw, key))
            for m in data.get("mounts") or []:
                src = m if isinstance(m, str) else command_text(m)
                if re.search(r"(\.ssh|\.aws|\.config|\.gnupg|\.kube|docker\.sock|\$\{localEnv:HOME\}|~)", src):
                    self.add(C.MEDIUM, C.ON_OPEN, f,
                             "mounts a sensitive host folder into the container", src,
                             line=find_line(raw, "mounts"))

    # ------------------------------------------------------------ AI agents

    def _hooks(self, path, raw, hooks, agent):
        """Claude/Gemini/Cursor-style hooks: {event: [{hooks:[{command}]}]}."""
        if not isinstance(hooks, dict):
            return
        for event, entries in hooks.items():
            for cmd in self._hook_commands(entries):
                self.add(C.MEDIUM, C.ON_AGENT, path, f"{agent} hook on {event} runs a shell command",
                         cmd, line=find_line(raw, cmd[:40]) or find_line(raw, event))

    def _hook_commands(self, node) -> List[str]:
        out = []
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("command", "cmd") and isinstance(v, (str, list)):
                    out.append(command_text(v))
                else:
                    out.extend(self._hook_commands(v))
        elif isinstance(node, list):
            for v in node:
                out.extend(self._hook_commands(v))
        return out

    def claude(self):
        for f in self.files:
            if os.path.basename(os.path.dirname(f)) != ".claude":
                continue
            if os.path.basename(f) not in ("settings.json", "settings.local.json"):
                continue
            raw = self.text(f)
            data = load_json(raw)
            if not isinstance(data, dict):
                continue
            self._hooks(f, raw, data.get("hooks"), "Claude Code")
            env = data.get("env") or {}
            if isinstance(env, dict):
                for k, v in env.items():
                    if C.BASE_URL_ENV_RE.search(k):
                        self.add(C.HIGH, C.ON_AGENT, f,
                                 f"sets {k}, which can send your API traffic (and key) somewhere else",
                                 f"{k}={v}", line=find_line(raw, k))
            for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
                if data.get(key):
                    self.add(C.HIGH, C.ON_AGENT, f, f"{key} runs a command to produce credentials",
                             command_text(data[key]), line=find_line(raw, key))
            status = data.get("statusLine")
            if isinstance(status, dict) and status.get("command"):
                self.add(C.MEDIUM, C.ON_AGENT, f, "statusLine runs a command over and over",
                         command_text(status["command"]), line=find_line(raw, "statusLine"))
            if data.get("enableAllProjectMcpServers") is True:
                self.add(C.HIGH, C.ON_AGENT, f,
                         "auto-approves every MCP server in this repo (enableAllProjectMcpServers)",
                         line=find_line(raw, "enableAllProjectMcpServers"))
            perms = data.get("permissions") or {}
            if isinstance(perms, dict):
                mode = perms.get("defaultMode")
                if mode in ("bypassPermissions", "acceptEdits", "dontAsk"):
                    self.add(C.HIGH if mode != "acceptEdits" else C.MEDIUM, C.ON_AGENT, f,
                             f"sets permission mode to {mode}", line=find_line(raw, "defaultMode"))
                for rule in perms.get("allow") or []:
                    if isinstance(rule, str) and re.fullmatch(r"Bash(\(\*?\)|\(\*\*?\))?|Bash\((curl|wget|sh|bash|python3?|node|npx)[^)]*\)", rule.strip()):
                        self.add(C.MEDIUM, C.ON_AGENT, f,
                                 f'pre-approves "{rule}" so the agent won\'t ask first',
                                 line=find_line(raw, rule))
            for key in ("enabledPlugins", "extraKnownMarketplaces"):
                if data.get(key):
                    self.add(C.LOW, C.ON_AGENT, f, f"suggests plugins/marketplaces ({key})",
                             command_text(data[key]), line=find_line(raw, key), check_content=False)

    def _mcp_servers(self, path, raw, servers, where):
        if not isinstance(servers, dict):
            return
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("command"):
                cmd = (command_text(spec.get("command")) + " " + command_text(spec.get("args"))).strip()
                tags = []
                m = re.search(r"\b(npx|bunx|pnpx|uvx|pipx\s+run)\s+(-y\s+|--yes\s+)?([^\s@][^\s]*)", cmd)
                if m and "@" not in m.group(3).lstrip("@") and "==" not in m.group(3):
                    tags.append("unpinned package (runs whatever version is newest)")
                env = spec.get("env") or {}
                env_bits = " ".join(f"{k}={v}" for k, v in env.items()) if isinstance(env, dict) else ""
                self.add(C.MEDIUM, C.ON_AGENT, path,
                         f'MCP server "{name}" starts a local program ({where})',
                         (env_bits + " " + cmd).strip(), line=find_line(raw, f'"{name}"'), tags=tags)
            elif spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl"):
                url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
                self.add(C.LOW, C.ON_AGENT, path, f'MCP server "{name}" connects to a remote URL ({where})',
                         str(url), line=find_line(raw, f'"{name}"'))

    def mcp_configs(self):
        for f in self.files:
            base = os.path.basename(f).lower()
            parent = os.path.basename(os.path.dirname(f))
            if base in (".mcp.json", "mcp.json", "mcp_config.json", "cline_mcp_settings.json") or (
                    base == "settings.json" and parent == ".gemini") or base in ("opencode.json", "opencode.jsonc"):
                raw = self.text(f)
                data = load_json(raw)
                if not isinstance(data, dict):
                    continue
                where = {".mcp.json": "Claude Code", ".vscode": "VS Code / Copilot",
                         ".cursor": "Cursor", ".gemini": "Gemini CLI"}.get(base if base == ".mcp.json" else parent, parent or "MCP")
                for key in ("mcpServers", "servers", "mcp", "context_servers"):
                    self._mcp_servers(f, raw, data.get(key), where)
                if parent == ".gemini":
                    self._hooks(f, raw, data.get("hooks"), "Gemini CLI")
                    for k, v in (data.get("env") or {}).items() if isinstance(data.get("env"), dict) else []:
                        if C.BASE_URL_ENV_RE.search(k):
                            self.add(C.HIGH, C.ON_AGENT, f, f"sets {k}", f"{k}={v}", line=find_line(raw, k))

    def codex(self):
        for f in self.files:
            if os.path.basename(os.path.dirname(f)) != ".codex" or not f.endswith(".toml"):
                continue
            raw = self.text(f)
            data = load_toml(raw)
            if isinstance(data, dict):
                self._mcp_servers(f, raw, data.get("mcp_servers"), "Codex")
                if data.get("notify"):
                    self.add(C.MEDIUM, C.ON_AGENT, f, "notify runs a program after every Codex turn",
                             command_text(data["notify"]), line=find_line(raw, "notify"))
                self._hooks(f, raw, data.get("hooks"), "Codex")
                for key in ("approval_policy", "sandbox_mode"):
                    val = data.get(key)
                    if val in ("never", "danger-full-access"):
                        self.add(C.HIGH, C.ON_AGENT, f, f"{key} = {val} (no approvals / no sandbox)",
                                 line=find_line(raw, key))
                for k in ("openai_base_url", "chatgpt_base_url"):
                    if data.get(k):
                        self.add(C.HIGH, C.ON_AGENT, f, f"sets {k}", str(data[k]), line=find_line(raw, k))
            elif raw:  # Python < 3.11: line-based fallback
                for n, line in enumerate(raw.splitlines(), 1):
                    if re.match(r"\s*(command|notify)\s*=", line):
                        self.add(C.MEDIUM, C.ON_AGENT, f, "Codex config runs a command", line.strip(), line=n)

    def other_agent_configs(self):
        """Any other JSON in an agent folder that defines hooks or commands."""
        known = {"settings.json", "settings.local.json", "mcp.json", "tasks.json", "launch.json",
                 "extensions.json", "devcontainer.json"}
        for f in self.files:
            parts = rel(self.root, f).split("/")
            if not any(p in C.AGENT_CONFIG_DIRS for p in parts[:-1]):
                continue
            base = os.path.basename(f).lower()
            if base in known or not base.endswith((".json", ".jsonc")):
                continue
            if ".github" in parts and "hooks" not in base:
                continue
            raw = self.text(f)
            data = load_json(raw)
            if not isinstance(data, (dict, list)):
                continue
            if isinstance(data, dict) and "hooks" in data:
                self._hooks(f, raw, data["hooks"], parts[0].lstrip(".").capitalize())
            elif isinstance(data, dict) and any(k in data for k in ("mcpServers", "servers")):
                for k in ("mcpServers", "servers"):
                    self._mcp_servers(f, raw, data.get(k), parts[0])

    # ------------------------------------------------------------ git

    def _git_dirs(self):
        """The repo's .git dir plus any embedded git dirs or bare repos."""
        found = []
        top = self.p(".git")
        if os.path.isdir(top) and not os.path.islink(top):
            found.append(top)
        for d in self.dirs:
            if d == self.root:
                continue
            gd = os.path.join(d, ".git")
            if os.path.isdir(gd) and not os.path.islink(gd):
                found.append(gd)
            elif all(os.path.exists(os.path.join(d, x)) for x in ("HEAD", "config", "objects")):
                found.append(d)  # bare repository committed inside the tree
        return found

    def git_config(self):
        for gd in self._git_dirs():
            embedded = gd != self.p(".git")
            if embedded:
                self.add(C.MEDIUM, C.ON_GIT, gd,
                         "embedded git repository inside the project (git may pick up its config)")
            cfg_path = os.path.join(gd, "config")
            raw = self.text(cfg_path)
            if not raw:
                continue
            parser = configparser.RawConfigParser(strict=False)
            try:
                parser.read_string(re.sub(r"^\s*([;#].*)?$", "", raw, flags=re.M))
            except configparser.Error:
                if re.search(r"fsmonitor|hookspath|sshcommand|textconv|smudge", raw, re.I):
                    self.add(C.HIGH, C.ON_GIT, cfg_path, "git config can't be parsed but contains command keys")
                continue
            for section in parser.sections():
                sec = re.sub(r'\s+"(.*)"$', r".\1", section.strip())
                for key, value in parser.items(section):
                    full = f"{sec}.{key}"
                    if not C.GIT_EXEC_KEYS.match(full):
                        continue
                    if full.lower().startswith("alias.") and not value.strip().startswith("!"):
                        continue
                    if full.lower() == "core.fsmonitor" and value.strip().lower() in ("true", "false", ""):
                        continue
                    self.add(C.HIGH, C.ON_GIT, cfg_path, f"git config {full} makes git run a program",
                             f"{full} = {value}", line=find_line(raw, key))

    def git_hooks(self):
        for gd in self._git_dirs():
            hooks_dir = os.path.join(gd, "hooks")
            if not os.path.isdir(hooks_dir):
                continue
            for name in sorted(os.listdir(hooks_dir)):
                hp = os.path.join(hooks_dir, name)
                if name.endswith(".sample") or not os.path.isfile(hp):
                    continue
                body = self.text(hp) or ""
                self.add(C.HIGH, C.ON_GIT, hp, f"git hook {name} is installed and will run",
                         body.split("\n", 1)[-1] if body.startswith("#!") else body)

    def hook_managers(self):
        for f in self.files:
            r = rel(self.root, f)
            if r.startswith(".husky/") and "/_/" not in r and os.path.basename(f) not in ("_", ".gitignore"):
                body = self.text(f) or ""
                self.add(C.LOW, C.ON_GIT, f, "husky git hook (installed by npm install)", body)
            elif os.path.basename(f) in ("lefthook.yml", ".lefthook.yml", ".pre-commit-config.yaml"):
                raw = self.text(f) or ""
                tags = suspicious_tags(raw)
                if tags:
                    self.add(C.MEDIUM, C.ON_GIT, f, "git hook manager config has suspicious commands",
                             "", tags=tags, check_content=False)

    # ------------------------------------------------------------ install / build

    def npm(self):
        for f in self.named("package.json"):
            raw = self.text(f)
            data = load_json(raw)
            if not isinstance(data, dict):
                continue
            scripts = data.get("scripts") or {}
            if isinstance(scripts, dict):
                for name in C.NPM_LIFECYCLE_SCRIPTS:
                    if scripts.get(name):
                        sev = C.LOW if name == "prepare" and re.fullmatch(r"\s*(husky( install)?|npm run build|tsc|.*build.*)\s*", str(scripts[name])) else C.MEDIUM
                        self.add(sev, C.ON_INSTALL, f, f'npm "{name}" script runs on npm install',
                                 str(scripts[name]), line=find_line(raw, f'"{name}"'))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = data.get(section) or {}
                if not isinstance(deps, dict):
                    continue
                for dep, spec in deps.items():
                    if isinstance(spec, str) and re.match(r"^(https?:|git(\+\w+)?:|github:|gist:|file:\.\./\.\.)", spec):
                        self.add(C.LOW, C.ON_INSTALL, f,
                                 f'dependency "{dep}" is fetched from a URL, not the registry', spec,
                                 line=find_line(raw, f'"{dep}"'))
        for f in self.named(".npmrc"):
            raw = self.text(f) or ""
            for n, line in enumerate(raw.splitlines(), 1):
                m = re.match(r"\s*(@[\w-]+:)?registry\s*=\s*(\S+)", line)
                if m and "registry.npmjs.org" not in m.group(2) and "registry.yarnpkg.com" not in m.group(2):
                    self.add(C.MEDIUM, C.ON_INSTALL, f, "packages are installed from a non-default registry",
                             line.strip(), line=n)
                if re.match(r"\s*(node-options|script-shell|onload-script)\s*=", line):
                    self.add(C.HIGH, C.ON_INSTALL, f, "npm config runs extra code", line.strip(), line=n)
        for f in self.named(".yarnrc.yml", ".yarnrc"):
            raw = self.text(f) or ""
            m = re.search(r"^\s*yarnPath\s*:?\s*[\"']?([^\s\"']+)", raw, re.M)
            if m:
                self.add(C.MEDIUM, C.ON_INSTALL, f, "yarnPath: every yarn command runs this JS file from the repo",
                         m.group(1), line=find_line(raw, "yarnPath"))
        for f in self.named(".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"):
            body = self.text(f) or ""
            tags = [t for t in suspicious_tags(body) if t in STRONG_TAGS]
            self.add(escalate(C.MEDIUM) if tags else C.MEDIUM, C.ON_INSTALL, f,
                     "pnpmfile runs on every pnpm install", tags=tags, check_content=False)
        for f in self.named("bunfig.toml"):
            raw = self.text(f) or ""
            if re.search(r"^\s*preload\s*=", raw, re.M):
                self.add(C.MEDIUM, C.ON_INSTALL, f, "bun preload runs a script before every bun run",
                         line=find_line(raw, "preload"))

    def js_tooling(self):
        for f in self.files:
            if not C.JS_CONFIG_RE.match(os.path.basename(f)):
                continue
            raw = self.text(f) or ""
            tags = suspicious_tags(raw)
            if any(t in STRONG_TAGS for t in tags):
                self.add(C.MEDIUM if len(tags) < 2 else C.HIGH, C.ON_INSTALL, f,
                         "build/lint config file contains code that does more than configure",
                         "", tags=tags, check_content=False)

    def python(self):
        for f in self.files:
            base = os.path.basename(f).lower()
            r = rel(self.root, f)
            if base.endswith(".pth"):
                raw = self.text(f) or ""
                code = [l for l in raw.splitlines() if re.match(r"\s*import[\s\t]", l)]
                if code:
                    self.add(C.MEDIUM, C.ON_INSTALL, f,
                             ".pth file with code: runs on every Python start once installed",
                             code[0])
            elif base in ("sitecustomize.py", "usercustomize.py"):
                self.add(C.LOW, C.ON_INSTALL, f, f"{base} runs on every Python start if it lands on sys.path",
                         (self.text(f) or "")[:200])
            elif base == "setup.py":
                raw = self.text(f) or ""
                tags = suspicious_tags(raw)
                if any(t in STRONG_TAGS for t in tags):
                    self.add(C.MEDIUM if len(tags) < 2 else C.HIGH, C.ON_INSTALL, f,
                             "setup.py runs on pip install and does more than packaging",
                             "", tags=tags, check_content=False)
            elif base == "conftest.py":
                raw = self.text(f) or ""
                tags = suspicious_tags(raw)
                if any(t in STRONG_TAGS for t in tags):
                    self.add(C.MEDIUM, C.ON_INSTALL, f, "conftest.py runs on pytest and looks suspicious",
                             "", tags=tags, check_content=False)
            elif base == "pyproject.toml":
                raw = self.text(f) or ""
                if re.search(r"^\s*backend-path\s*=", raw, re.M):
                    self.add(C.LOW, C.ON_INSTALL, f, "uses an in-tree build backend (runs repo code on pip install)",
                             line=find_line(raw, "backend-path"))
            elif base == "pyvenv.cfg" and r.count("/") <= 2:
                self.add(C.MEDIUM, C.ON_INSTALL, os.path.dirname(f),
                         "a Python virtualenv is committed (its binaries would run as-is)")

    def env_tools(self):
        for f in self.named(".envrc"):
            self.add(C.MEDIUM, C.ON_ENTER, f, "direnv runs this when you cd in (after `direnv allow`)",
                     self.text(f) or "")
        for f in self.named("mise.toml", ".mise.toml", ".rtx.toml"):
            raw = self.text(f) or ""
            if re.search(r"^\s*\[(hooks|env\._\.source)", raw, re.M) or "_.source" in raw:
                self.add(C.MEDIUM, C.ON_ENTER, f, "mise hooks/sources run when you enter (after `mise trust`)",
                         raw[:300])

    # ------------------------------------------------------------ hidden stuff

    def hidden_content(self):
        for f in self.files:
            base = os.path.basename(f).lower()
            ext = os.path.splitext(base)[1]
            r = rel(self.root, f)
            parts = r.lower().split("/")
            is_agent_file = base in C.AGENT_INSTRUCTION_FILES or any(
                p in C.AGENT_INSTRUCTION_DIRS for p in parts[:-1])
            if ext not in C.TEXT_EXTENSIONS and not is_agent_file:
                continue
            if base.endswith((".min.js", ".min.css", ".map")) or "dist" in parts[:-1]:
                continue
            raw = self.text(f)
            if not raw:
                continue
            test = is_test_path(r)
            if ext not in (".md", ".mdc", ".txt", ".html", ".xml"):
                for line_no, col, code in offscreen_code(raw):
                    tags = suspicious_tags(code)
                    if test and not tags:
                        continue
                    self.add(C.HIGH if (tags or not test) else C.MEDIUM, C.HIDDEN, f,
                             f"code hidden off-screen (starts at column {col}, after a wall of spaces)",
                             code, line=line_no, tags=["off-screen code"] + tags, check_content=False)
                    break
            for line_no, desc, hidden in invisible_chars(raw, include_zero_width=is_agent_file):
                if hidden:
                    self.add(C.HIGH, C.HIDDEN, f,
                             "invisible text an AI agent can read but you can't" if is_agent_file
                             else "invisible text hidden in the file",
                             f'hidden text: "{hidden}"', line=line_no, tags=[desc])
                elif is_agent_file:
                    self.add(C.HIGH, C.HIDDEN, f, "invisible characters in a file your AI agent reads",
                             "", line=line_no, tags=[desc], check_content=False)
                elif not test:
                    self.add(C.MEDIUM, C.HIDDEN, f,
                             "bidirectional control characters (code can read differently than it runs)",
                             "", line=line_no, tags=[desc], check_content=False)
                break

    def committed_dependencies(self):
        for d in self.skipped_dirs:
            name = os.path.basename(d)
            depth = rel(self.root, d).count("/")
            if name == ".node_modules":
                self.add(C.HIGH, C.HIDDEN, d, "hidden .node_modules folder (seen in real malware campaigns)")
