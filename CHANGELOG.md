# Changelog

## 0.1.0 (2026-12-14)

First release.

- Scan a folder, or clone a URL safely (hooks, fsmonitor, LFS filters, submodules and file/ext transports off) and scan it.
- Checks VS Code/Cursor tasks (`folderOpen`, `dependsOn`, per-OS overrides), workspace settings, devcontainers.
- Checks Claude Code, Codex, Gemini CLI, Cursor and VS Code MCP/hook configs, API URL overrides and auto-approval settings.
- Checks git config keys that run programs, installed git hooks, embedded repos, husky/lefthook/pre-commit.
- Checks npm/yarn/pnpm/bun install hooks and registries, JS tool configs, setup.py, conftest.py, .pth files, committed virtualenvs, direnv and mise.
- Finds off-screen code, scripts disguised as fonts/images, invisible Unicode tag text (decoded), bidi controls, hidden `.node_modules`.
- `--json`, `--min`, `--fail-on`, GitHub Action.
