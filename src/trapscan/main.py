"""trapscan: see what a repository would run on your machine before you open it.

Usage:
    trapscan [PATH]                 scan a folder (default: current folder)
    trapscan https://github.com/u/r clone safely (hooks/LFS/submodules off), then scan
    trapscan --json PATH            machine-readable output
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter

from . import config as C
from .checks import Scanner
from .utils import Colors, want_color

URL_RE = re.compile(r"^(https?://|git@|ssh://|git://|file://)|^[\w.-]+/[\w.-]+\.git$")

BADGE = {C.HIGH: " HIGH ", C.MEDIUM: " MED  ", C.LOW: " LOW  "}


def safe_clone(url: str, dest: str, out) -> None:
    """Clone without running anything from the remote repository.

    Hooks are never cloned by git, but we also switch off every place where a
    clone could run a program: the hooks path, fsmonitor, LFS smudge filters,
    submodules and the ext/file transports.
    """
    if os.path.exists(dest):
        raise SystemExit(f"trapscan: {dest} already exists; pass --into to choose another folder")
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.ext.allow=never",
        "-c", "protocol.file.allow=never",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "clone", "--depth", "1", "--no-recurse-submodules", "--quiet", "--", url, dest,
    ]
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    out.write(f"Cloning {url} with hooks, LFS filters and submodules switched off...\n")
    try:
        subprocess.run(cmd, check=True, env=env)
    except FileNotFoundError:
        raise SystemExit("trapscan: git is not installed")
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"trapscan: git clone failed (exit {exc.returncode})")


def default_dest(url: str) -> str:
    name = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    name = re.sub(r"\.git$", "", name) or "repo"
    return name


def render(scanner: Scanner, root_label: str, col: Colors, min_sev: str, out) -> None:
    order = C.SEVERITY_ORDER
    shown = [f for f in scanner.findings if order[f.severity] <= order[min_sev]]
    out.write("\n" + col.bold(f"trapscan {C.VERSION}") + col.dim(f"  scanning {root_label}") + "\n")

    if not shown:
        out.write("\n" + col.green("  Nothing here runs on its own.") + "\n")
        out.write(col.dim(f"  Checked {len(scanner.files)} files: editor tasks, agent configs, git, install scripts, hidden text.\n"
                          "  trapscan finds code that runs automatically; it is not an antivirus.\n\n"))
        return

    for trigger in C.TRIGGER_ORDER:
        group = [f for f in shown if f.trigger == trigger]
        if not group:
            continue
        out.write("\n" + col.bold(col.cyan(C.TRIGGER_TITLES[trigger])) + "\n")
        for f in group:
            paint = {C.HIGH: col.red, C.MEDIUM: col.yellow, C.LOW: col.blue}[f.severity]
            out.write(f"  {paint(BADGE[f.severity])} {f.title}\n")
            out.write(f"         {col.dim(f.location())}\n")
            if f.detail:
                out.write(f"         {col.bold('$')} {f.detail}\n")
            if f.tags:
                out.write(f"         {paint('! ' + ', '.join(f.tags))}\n")

    counts = Counter(f.severity for f in shown)
    parts = []
    if counts[C.HIGH]:
        parts.append(col.red(f"{counts[C.HIGH]} high"))
    if counts[C.MEDIUM]:
        parts.append(col.yellow(f"{counts[C.MEDIUM]} medium"))
    if counts[C.LOW]:
        parts.append(col.blue(f"{counts[C.LOW]} low"))
    out.write("\n" + ", ".join(parts) + col.dim(f"   ({len(scanner.files)} files checked)") + "\n")

    triggers = {f.trigger for f in shown if f.severity == C.HIGH}
    if C.ON_OPEN in triggers:
        out.write(col.red("This folder runs code as soon as you open it in VS Code or Cursor. "
                          "Read the lines above first.") + "\n")
    elif C.ON_AGENT in triggers:
        out.write(col.red("Starting an AI agent here would run the commands above.") + "\n")
    elif C.HIDDEN in triggers:
        out.write(col.red("Something in here is deliberately hard to see. Look at it before you run anything.") + "\n")
    elif triggers:
        out.write(col.red("Review the high findings before you use this folder.") + "\n")
    if scanner.truncated:
        out.write(col.yellow(f"Stopped after {C.MAX_FILES} files; the scan is incomplete.") + "\n")
    out.write("\n")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="trapscan",
        description="See what a repository would run on your machine before you open it.",
    )
    p.add_argument("target", nargs="?", default=".", help="folder to scan, or a git URL to clone safely first")
    p.add_argument("--into", metavar="DIR", help="where to clone a URL (default: ./<repo-name>)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.add_argument("--min", dest="min_sev", choices=[C.HIGH, C.MEDIUM, C.LOW], default=C.LOW,
                   help="hide findings below this severity (default: low)")
    p.add_argument("--fail-on", choices=[C.HIGH, C.MEDIUM, C.LOW, "never"], default=C.HIGH,
                   help="exit with status 1 if a finding at this level or above exists (default: high)")
    color = p.add_mutually_exclusive_group()
    color.add_argument("--color", dest="color", action="store_true", default=None, help="force colours")
    color.add_argument("--no-color", dest="color", action="store_false", help="disable colours")
    p.add_argument("--version", action="version", version=f"trapscan {C.VERSION}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    out = sys.stdout
    target = args.target
    info = sys.stderr if args.json else out

    if URL_RE.search(target) and not os.path.exists(target):
        dest = args.into or default_dest(target)
        safe_clone(target, dest, info)
        target = dest
        cloned = True
    else:
        cloned = False
        if not os.path.isdir(target):
            print(f"trapscan: {target} is not a folder", file=sys.stderr)
            return 2

    scanner = Scanner(target)
    scanner.run()

    if args.json:
        json.dump({
            "version": C.VERSION,
            "root": os.path.abspath(target),
            "files_checked": len(scanner.files),
            "truncated": scanner.truncated,
            "findings": [f.to_dict() for f in scanner.findings
                         if C.SEVERITY_ORDER[f.severity] <= C.SEVERITY_ORDER[args.min_sev]],
        }, out, indent=2)
        out.write("\n")
    else:
        label = target if target != "." else os.getcwd()
        render(scanner, label, Colors(want_color(args.color)), args.min_sev, out)
        if cloned:
            shown_path = target if os.path.isabs(target) else "./" + target
            out.write(f"Cloned to {shown_path}. Nothing in it has been opened or run.\n")

    if args.fail_on == "never":
        return 0
    limit = C.SEVERITY_ORDER[args.fail_on]
    return 1 if any(C.SEVERITY_ORDER[f.severity] <= limit for f in scanner.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
