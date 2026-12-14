"""Helpers: findings, safe file reading, lenient JSON/TOML parsing, content heuristics."""

import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from . import config as C


@dataclass
class Finding:
    severity: str
    trigger: str
    path: str  # relative to the scanned root, forward slashes
    title: str
    detail: str = ""  # usually the command that would run
    line: Optional[int] = None
    tags: List[str] = field(default_factory=list)

    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path

    def to_dict(self) -> dict:
        return asdict(self)


def escalate(severity: str) -> str:
    return C.HIGH if severity in (C.HIGH, C.MEDIUM) else C.MEDIUM


# ---------------------------------------------------------------- file access

def rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def inside(root: str, path: str) -> bool:
    """True if path (after resolving symlinks) is inside root."""
    root_r = os.path.realpath(root)
    path_r = os.path.realpath(path)
    return path_r == root_r or path_r.startswith(root_r + os.sep)


def read_text(root: str, path: str, limit: int = C.MAX_FILE_BYTES) -> Optional[str]:
    """Read a file as text. Never follows a symlink out of the scanned folder.

    Returns None for missing, oversized, binary or out-of-tree files.
    """
    try:
        if not os.path.isfile(path) or not inside(root, path):
            return None
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code style JSON)."""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_json(text: Optional[str]):
    """Parse JSON or JSONC. Returns None if it can't be parsed."""
    if text is None:
        return None
    text = text.lstrip("\ufeff")
    for candidate in (text, strip_jsonc(text)):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


def load_toml(text: Optional[str]):
    if text is None:
        return None
    try:
        import tomllib  # Python 3.11+
    except ImportError:  # pragma: no cover - older Pythons use the regex fallback
        return None
    try:
        return tomllib.loads(text)
    except Exception:
        return None


def find_line(text: Optional[str], needle: str) -> Optional[int]:
    """1-based line number of the first occurrence of needle, if any."""
    if not text or not needle:
        return None
    idx = text.find(needle)
    if idx == -1:
        return None
    return text.count("\n", 0, idx) + 1


def command_text(value) -> str:
    """Turn a command given as str / list / dict-of-commands into one string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(command_text(v) for v in value)
    if isinstance(value, dict):
        return " ; ".join(command_text(v) for v in value.values())
    return str(value)


# ---------------------------------------------------------------- heuristics

STRONG_TAGS = {
    "pipes a download into a shell", "decodes base64", "encoded PowerShell",
    "evaluates dynamic code", "talks to a raw IP address", "uses a paste/tunnel host",
    "known malware marker", "touches credentials",
}


def is_test_path(path: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|fixtures?|testdata|__snapshots__|e2e)(/|$)|\.(test|spec)\.[a-z]+$|_tests?\.[a-z]+$", path.lower()))


def suspicious_tags(text: str) -> List[str]:
    tags = []
    for label, rx in C.SUSPICIOUS_PATTERNS:
        if label == "talks to a raw IP address":
            hits = [m.group(0) for m in rx.finditer(text)]
            if any(not _NOT_LOCAL_IP.search(h) and not h.startswith(("10.", "192.168.")) for h in hits):
                tags.append(label)
            continue
        if rx.search(text):
            tags.append(label)
    if "pipes a download into a shell" in tags and "downloads a file" in tags:
        tags.remove("downloads a file")
    return tags


_INVISIBLE_RX = None
_FLAG_EMOJI_RX = re.compile("\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F")
_GAP_RX = re.compile(r"[ \t]{%d}" % C.OFFSCREEN_GAP)
_CODEISH_RX = re.compile(r"[A-Za-z_$][\w$]*\s*(\(|\[|=|\.)|;|\{|\}")
_NOT_LOCAL_IP = re.compile(r"\b(127\.0\.0\.1|0\.0\.0\.0|localhost)\b")


def _invisible_rx():
    global _INVISIBLE_RX
    if _INVISIBLE_RX is None:
        cls = "".join("%s-%s" % (re.escape(chr(lo)), re.escape(chr(hi))) for lo, hi, _ in C.INVISIBLE_RANGES)
        _INVISIBLE_RX = re.compile("[" + cls + "]")
    return _INVISIBLE_RX


def invisible_chars(text: str, include_zero_width: bool = True):
    """Yield (line_no, description, decoded_hidden_text) for invisible characters.

    Emoji flag sequences (which legitimately use tag characters) are ignored.
    Zero-width characters are only reported when include_zero_width is set,
    because they are common in tests and in emoji/CJK text.
    """
    if not _invisible_rx().search(text):
        return
    text = _FLAG_EMOJI_RX.sub("", text)
    for line_no, line in enumerate(text.splitlines(), 1):
        if not _invisible_rx().search(line):
            continue
        kinds = {}
        hidden = []
        for ch in line:
            cp = ord(ch)
            for lo, hi, desc in C.INVISIBLE_RANGES:
                if lo <= cp <= hi:
                    kinds[desc] = kinds.get(desc, 0) + 1
                    if lo == 0xE0000 and 0xE0020 <= cp <= 0xE007E:
                        hidden.append(chr(cp - 0xE0000))
                    break
        zw = kinds.get("zero-width character", 0)
        if zw and (not include_zero_width or zw < 3):
            kinds.pop("zero-width character")
        if kinds:
            desc = ", ".join(f"{n}x {k}" for k, n in kinds.items())
            yield line_no, desc, "".join(hidden)


def offscreen_code(text: str):
    """Yield (line_no, column, code) where code is pushed far off-screen by whitespace.

    Only reports trailing text that looks like code, so padded tables and
    ASCII art don't count.
    """
    if not _GAP_RX.search(text):
        return
    rx = re.compile(r"\S[ \t]{%d,}(\S.*)$" % C.OFFSCREEN_GAP)
    for line_no, line in enumerate(text.splitlines(), 1):
        if len(line) < C.OFFSCREEN_GAP + 2 or not _GAP_RX.search(line):
            continue
        m = rx.search(line)
        if not m:
            continue
        tail = m.group(1).strip()
        if len(tail) >= 8 and _CODEISH_RX.search(tail) and not tail.startswith(("|", "^", "-", "*", "#", "//", "/*")):
            yield line_no, m.start(1) + 1, tail


def short(text: str, limit: int = 160) -> str:
    """One-line, printable, truncated version of a command for display."""
    text = text.replace("\r", "\\r").replace("\n", " \\n ").replace("\t", " ")
    text = "".join(ch if ch.isprintable() else "\\u%04x" % ord(ch) for ch in text)
    text = re.sub(r" {2,}", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


# ---------------------------------------------------------------- colours

class Colors:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _wrap(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.enabled else s

    def red(self, s): return self._wrap("1;31", s)
    def yellow(self, s): return self._wrap("1;33", s)
    def blue(self, s): return self._wrap("1;34", s)
    def green(self, s): return self._wrap("1;32", s)
    def dim(self, s): return self._wrap("2", s)
    def bold(self, s): return self._wrap("1", s)
    def cyan(self, s): return self._wrap("36", s)


def want_color(flag: Optional[bool]) -> bool:
    if flag is not None:
        return flag
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()
