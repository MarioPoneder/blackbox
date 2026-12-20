"""Small helpers: time, redaction, paths."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Words that end in "sk", less the "sk": task, risk, disk, desk, mask, flask, whisk and the like.
_SK_WORDS = ("ta", "ri", "di", "de", "ma", "du", "hu", "tu", "mu", "ru", "ba", "ca", "ki", "fla", "whi", "bri", "fri", "kio")

# Token shapes that are a credential wherever they appear. Name first, so a report can say which kind.
SECRET_SHAPES: list[tuple[str, re.Pattern]] = [
    # A key is a key after any character: KEY_sk-..., -usk-..., %22sk-..., \\nsk-... and prefixsk-... were missed when a
    # letter, a digit, _ or - before it ruled it out.
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    # sk-or-v1-<64 hex>, sk-None-..., sk-<32 hex> and keys with hyphens are keys too, as main took them. Not the end
    # of a word that ends in "sk": task-..., risk-... and disk-... followed by a long name with hyphens are not keys.
    ("OpenAI API key", re.compile(r"(?i:" + "".join(f"(?<!{w})" for w in _SK_WORDS) + r"(?<!\ba))sk-(?!ant-)[A-Za-z0-9_-]{32,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Slack token", re.compile(r"xox[abprs]-[A-Za-z0-9-]{16,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:[^-]{0,8000}-----END (?:[A-Z]+ )?PRIVATE KEY-----)?")),
]



class _Keyed:
    """NAME=value, NAME: value: a value given away by a name that contains one of `names`.

    As a pattern, (?i)\\b([A-Z0-9_]*(?:names)[A-Z0-9_]*\\s*[=:]\\s*)(value), which is what it does. But tried as a
    pattern, a word of 100,000 letters with "token" in it again and again is matched from every "token" to the end
    of the word: minutes for one command. Here each word is looked at once. sub() gives the same text as re.sub()
    with that pattern would; tests/test_floor.py holds it to that.
    """

    _RUN = re.compile(r"(?i)[A-Z0-9_]+")
    _WORD = re.compile(r"\w")

    def __init__(self, names: str, between: str, value: str):
        self.names = re.compile(f"(?i){names}")
        self.between = re.compile(f"(?i){between}")
        self.value = re.compile(f"(?i){value}")

    def finditer(self, text: str):
        """(start, end of the name and separator, end of the value), from the left, as re.finditer would give them."""
        pos = 0
        for run in self._RUN.finditer(text):
            p, r = run.span()
            if p < pos or (p and self._WORD.match(text, p - 1)):
                continue                                # inside a match, or not where a word begins
            end = None
            if text.startswith("-", r):                 # no separator follows the word: only api-key and the like,
                after = self._RUN.match(text, r + 1)    # a name that runs on over the hyphen, can match here
                stop = after.end() if after else r + 1
                if any((m := self.names.match(text, q, stop)) and m.end() > r for q in range(max(p, r - 12), r)):
                    end = stop
            elif self.names.search(text, p, r):
                end = r                                 # a name inside the word: the word is the name
            if end is None:
                continue
            sep = self.between.match(text, end)
            value = self.value.match(text, sep.end()) if sep else None
            if value:
                yield p, sep.end(), value.end()
                pos = value.end()

    def sub(self, replace, text: str) -> str:
        """replace(name and separator, value) gives the text that stands for one match."""
        out, last = [], 0
        for start, mid, end in self.finditer(text):
            out += [text[last:start], replace(text[start:mid], text[mid:end])]
            last = end
        return "".join(out) + text[last:] if out else text


_KEYED = _Keyed(r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)", r"\s*[=:]\s*",
                r"(?:\"[^\"\s]{6,}\"|'[^'\s]{6,}'|[^\s\"'&;,<>]{6,})")
_AUTH = re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+")
_URL_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")


def find_secrets(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) for each credential-shaped value. The value itself is never returned."""
    out = []
    for kind, rx in SECRET_SHAPES:
        for m in rx.finditer(text):
            out.append((kind, hashlib.sha256(m.group(0).encode()).hexdigest()[:12]))
    return out


# What is shown keeps main's patterns for these two. The boundary above keeps task-... out of BB009, but a list that
# quietens a finding must not decide what a report prints: xsk-... is still hidden, as "<redacted>".
_SHOWN = [(kind, re.compile(rx), dict(SECRET_SHAPES)[kind]) for kind, rx in (
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}"), ("OpenAI API key", r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}"))]


def redact(text: str) -> str:
    """Remove credential values so a report can be shared."""
    for kind, rx, exact in _SHOWN:
        text = rx.sub(lambda m: f"<redacted {kind}>" if exact.match(m.string, m.start()) else "<redacted>", text)
    for kind, rx in SECRET_SHAPES:
        text = rx.sub(f"<redacted {kind}>", text)
    text = _AUTH.sub(r"\1<redacted>", text)
    text = _URL_USERINFO.sub(r"\1<redacted>@", text)
    return _KEYED.sub(lambda name, value: name + value if "<redacted" in value else name + "<redacted>", text)


def visible(text: str) -> str:
    """Show every character a terminal could act on, or a reader could not see, as <U+XXXX>.

    That covers control characters (ESC, CR, LF, TAB and the C1 range), DEL, bidirectional controls, zero-width
    and other format characters, line separators, private-use characters and lone surrogates. Text from a log
    passes through here before it reaches a terminal or a Markdown report, so it cannot move the cursor, erase
    a line, reorder what is shown or stop the report from being written.
    """
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in text)


def clip(text: str, width: int = 110) -> str:
    """One line, redacted, cut to width. Control characters are shown, never passed to the terminal."""
    text = visible(redact(" ".join(text.split())))
    return text if len(text) <= width else text[: width - 1] + "…"


def parse_ts(value: object) -> datetime | None:
    """ISO string, epoch seconds or epoch milliseconds, as an aware UTC datetime."""
    try:
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            seconds = value / 1000 if value > 1e11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        if isinstance(value, str) and value:
            dt = datetime.fromisoformat(value.strip())
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def parse_since(value: str, now: datetime) -> datetime:
    """'36h', '7d', '2w' or an ISO date."""
    m = re.fullmatch(r"(\d+)\s*([hdw])", value.strip().lower())
    if m:
        hours = int(m.group(1)) * {"h": 1, "d": 24, "w": 168}[m.group(2)]
        return now - timedelta(hours=hours)
    dt = parse_ts(value)
    if dt is None:
        raise ValueError(f"cannot read '{value}': use 36h, 7d, 2w or a date such as 2026-12-01")
    return dt


def duration(start: datetime | None, end: datetime | None) -> str:
    if not start or not end:
        return ""
    minutes = int((end - start).total_seconds() // 60)
    if minutes < 1:
        return "under 1m"
    if minutes >= 2880:     # first event to last. A thread that is picked up again over weeks reads better in days
        return f"{minutes // 1440}d{minutes % 1440 // 60:02d}h"
    return f"{minutes}m" if minutes < 60 else f"{minutes // 60}h{minutes % 60:02d}m"


_SEP = r"[\\/]+"
# The folder name ends here: at a separator, a space, a quote, other punctuation, a full stop that ends a sentence,
# or the end of the text. /home/dev.bak is another folder; "saved to /home/dev." is not.
_NAME_END = r"(?=$|[\\/\s\"'`<>|,;:)\]}*?&]|\.(?![\w-]))"
# Not the host of a URL: https://collect.example is not a folder named collect.example, file:///home/dev is one.
_NOT_A_HOST = r"(?!(?<=:)[\\/]{2}(?![\\/]))"


def _home_pattern(home: str) -> re.Pattern | None:
    """Matches the home folder however a log spells it.

    On Windows the drive letter comes in either case, the separator is a backslash or a slash, JSON text
    doubles the backslash, and Git Bash and WSL write the C: drive as /c/ and /mnt/c/.
    """
    parts = [part for part in re.split(_SEP, home) if part]
    drive = re.fullmatch(r"([A-Za-z]):", parts[0]) if parts else None
    if drive and len(parts) > 1:
        letter = drive.group(1)
        head = rf"(?:(?<![A-Za-z0-9]){letter}:{_SEP}|(?<![\w.~\\/-])/(?:mnt/)?{letter}/+)"
        return re.compile(head + _SEP.join(map(re.escape, parts[1:])) + _NAME_END, re.IGNORECASE)
    if drive or not parts:
        return None  # a bare drive or the root is not a home worth hiding
    if home.startswith(("\\\\", "//")):  # a home on a network share
        return re.compile(r"(?<![\w.~\\/-])" + _NOT_A_HOST + r"[\\/]{2,}" + _SEP.join(map(re.escape, parts)) + _NAME_END,
                          re.IGNORECASE)
    return re.compile(_NOT_A_HOST + "/+" + "/+".join(map(re.escape, parts)) + _NAME_END)


def _path_key(path: str) -> tuple[str, bool]:
    """A path in one spelling, and whether it is a Windows path. Windows names do not depend on case."""
    s = path.replace("\\", "/")
    windows = bool(re.match(r"^(?:[A-Za-z]:(?:/|$)|//)", s))
    s = re.sub(r"(?<=.)/+", "/", s).rstrip("/") or "/"
    return (s.casefold() if windows else s), windows


def is_under(path: str, root: str) -> bool:
    """True when path is root or lies inside it, however the two are spelled."""
    if not path or not root:
        return False
    (r, windows), (p, _) = _path_key(root), _path_key(path)
    if windows:
        p = re.sub(r"^/(?:mnt/)?([a-z])(?=/|$)", r"\1:", p.casefold())  # Git Bash and WSL spellings of a drive
    return p == r or p.startswith(r.rstrip("/") + "/")


class PathDisplay:
    """Shows paths under home as ~ so a report does not carry the user name."""

    def __init__(self, home: Path | str):
        self.home = str(home)
        self._rx = _home_pattern(self.home)
        # Windows and share patterns say themselves where a path may start. A POSIX one is checked match by match.
        self._anchored = bool(self._rx and self._rx.flags & re.IGNORECASE)

    def __call__(self, p: Path | str) -> str:
        """One path. Under home it is shown the same way on every system: ~/code/shop."""
        s = visible(redact(str(p)))       # a folder can be named after a token as well as anything else
        m = self._rx.match(s) if self._rx else None
        return "~" + s[m.end():].replace("\\", "/") if m else s

    def text(self, s: str) -> str:
        """Free text, such as a command. Only the home folder is replaced. The rest is left as it was typed.

        The text is expected to have been through clip() or visible() already.
        """
        if not self._rx:
            return s
        return self._rx.sub("~", s) if self._anchored else self._rx.sub(lambda m: self._home_or_tail(s, m), s)

    @staticmethod
    def _home_or_tail(s: str, m: re.Match) -> str:
        """The home folder is hidden wherever a path starts, also glued to a flag (-I/home/dev/include) or after a
        literal \\n. Only the tail of a longer path (/srv/home/dev) or of a relative one (./home/dev) is left alone.

        Each match walks back over its own run of name characters, so the whole text is read once.
        """
        i = m.start()
        while i and (s[i - 1].isalnum() or s[i - 1] in "_.~-"):
            i -= 1
        tail = (i and s[i - 1] == "/") or s[i] in ".~"
        return m.group(0) if tail else "~"
