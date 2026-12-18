"""Small helpers: time, redaction, paths."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Token shapes that are a credential wherever they appear. Name first, so a report can say which kind.
# BB009 reports each of these by kind and fingerprint, and redact() takes them out of every report.
SECRET_SHAPES: list[tuple[str, re.Pattern]] = [
    # Not inside a longer word: task-..., risk-... and disk-... followed by a long name with hyphens are not keys.
    ("Anthropic API key", re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}")),
    # sk-or-v1-<64 hex>, sk-None-..., sk-<32 hex> and keys with hyphens are keys too, as main took them.
    ("OpenAI API key", re.compile(r"(?<![A-Za-z0-9_-])sk-(?!ant-)[A-Za-z0-9_-]{32,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Slack token", re.compile(r"(?:xox[abeprs](?:\.xox[bp])?|xapp)-[A-Za-z0-9-]{16,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{16,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Google OAuth token", re.compile(r"\bya29\.[A-Za-z0-9_-]{40,}")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("Stripe secret key", re.compile(r"\b(?:[sr]k_live|whsec)_[A-Za-z0-9]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI token", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}")),
    ("DigitalOcean token", re.compile(r"\bdo[por]_v1_[a-f0-9]{64}\b")),
    ("Docker access token", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}")),
    # The whole key, however long: base64 and line breaks (also written out as \n, as JSON does), the header
    # lines of an encrypted key, and the END line when it is there.
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
                               r"(?:(?:(?<=\n)|(?<=\\n))[A-Za-z-]+: [^\n\\]*|[A-Za-z0-9+/=\s]|\\[rn])*"
                               r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?")),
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


# Values that are taken out of a report but not reported as BB009. A JWT in a log is as often an example as a
# credential, and the rest are known by where they stand, not by their own shape.
_VALUE = r"(\\?\"[^\"\\\n]{3,}\\?\"|'[^'\n]{3,}'|[^\s\"'&;,<>]{6,})"
_NAMES = (r"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|"
          r"client[_-]?secret")
_REDACTIONS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "<redacted JWT>"),
    # Authorization: Bearer x, "Authorization": "Bearer x", and a bearer token wherever it stands
    (re.compile(r"(?i)\b(authorization\\?[\"']?\s*[:=]\s*\\?[\"']?(?:bearer|basic|token)\s+)[^\s\"'\\]+"), r"\1<redacted>"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1<redacted>"),
    (re.compile(r"(?i)\b((?:set-)?cookie\\?[\"']?\s*:\s*\\?[\"']?)[^\n\"'\\]{6,}"), r"\1<redacted>"),
    # ://user:password@host, and ://token@host when what stands before the @ is long enough to be a token
    (re.compile(r"(://)[^/\s:@]+:[^/\s@]+@"), r"\1<redacted>@"),
    (re.compile(r"(://)[^/\s:@]{20,}@"), r"\1<redacted>@"),
    (re.compile(r"([?&]sig=)[A-Za-z0-9%+/=_-]{16,}"), r"\1<redacted>"),
    # curl -u user:password, mysql -pPASSWORD, ConvertTo-SecureString "password"
    (re.compile(r"(?i)(\b(?:curl|wget|https?|xh)(?:\.exe)?\b[^|;&\n]{0,500}?\s(?:-u|--user)[ =]+[\"']?[^\s:\"']+:)[^\s\"']+"),
     r"\1<redacted>"),
    (re.compile(r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\.exe)?\b[^|;&\n]{0,300}?\s-p)(?![\s-])\S+"), r"\1<redacted>"),
    (re.compile(r"(?i)(\bConvertTo-SecureString\s+(?:-String\s+)?)(?:\"[^\"\n]+\"|'[^'\n]+'|[^\s-]\S*)"), r"\1<redacted>"),
    # --password value, --token=value, -Password value
    (re.compile(rf"(?i)((?<![\w-])--?(?:{_NAMES}|pass|auth[_-]?token)(?:[ =]+|:))(?!<redacted){_VALUE}"), r"\1<redacted>"),
]
# NAME=value, NAME: value, "name": "value", $env:NAME = "value". The name is what gives the value away.
# A count of tokens is not a token: max_tokens=100000 and tokenizer = ... are left alone.
_KEYED = _Keyed(f"(?:{_NAMES.replace('token', 'token(?!iz)')})", r"\\?[\"']?\s*[=:]\s*",
                r"(?:\\?\"[^\"\\\n]{6,}\\?\"|'[^'\n]{6,}'|[^\s\"'&;,<>]{6,})")
_COUNT = re.compile(r"(?i)(?:tokens|(?:max|min|num|total|input|output|prompt|completion|cached|reasoning)[_-]?token|"
                    r"token[_-]?(?:count|limit|budget|usage|used))[A-Z0-9_]*\\?[\"']?\s*[=:]\s*\\?[\"']?\d+(?:\.\d+)?\\?[\"']?[}\])]*$")


def find_secrets(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) for each credential-shaped value. The value itself is never returned."""
    out = []
    for kind, rx in SECRET_SHAPES:
        for m in rx.finditer(text):
            out.append((kind, hashlib.sha256(m.group(0).encode("utf-8", "surrogatepass")).hexdigest()[:12]))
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
    for rx, shown in _REDACTIONS:
        text = rx.sub(shown, text)
    return _KEYED.sub(lambda name, value: name + value if "<redacted" in value or _COUNT.search(name + value)
                      else name + "<redacted>", text)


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
    return re.compile(r"(?<![\w.~/-])" + _NOT_A_HOST + "/+" + "/+".join(map(re.escape, parts)) + _NAME_END)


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

    def __call__(self, p: Path | str) -> str:
        """One path. Under home it is shown the same way on every system: ~/code/shop."""
        s = visible(redact(str(p)))       # a folder can be named after a token as well as anything else
        m = self._rx.match(s) if self._rx else None
        return "~" + s[m.end():].replace("\\", "/") if m else s

    def text(self, s: str) -> str:
        """Free text, such as a command. Only the home folder is replaced. The rest is left as it was typed.

        The text is expected to have been through clip() or visible() already.
        """
        return self._rx.sub("~", s) if self._rx else s
