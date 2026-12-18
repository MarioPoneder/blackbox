"""Small helpers: time, redaction, paths."""

from __future__ import annotations

import bisect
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
# credential, and the rest are known by where they stand, not by their own shape. Each pattern names the part it
# hides "v"; without that group, the whole match is hidden.
_QUOTED = r"""\\?"(?:\\.|[^"\\\n])*?\\?"|'[^'\n]*'"""
# A value given away by its name: quoted, with escaped quotes inside, or bare up to white space. Commas, ampersands
# and semicolons are part of it: a password may hold them, and hiding a little more is the safe side.
_VALUE = rf"(?:{_QUOTED}|[^\s\"'])+"
_NAMES = (r"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|"
          r"client[_-]?secret")
_REDACTIONS: list[tuple[re.Pattern, str]] = [(re.compile(rx), label) for rx, label in [
    (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "JWT"),
    # Authorization: Bearer x, "Authorization": "Bearer x", and a bearer token wherever it stands
    (r"(?i)\bauthorization\\?[\"']?\s*[:=]\s*\\?[\"']?(?:bearer|basic|token)\s+(?P<v>[^\s\"'\\]+)", ""),
    (r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})", ""),
    # Cookie: a=1; b=2. Up to white space, so that a header that ends a line does not take the next line with it
    (r"(?i)\b(?:set-)?cookie\\?[\"']?\s*:\s*\\?[\"']?(?P<v>[^\s;\"'\\]{6,}(?:;\s*[^\s;\"'\\]+)*)", ""),
    # ://user:password@host, and ://token@host when what stands before the @ is long enough to be a token
    (r"://(?P<v>[^/\s:@]+:[^/\s@]+)@", ""),
    (r"://(?P<v>[^/\s:@]{20,})@", ""),
    (r"[?&]sig=(?P<v>[A-Za-z0-9%+/=_-]{16,})", ""),
    # curl -u user:password, mysql -pPASSWORD, ConvertTo-SecureString "password"
    (r"(?i)\b(?:curl|wget|https?|xh)(?:\.exe)?\b[^|;&\n]{0,500}?\s(?:-u|--user)[ =]+[\"']?[^\s:\"']+:(?P<v>[^\s\"']+)", ""),
    (r"(?i)\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\.exe)?\b[^|;&\n]{0,300}?\s-p(?P<v>(?![\s-])\S+)", ""),
    (r"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?(?P<v>\"[^\"\n]+\"|'[^'\n]+'|[^\s-]\S*)", ""),
    # --password value, --token=value, -Password value
    (rf"(?i)(?<![\w-])--?(?:{_NAMES}|pass|auth[_-]?token)(?:[ =]+|:)(?P<v>{_VALUE})", ""),
]]
# NAME=value, NAME: value, "name": "value", $env:NAME = "value". The name is what gives the value away.
# A count of tokens is not a token: max_tokens=100000 and tokenizer = ... are left alone by this pattern.
_KEYED = _Keyed(f"(?:{_NAMES.replace('token', 'token(?!iz)')})", r"\\?[\"']?\s*[=:]\s*", _VALUE)
_COUNT = re.compile(r"(?i)(?:tokens|(?:max|min|num|total|input|output|prompt|completion|cached|reasoning)[_-]?token|"
                    r"token[_-]?(?:count|limit|budget|usage|used))[A-Z0-9_]*\\?[\"']?\s*[=:]\s*\\?[\"']?\d+(?:\.\d+)?\\?[\"']?[}\])]*$")
# A private key from its BEGIN line to the next END line, however long and however its lines are quoted (> , JSON
# escapes, escapes of escapes). Without an END line, as far as the key's own characters go.
_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_KEY_BODY = re.compile(r"(?:(?:(?<=\n)|(?<=\\n))[A-Za-z-]+: [^\n\\]*|[A-Za-z0-9+/=\s>#*|]|\\+[rn])*")

# What main hid, kept as main wrote it, so that a report never shows what main's reports left out: its token shapes,
# Authorization headers, passwords in URLs and NAME=value. tests/test_floor.py holds redact() to that.
_V010_SHAPES: list[tuple[str, re.Pattern]] = [(kind, re.compile(rx)) for kind, rx in [
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    ("GitHub token", r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("Slack token", r"xox[abprs]-[A-Za-z0-9-]{16,}"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("GitLab token", r"glpat-[A-Za-z0-9_-]{20,}"),
    ("Stripe secret key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("private key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:[^-]{0,8000}-----END (?:[A-Z]+ )?PRIVATE KEY-----)?"),
]]
_V010_AUTH = re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+")
_V010_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")
_V010_KEYED = _Keyed(r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)", r"\s*[=:]\s*",
                     r"(?:\"[^\"\s]{6,}\"|'[^'\s]{6,}'|[^\s\"'&;,<>]{6,})")


def find_secrets(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) for each credential-shaped value. The value itself is never returned."""
    out = []
    for kind, rx in SECRET_SHAPES:
        for m in rx.finditer(text):
            out.append((kind, hashlib.sha256(m.group(0).encode("utf-8", "surrogatepass")).hexdigest()[:12]))
    return out


def redact(text: str) -> str:
    """Remove credential values so a report can be shared.

    Every pattern is matched on the text as it stands, and the union of what they match is left out. A pattern run
    over text another one had already changed could miss what it was written for: once the BEGIN line of a long key
    is replaced, nothing finds its body. And main's own patterns are part of the union, so a report never shows a
    value that main's reports hid, whatever a newer pattern decides.
    """
    spans = _hidden_v010(text)
    for kind, rx in SECRET_SHAPES:
        if kind != "private key":
            spans.extend((m.start(), m.end(), kind) for m in rx.finditer(text))
    spans.extend(_private_keys(text))
    for rx, label in _REDACTIONS:
        hidden = "v" in rx.groupindex
        spans.extend((m.start("v") if hidden else m.start(), m.end("v") if hidden else m.end(), label)
                     for m in rx.finditer(text))
    for start, mid, end in _KEYED.finditer(text):
        if not _COUNT.search(text[start:end]):
            spans.append((mid, end, ""))
    return _leave_out(text, spans)


def _private_keys(text: str) -> list[tuple[int, int, str]]:
    if "PRIVATE KEY" not in text:
        return []
    ends = [m.end() for m in _END.finditer(text)]
    out: list[tuple[int, int, str]] = []
    for m in _BEGIN.finditer(text):
        if out and m.start() < out[-1][1]:
            continue
        k = bisect.bisect_left(ends, m.end())
        out.append((m.start(), ends[k] if k < len(ends) else _KEY_BODY.match(text, m.end()).end(), "private key"))
    return out


def _hidden_v010(text: str) -> list[tuple[int, int, str]]:
    """Where main's redact() would leave text out, as spans of `text`.

    main ran its patterns one after the other, each over what the one before had left. Here what a pattern hides is
    replaced by as many spaces, so the next pattern sees the text at the same places. The spans carry no name: a
    name comes from this version's own patterns.
    """
    spans: list[tuple[int, int, str]] = []
    work = text
    for _, rx in _V010_SHAPES:
        work = _blank(rx, work, spans, 0, 0)
    work = _blank(_V010_AUTH, work, spans, 1, 0)
    work = _blank(_V010_USERINFO, work, spans, 1, 1)
    spans.extend((mid, end, "") for _, mid, end in _V010_KEYED.finditer(work) if "<redacted" not in work[mid:end])
    return spans


def _blank(rx: re.Pattern, work: str, spans: list, group: int, keep_last: int) -> str:
    """Note each match of rx in `spans`, without the text of `group` and the last `keep_last` characters, and give
    back `work` with that part of each match turned into spaces."""
    out, last = [], 0
    for m in rx.finditer(work):
        a, b = m.end(group) if group else m.start(), m.end() - keep_last
        spans.append((a, b, ""))
        out += [work[last:a], " " * (b - a)]
        last = b
    return "".join(out) + work[last:] if out else work


def _leave_out(text: str, spans: list[tuple[int, int, str]]) -> str:
    """The text with each run of characters that a span covers replaced by <redacted> or <redacted KIND>."""
    runs: list[list] = []
    for a, b, label in sorted(s for s in spans if s[1] > s[0]):
        if runs and a < runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], b)
            runs[-1][2] = runs[-1][2] or label
        else:
            runs.append([a, b, label])
    out, last = [], 0
    for a, b, label in runs:
        out += [text[last:a], f"<redacted {label}>" if label else "<redacted>"]
        last = b
    return "".join(out) + text[last:]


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
    """One line, redacted, cut to width. Control characters are shown, never passed to the terminal.

    A cut inside a path or a URL goes back to just after its last slash or backslash. A report replaces the home
    folder by ~ after the cut, and a folder name cut in two is no longer the home folder: what is left of the user
    name would be shown.
    """
    text = visible(redact(" ".join(text.split())))
    if len(text) <= width:
        return text
    cut = text[: width - 1]
    if text[width - 1] != " ":                  # the cut falls inside a word
        word = cut[cut.rfind(" ") + 1:]
        end = max(word.rfind("/"), word.rfind("\\"))
        if end >= 0:
            cut = cut[: len(cut) - len(word) + end + 1]
    return cut + "…"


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
# The folder name ends here: at a separator, a space, a quote, other punctuation, the … that marks a cut, a full stop
# that ends a sentence, or the end of the text. /home/dev.bak is another folder; "saved to /home/dev." is not.
_NAME_END = r"(?=$|[\\/\s\"'`<>|,;:)\]}*?&…]|\.(?![\w-]))"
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

    def __init__(self, home: Path | str, also: tuple[str, ...] | list[str] = ()):
        """`also` are other spellings of home: where the logs lay when they were copied from another machine."""
        self.home = str(home)
        self._patterns = [rx for rx in (_home_pattern(h) for h in (self.home, *also) if h) if rx]

    def __call__(self, p: Path | str) -> str:
        """One path. Under home it is shown the same way on every system: ~/code/shop."""
        s = visible(redact(str(p)))       # a folder can be named after a token as well as anything else
        for rx in self._patterns:
            m = rx.match(s)
            if m:
                return "~" + s[m.end():].replace("\\", "/")
        return s

    def text(self, s: str) -> str:
        """Free text, such as a command. Only the home folder is replaced. The rest is left as it was typed.

        The text is expected to have been through clip() or visible() already.
        """
        for rx in self._patterns:
            s = rx.sub("~", s)
        return s
