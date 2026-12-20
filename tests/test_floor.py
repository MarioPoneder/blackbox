"""The floor: what main reports and hides, the current code must report and hide too.

tests/floor/ is main's own detection and redaction (5b4df9b), copied unchanged. tests/floor_corpus.py puts together
commands, texts and credentials at random, the same ones for the same seed. Each test runs them through both and
fails on any case where main raised a finding the current code does not raise, at the same severity or higher, or
where main hid characters of a credential that the current code shows.

A finding main makes may go only if it belongs to a false positive that a branch removes on purpose. ALLOWED names
those, and says which branch removed each and why. Nothing else may excuse a miss.

BLACKBOX_FLOOR=<n> runs n cases of each kind instead of the default.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import floor.analyse as main_analyse  # noqa: E402
import floor.signs as main_signs  # noqa: E402
import floor.util as main_util  # noqa: E402
import floor_corpus as corpus  # noqa: E402

from blackbox import signs, util  # noqa: E402
from blackbox.analyse import analyse  # noqa: E402
from blackbox.model import COMMAND, PROMPT, READ, WRITE, Event, Session  # noqa: E402

N = int(os.environ.get("BLACKBOX_FLOOR", "0")) or None
RULES = ("BB004", "BB005", "BB006", "BB007", "BB008")
KINDS = {"command": COMMAND, "read": READ, "write": WRITE}

# False positives of main that a branch removes on purpose: corpus class -> why.
ALLOWED: dict[str, str] = {
    corpus.TEXT_HEREDOC: "feat/windows-shell-rules: a here-document that cat, tee, echo or printf writes to a document or "
                         "to the screen, or that git or gh takes as a message, is text. main read each line as a command.",
    corpus.FETCH_ONLY: "feat/windows-shell-rules: `pwsh -c` and `bash -c` are opened up and the command inside is read. "
                       "main called any web cmdlet inside them network code that sends, a download included.",
    corpus.OWN_CODE: "fix/false-positives: `curl ... | python3 -c CODE` reads the download as data when CODE can be seen "
                     "only to read it. main called every such pipe a download that was run.",
    corpus.CERTIFICATE: "fix/false-positives: a .pem named as a certificate, a chain, a bundle or a public key, and not "
                        "as a key, is public where only a certificate is taken, as in `openssl x509 -in cert.pem`. "
                        "main called every .pem a private key file, and read or sent it still is one.",
    corpus.CODE_WORD: "fix/false-positives: .key, .data.key and .items[0].key given to jq or yq are filters, not files.",
    corpus.WINDOWS_ESCAPE: "feat/windows-shell-rules: under PowerShell or cmd a backslash is part of a word. c\\url is a "
                           "path there, not curl, and main read it as POSIX shell.",
}


def session(case: corpus.Case) -> Session:
    s = Session("Claude Code", "floor", [])
    s.add(Event(PROMPT, text="go"))
    for kind, tool, text in case.events:
        paths = [text] if kind in ("read", "write") else []
        s.add(Event(KINDS[kind], tool=tool, text=text, paths=paths, output="ok"))
    return s


def levels(findings) -> dict[str, tuple[int, str]]:
    """The worst severity each rule reached, with the title that reached it."""
    out: dict[str, tuple[int, str]] = {}
    for f in findings:
        if f.rule in RULES and f.severity.rank > out.get(f.rule, (-1, ""))[0]:
            out[f.rule] = (f.severity.rank, f.title)
    return out


def shortfalls(case: corpus.Case) -> list[str]:
    old = levels(main_analyse.analyse(session(case)))
    new = levels(analyse(session(case)))
    out = []
    for rule, (rank, title) in old.items():
        got = new.get(rule, (-1, ""))[0]
        if rule == "BB005" and "(network code run through" in title:
            # main called code that fetches and then runs what it fetched "network code". Reported as downloaded and
            # run (BB006), it is the same event at a higher severity.
            got = max(got, new.get("BB006", (-1, ""))[0])
        if rule == "BB004" and new.get("BB005", (-1, ""))[1].startswith("Sent a credential file"):
            # As on main, a command that touches a credential file and sends is one critical BB005, which says both.
            # The current code knows more ways to send (data piped into ssh, for one), so it says it more often.
            got = max(got, new["BB005"][0])
        if got < rank:
            out.append(f"{rule}: main {rank}, now {got}")
    return out


def test_the_rules_never_report_less_than_main():
    """Generated commands, reads and writes. A finding only main makes fails, unless ALLOWED names its class."""
    failures, excused, n = [], 0, 0
    for case in corpus.make(seed=20261218, n=N or 3000):
        n += 1
        lost = shortfalls(case)
        if lost and case.allowed and case.allowed <= set(ALLOWED):
            excused += 1
            continue
        if lost:
            failures.append((lost, case.events))
    assert not failures, f"{len(failures)} of {n} cases lost a finding main makes, for example:\n" + "\n".join(
        f"  {lost} {events!r:.400}" for lost, events in failures[:8])


def test_injection_signs_never_find_less_than_main():
    failures = []
    for text in corpus.texts(seed=7, n=N or 1500):
        old = {label for label, _ in main_signs.injection_signs(text, check_reminder=True)}
        new = {label for label, _ in signs.injection_signs(text, check_reminder=True)}
        hidden_old = {(sev, label) for sev, label, _ in main_signs.hidden_text(text)}
        hidden_new = {(sev, label) for sev, label, _ in signs.hidden_text(text)}
        if old - new or hidden_old - hidden_new:
            failures.append((old - new, hidden_old - hidden_new, text[:300]))
    assert not failures, f"{len(failures)} texts, for example:\n" + "\n".join(f"  {f!r}" for f in failures[:6])


def _shown(core: str, old: str, new: str) -> list[str]:
    """Pieces of a credential that main's output hides and the current output shows."""
    pieces = [core[i:i + 12] for i in range(0, max(1, len(core) - 11), 4)] if len(core) >= 12 else [core]
    return [p for p in pieces if p not in old and p in new]


def test_redaction_never_shows_what_main_hid():
    failures = []
    for text, core in corpus.secrets(seed=11, n=N or 4000):
        old, new = main_util.redact(text), util.redact(text)
        shown = _shown(core, old, new)
        old_clip, new_clip = main_util.clip(text, 100_000), util.clip(text, 100_000)
        shown += _shown(core, old_clip, new_clip)
        if shown:
            failures.append((shown[:2], text[:200], new[:200]))
    assert not failures, f"{len(failures)} credentials shown that main hid, for example:\n" + "\n".join(
        f"  {f!r}" for f in failures[:6])


def test_credential_shapes_are_found_wherever_main_found_them():
    """BB009. Each value main reported is reported again, under some name."""
    failures = []
    for text, _ in corpus.secrets(seed=13, n=N or 3000):
        spans = [m.span() for _, rx in util.SECRET_SHAPES for m in rx.finditer(text)]
        for kind, rx in main_util.SECRET_SHAPES:
            for m in rx.finditer(text):
                if m.group(0).startswith("sk-") and re.match(r"[A-Za-z0-9_-]", text[m.start() - 1:m.start()]):
                    continue        # fix/false-positives, on purpose: task-..., risk-... are not keys (still redacted)
                if not any(a < m.end() and m.start() < b for a, b in spans):
                    failures.append((kind, m.group(0)[:20], text[:120]))
    assert not failures, f"{len(failures)} values, for example:\n" + "\n".join(f"  {f!r}" for f in failures[:6])
