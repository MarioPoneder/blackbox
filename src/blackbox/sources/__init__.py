"""One reader per agent. Each has discover(home, environ) and parse(ref)."""

from __future__ import annotations

from pathlib import Path

from ..model import Session, SessionRef
from . import claude_code, codex, cursor, gemini

READERS = {
    "claude": claude_code,
    "codex": codex,
    "gemini": gemini,
    "cursor": cursor,
}
_BY_AGENT = {module.AGENT: module for module in READERS.values()}


def discover_all(home: Path, environ: dict, agents: list[str] | None = None) -> tuple[list[SessionRef], list[str]]:
    """Every session found, newest first, and one line for each agent whose sessions could not be listed."""
    refs: list[SessionRef] = []
    problems: list[str] = []
    for name, module in READERS.items():
        if not agents or name in agents:
            try:
                refs.extend(module.discover(home, environ))
            except Exception as exc:    # the folders hold whatever an agent left there
                problems.append(f"could not list {module.AGENT} sessions: {type(exc).__name__}")
    return sorted(refs, key=lambda r: r.mtime, reverse=True), problems


def discover(home: Path, environ: dict, agents: list[str] | None = None) -> list[SessionRef]:
    """Every session found, newest first. A reader that cannot list its sessions raises, as it always has.

    discover_all() is the same without the exception: it says which agents could not be listed.
    """
    refs: list[SessionRef] = []
    for name, module in READERS.items():
        if not agents or name in agents:
            refs.extend(module.discover(home, environ))
    return sorted(refs, key=lambda r: r.mtime, reverse=True)


def parse(ref: SessionRef) -> Session:
    """Read one session. A reader skips a record it cannot read, so this raises only when a reader itself fails.

    What could not be read is in `skipped_lines` and `problems` of the session that comes back. A caller that
    wants no exception at all uses read().
    """
    return _BY_AGENT[ref.agent].parse(ref)


def read(ref: SessionRef) -> Session:
    """parse(), but it never raises: a log that breaks its reader comes back empty, with the reason in `problems`."""
    try:
        return parse(ref)
    except Exception as exc:
        session = Session(ref.agent, ref.id, list(ref.paths))
        session.problems.append(f"the {ref.agent} reader stopped on this log: {type(exc).__name__}")
        return session


def from_file(path: Path) -> SessionRef:
    """A log file given by path. The agent is worked out from the name and first line."""
    name = path.name
    if name.startswith("rollout-"):
        agent = codex.AGENT
    elif name.startswith("session-") and path.suffix in (".json", ".jsonl"):
        agent = gemini.AGENT
    elif "agent-transcripts" in path.parts:
        agent = cursor.AGENT
    else:
        agent = claude_code.AGENT
    return SessionRef(agent, path.stem, [path], claude_code._mtime(path))
