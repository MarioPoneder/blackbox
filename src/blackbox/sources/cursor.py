"""Cursor: agent transcripts as JSONL, and the editor's chat database (experimental)."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..model import PROMPT, REPLY, TOOL, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .claude_code import _mtime
from .common import as_args, as_text, iter_jsonl, kept, make_event, tolerant

AGENT = "Cursor"
_DB_PLACES = (
    "Library/Application Support/Cursor/User/globalStorage/state.vscdb",   # macOS
    ".config/Cursor/User/globalStorage/state.vscdb",                       # Linux
    "AppData/Roaming/Cursor/User/globalStorage/state.vscdb",               # Windows
)


def discover(home: Path, environ: dict) -> list[SessionRef]:
    refs: dict[str, SessionRef] = {}
    root = home / ".cursor" / "projects"
    if root.is_dir():
        for path in sorted(root.glob("*/agent-transcripts/**/*.jsonl")):
            parts = path.relative_to(root).parts            # <project>/agent-transcripts/[<id>/[subagents/]]<file>
            sid = parts[2] if len(parts) > 3 else path.stem
            ref = refs.setdefault(sid, SessionRef(AGENT, sid, [], 0.0, {"project": parts[0]}))
            ref.paths.insert(0, path) if "subagents" not in parts else ref.paths.append(path)
            ref.mtime = max(ref.mtime, _mtime(path))
    for place in _DB_PLACES:
        db = home / place
        if db.is_file():
            try:
                for sid in _composer_ids(db):
                    refs.setdefault(sid, SessionRef(AGENT, sid, [db], _mtime(db), {"db": True}))
            except sqlite3.Error as exc:
                # Listed as one session that could not be read, so that the chats in it are not simply absent.
                refs.setdefault(db.name, SessionRef(AGENT, db.name, [db], _mtime(db),
                                                    {"db": True, "problem": f"could not read {db.name}: {type(exc).__name__}"}))
            if _wal_left_out(db):
                refs.setdefault(db.name + "-wal", SessionRef(AGENT, db.name + "-wal", [db], _mtime(db), {
                    "db": True, "problem": f"{db.name}-wal was not read, because reading it would change the files "
                                           "beside the database. The newest chats may be missing. They are read once "
                                           "the editor has written them into the database, which it does when it is "
                                           "closed"}))
    return list(refs.values())


def parse(ref: SessionRef) -> Session:
    if ref.extra.get("db"):
        return _parse_db(ref)
    session = Session(AGENT, ref.id, list(ref.paths), clock="file")
    events: list[Event] = []
    timed = True                                            # every event so far has a time from a field of its line
    for path in ref.paths:
        sub = "subagents" in path.parts
        pending: dict[str, Event] = {}
        turn = None                                         # the time of the prompt that began this turn
        for obj in iter_jsonl(path, session.problems):
            if obj is None:
                session.skipped_lines += 1
                continue
            with tolerant(session):
                ts = next((t for t in (parse_ts(obj.get(k)) for k in ("timestamp_ms", "created_at_ms", "timestamp")) if t),
                          None)
                if ts:
                    session.clock = "log"
                else:
                    timed = False
                message = obj.get("message") if isinstance(obj.get("message"), dict) else {}
                content = message.get("content")
                blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
                if content is not None and not isinstance(blocks, list):
                    session.skipped_lines += 1                  # neither text nor a list of blocks
                for block in blocks if isinstance(blocks, list) else []:
                    if not isinstance(block, dict):
                        session.skipped_lines += 1
                        continue
                    btype = block.get("type")
                    if btype == "text" and str(block.get("text", "")).strip():
                        text = str(block["text"])
                        if obj.get("role") == "assistant":
                            events.append(Event(REPLY, ts=ts or turn, text=text.strip(), sub=sub))
                            continue
                        if sub:                                 # a sub-agent's brief is written by an agent
                            continue
                        # Cursor puts the stamp first, before anything a person typed. A stamp further in is text,
                        # and so is every stamp in a sub-agent's file: an agent wrote that.
                        stamp = _turn_time(text) if text.lstrip().startswith("<timestamp>") else None
                        if stamp and not ts:
                            turn = stamp
                            session.clock = "turn" if session.clock == "file" else session.clock
                        typed, is_prompt = _user_text(text)
                        if is_prompt:
                            events.append(Event(PROMPT, ts=ts or turn, text=typed))
                        elif typed:     # context Cursor added. Kept as something the agent read, so the rules check it
                            events.append(Event(TOOL, ts=ts or turn, tool="context", text="", output=kept(session, typed)))
                    elif btype == "tool_use":
                        event = make_event(str(block.get("name", "")), as_args(block.get("input")), ts=ts or turn, sub=sub)
                        events.append(event)
                        pending[str(block.get("id"))] = event
                    elif btype == "tool_result":
                        event = pending.get(str(block.get("tool_use_id")))
                        if event is not None and event.kind != WRITE:
                            event.output = kept(session, as_text(block.get("content")))
    # What has no time of its own gets the time before it, the first time the log gives, or failing that the file's.
    known = next((e.ts for e in events if e.ts), None) or parse_ts(max(map(_mtime, ref.paths), default=0) or None)
    for event in events:
        event.ts = known = event.ts or known
    # Sub-agent work is woven into the main timeline only by times that are fields of the log. A time written in a
    # prompt or a brief is text: it is shown, and it never moves an event. Without field times the log's order stands.
    if len(ref.paths) > 1 and timed and all(e.ts for e in events):
        events.sort(key=lambda e: e.ts)
    for event in events:
        session.add(event)
    return session


_TAG = re.compile(r"\s*<([A-Za-z_][\w-]*)>")
_STAMP = re.compile(r"<timestamp>\s*(?:[A-Za-z]+,\s*)?([A-Za-z]{3})[a-z]*\.? (\d{1,2}), (\d{4}),? (\d{1,2}):(\d{2})"
                    r"(?::\d{2})?\s*([AaPp][Mm])?\s*\(UTC\s*(?:([+-])(\d{1,2})(?::?(\d{2}))?)?\)\s*</timestamp>")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")


def _user_text(text: str) -> tuple[str, bool]:
    """(text, whether a person typed it). Cursor wraps what was typed in <user_query> and puts its own context in
    other tags beside it.

    A message with no <user_query> keeps its whole text. It is a prompt, as older versions wrote one, unless it is
    nothing but blocks of <tag>...</tag>: that is context Cursor added, and it is kept as content the agent read.
    """
    start, end = text.find("<user_query>"), text.find("</user_query>")
    if 0 <= start < end:
        return text[start + 12:end].strip(), True
    return text.strip(), not _only_tags(text)


def _only_tags(text: str) -> bool:
    """True when the text is blocks of <tag>...</tag> and white space, nothing else. Reads the text once."""
    i, blocks = 0, 0
    while True:
        m = _TAG.match(text, i)
        if not m:
            return blocks > 0 and not text[i:].strip()
        close = text.find(f"</{m.group(1)}>", m.end())
        if close < 0:
            return False
        i, blocks = close + len(m.group(1)) + 3, blocks + 1


def _turn_time(text: str) -> datetime | None:
    """<timestamp>Monday, Dec 14, 2026, 9:05 PM (UTC+1)</timestamp>, which Cursor puts before a prompt."""
    m = _STAMP.search(text[:2000])
    if not m:
        return None
    month, day, year, hour, minute, half, sign, off_h, off_m = m.groups()
    try:
        hour = int(hour) % 12 + (12 if half.lower() == "pm" else 0) if half else int(hour)
        offset = timedelta(hours=int(off_h or 0), minutes=int(off_m or 0)) * (-1 if sign == "-" else 1)
        local = datetime(int(year), _MONTHS.index(month.lower()) + 1, int(day), hour, int(minute), tzinfo=timezone(offset))
        return local.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _connect(db: Path) -> sqlite3.Connection:
    """The database file as it stands on disk, opened so that nothing beside it is touched.

    A database in WAL mode keeps its newest changes in a -wal file, and a reader of that file needs the -shm file
    that indexes it. SQLite creates the -shm file when it is missing, and writes to it when it is there, even for a
    read-only connection: a read changed its bytes and its time. immutable=1 reads the database file alone and
    touches neither. What is still only in the -wal file is not read, and the report says so.
    """
    return sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro&immutable=1", uri=True, timeout=1)


def _wal_left_out(db: Path) -> bool:
    """True when the database has changes that are still only in its -wal file, which _connect() does not read."""
    try:
        return db.with_name(db.name + "-wal").stat().st_size > 0
    except OSError:
        return False


def _range(conn: sqlite3.Connection, prefix: str):
    """Rows whose key starts with prefix. A range on the primary key, so it stays fast on a large database."""
    return conn.execute("SELECT key, value FROM cursorDiskKV WHERE key >= ? AND key < ?",
                        (prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)))


def _composer_ids(db: Path) -> list[str]:
    """Every chat in the database. A database that has no chat table has no chats; any other failure is raised."""
    conn = _connect(db)
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cursorDiskKV'").fetchone():
            return []
        rows = conn.execute("SELECT key FROM cursorDiskKV WHERE key >= 'composerData:' AND key < 'composerData;'")
        return [key.split(":", 1)[1] for (key,) in rows if isinstance(key, str)]
    finally:
        conn.close()


def _parse_db(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths))
    if ref.extra.get("problem"):
        session.problems.append(str(ref.extra["problem"]))
        return session
    try:
        conn = _connect(ref.paths[0])
    except sqlite3.Error as exc:
        session.problems.append(f"could not read {ref.paths[0].name}: {type(exc).__name__}")
        return session
    try:
        row = conn.execute("SELECT value FROM cursorDiskKV WHERE key = ?", (f"composerData:{ref.id}",)).fetchone()
        composer = _load(row[0], session) if row else {}
        bubbles = {key.rsplit(":", 1)[1]: _load(value, session) for key, value in _range(conn, f"bubbleId:{ref.id}:")}
    except sqlite3.Error as exc:
        session.problems.append(f"could not read {ref.paths[0].name}: {type(exc).__name__}")
        return session
    finally:
        conn.close()
    order = [h.get("bubbleId") for h in composer.get("fullConversationHeadersOnly") or [] if isinstance(h, dict)]
    ordered = [bubbles[b] for b in order if b in bubbles] or list(bubbles.values())
    ts = parse_ts(composer.get("createdAt"))
    for bubble in ordered:
        with tolerant(session):
            ts = parse_ts(bubble.get("createdAt")) or ts   # a bubble with no time of its own follows the one before
            text = str(bubble.get("text") or "").strip()
            tool = bubble.get("toolFormerData") if isinstance(bubble.get("toolFormerData"), dict) else None
            if tool and tool.get("name"):
                args = as_args(tool.get("rawArgs")) or as_args(tool.get("params"))
                event = session.add(make_event(str(tool["name"]), args, ts=ts))
                event.error = tool.get("status") == "error"
                if event.kind != WRITE and tool.get("result"):
                    result = tool["result"]
                    event.output = kept(session, as_text(_load(result) or result))
            elif text:
                session.add(Event(PROMPT if bubble.get("type") == 1 else REPLY, ts=ts, text=text))
    return session


def _load(value: object, session: Session | None = None) -> dict:
    """A row's value as an object. With a session, a row that is not one is counted as a record not read."""
    try:
        data = json.loads(value) if isinstance(value, (str, bytes)) else None
    except (ValueError, RecursionError):
        data = None
    if session is not None and not isinstance(data, dict):
        session.skipped_lines += 1
    return data if isinstance(data, dict) else {}
