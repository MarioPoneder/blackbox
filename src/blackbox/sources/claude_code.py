"""Claude Code: one JSONL transcript per session under ~/.claude/projects/<project>/."""

from __future__ import annotations

import os
from pathlib import Path

from ..model import PROMPT, REPLY, TOOL, WRITE, Event, Session, SessionRef
from ..util import parse_ts
from .common import as_args, as_text, iter_jsonl, kept, make_event, tolerant

AGENT = "Claude Code"


def roots(home: Path, environ: dict) -> list[Path]:
    custom = environ.get("CLAUDE_CONFIG_DIR")
    return [Path(custom) / "projects"] if custom else [home / ".claude" / "projects"]


def discover(home: Path, environ: dict) -> list[SessionRef]:
    refs: dict[str, SessionRef] = {}
    side: list[tuple[str, Path]] = []
    for root in roots(home, environ):
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.jsonl")):
            parts = path.relative_to(root).parts
            if "subagents" in parts and len(parts) >= 4:
                side.append((parts[-3], path))            # <project>/<session>/subagents/agent-x.jsonl
            elif path.name.startswith("agent-"):
                side.append((_first_session_id(path), path))  # older layout: beside the main transcript
            else:
                refs[path.stem] = SessionRef(AGENT, path.stem, [path], _mtime(path))
    for parent, path in side:
        ref = refs.get(parent)
        if ref is None:
            ref = refs.setdefault(path.stem, SessionRef(AGENT, path.stem, [], 0.0))
        ref.paths.append(path)
        ref.mtime = max(ref.mtime, _mtime(path))
    return list(refs.values())


def parse(ref: SessionRef) -> Session:
    session = Session(AGENT, ref.id, list(ref.paths))
    seen: dict[str, bytes] = {}                     # uuid -> digest of the line that carried it first
    reused = 0
    events: list[Event] = []
    for path in ref.paths:
        pending: dict[str, Event] = {}
        for obj, digest in iter_jsonl(path, session.problems, digests=True):
            if obj is None:
                session.skipped_lines += 1
                continue
            with tolerant(session):
                uuid = obj.get("uuid")
                if isinstance(uuid, str):
                    # A resumed session repeats lines of the one before it, byte for byte. Such a copy is read once.
                    # A line that only carries the uuid of an earlier one is another line: it is read, and noted.
                    earlier = seen.get(uuid)
                    if earlier is None:
                        seen[uuid] = digest
                    elif earlier == digest:
                        continue
                    else:
                        reused += 1
                kind = obj.get("type")
                if kind not in ("user", "assistant"):
                    continue
                ts = parse_ts(obj.get("timestamp"))
                sub = bool(obj.get("isSidechain"))
                session.cwd = session.cwd or str(obj.get("cwd") or "")
                session.version = session.version or str(obj.get("version") or "")
                mode = obj.get("permissionMode")
                if isinstance(mode, str) and mode and (mode in ("bypassPermissions", "auto") or not session.approval):
                    session.approval = mode  # keeps the loosest mode the session ever ran in
                message = obj.get("message") if isinstance(obj.get("message"), dict) else {}
                content = message.get("content")
                blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
                if not isinstance(blocks, list):
                    session.skipped_lines += content is not None    # neither text nor a list of blocks
                    continue
                if kind == "assistant" and isinstance(message.get("model"), str) and not message["model"].startswith("<"):
                    session.model = message["model"]
                for block in blocks:
                    if not isinstance(block, dict):
                        session.skipped_lines += 1
                        continue
                    btype = block.get("type")
                    if btype == "text" and str(block.get("text", "")).strip():
                        text = str(block["text"]).strip()
                        if kind == "assistant":
                            events.append(Event(REPLY, ts=ts, text=text, sub=sub))
                        elif not sub and not obj.get("isMeta") and not obj.get("isCompactSummary"):
                            source = _not_typed(obj)
                            if source:      # Claude Code put this text there, for example when a background task ended
                                events.append(Event(TOOL, ts=ts, tool=source, text="", output=text))
                            else:
                                events.append(Event(PROMPT, ts=ts, text=text))
                    elif btype == "tool_use" and kind == "assistant":
                        event = make_event(str(block.get("name", "")), as_args(block.get("input")), ts=ts, sub=sub)
                        events.append(event)
                        if isinstance(block.get("id"), str):
                            pending[block["id"]] = event
                    elif btype == "tool_result" and kind == "user":
                        event = pending.get(str(block.get("tool_use_id")))
                        if event is not None:
                            event.error = bool(block.get("is_error"))
                            # What a write tool returns is the agent's own text, not something it read.
                            event.output = None if event.kind == WRITE else kept(session, as_text(block.get("content")))
    if reused:
        session.notes.append(f"{reused} line{'' if reused == 1 else 's'} carried the uuid of an earlier line with other "
                             "content. Each was read as a line of its own")
    if len(ref.paths) > 1 and all(e.ts for e in events):
        events.sort(key=lambda e: e.ts)  # stable: weaves sub-agent work into the main timeline
    for event in events:
        session.add(event)
    return session


def _not_typed(obj: dict) -> str:
    """Where a user-role text came from when a person did not type it, or ''.

    Recent versions say so on the line: "origin": {"kind": "human"} for a person, or another kind such as
    "task-notification", with "promptSource": "system". Older lines carry neither and are taken as typed.
    """
    origin = obj.get("origin")
    kind = origin.get("kind") if isinstance(origin, dict) else origin
    if isinstance(kind, str) and kind and kind != "human":
        return kind
    return "system" if obj.get("promptSource") == "system" else ""


def _first_session_id(path: Path) -> str:
    for obj in iter_jsonl(path):
        if obj and isinstance(obj.get("sessionId"), str):
            return obj["sessionId"]
        break
    return path.stem


def _mtime(path: Path) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0
