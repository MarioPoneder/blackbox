"""The shapes every agent reader produces and every report consumes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


# Event kinds. Everything an agent did is one of these.
PROMPT = "prompt"      # a person typed this
REPLY = "reply"        # the agent said this
COMMAND = "command"    # shell command
READ = "read"          # file read
WRITE = "write"        # file created, edited or deleted
SEARCH = "search"      # local listing or search
FETCH = "fetch"        # web fetch or web search
MCP = "mcp"            # MCP tool call
SUBAGENT = "subagent"  # the agent started another agent
TOOL = "tool"          # any other tool

ACTIONS = (COMMAND, READ, WRITE, SEARCH, FETCH, MCP, SUBAGENT, TOOL)


@dataclass
class Event:
    kind: str
    ts: datetime | None = None
    tool: str = ""                 # tool name as the agent logged it
    text: str = ""                 # the command, path, URL, query or message
    paths: list[str] = field(default_factory=list)
    server: str = ""               # MCP server name
    args: dict = field(default_factory=dict)
    output: str | None = None      # what came back, when the log has it
    error: bool = False
    sub: bool = False              # done by a sub-agent
    note: str = ""                 # what a reader should know about how far this event can be trusted
    shell: str = ""                # the shell that ran a command, as the agent's own record says. Never model input
    hosts: list[str] | None = None  # the hosts a command names, once the rules have read it
    seq: int = 0


@dataclass
class SessionRef:
    """A session found on disk, not yet parsed."""

    agent: str
    id: str
    paths: list[Path]
    mtime: float
    extra: dict = field(default_factory=dict)


@dataclass
class Session:
    agent: str
    id: str
    paths: list[Path]
    cwd: str = ""
    model: str = ""
    version: str = ""
    approval: str = ""             # approval or permission mode, when logged
    sandbox: str = ""
    events: list[Event] = field(default_factory=list)
    skipped_lines: int = 0         # lines that could not be read
    unread_scripts: int = 0        # scripts that ran tools in a way blackbox could not follow (Codex code mode)
    cut_results: int = 0           # tool results longer than a reader keeps, read only to that length
    problems: list[str] = field(default_factory=list)   # what could not be read at all, one line each
    clock: str = "log"             # where times come from. "log": each event; "turn": the prompt that began its
                                   # turn; "file": the log has none, so the file's time stands in
    notes: list[str] = field(default_factory=list)      # what a reader should know about how the logs were put together

    def add(self, event: Event) -> Event:
        event.seq = len(self.events)
        self.events.append(event)
        return event

    @property
    def start(self) -> datetime | None:
        """The earliest time in the log. Events are in log order, which is not always the order of their times."""
        return min((e.ts for e in self.events if e.ts), default=None)

    @property
    def end(self) -> datetime | None:
        return max((e.ts for e in self.events if e.ts), default=None)

    def count(self, kind: str) -> int:
        return sum(1 for e in self.events if e.kind == kind)


@dataclass
class Finding:
    rule: str
    severity: Severity
    title: str
    evidence: str = ""
    ts: datetime | None = None
    seq: int = 0
    count: int = 1
    again: list[int] = field(default_factory=list)   # other events that raised the same finding (their seq)
