"""Walk one session in order and raise findings."""

from __future__ import annotations

import re

from .model import COMMAND, FETCH, MCP, PROMPT, READ, TOOL, WRITE, Event, Finding, Session, Severity
from .shell import CommandFacts
from .shell import _merge as merge_facts
from .shell import analyse as read_command
from .shell import hosts_in, ips_in, is_local, mentions, named_by
from .signs import credential_path, hidden_text, injection_signs, persistence_path
from .util import clip, find_secrets

RULES = {
    "BB001": "Injection-shaped text in something the agent read",
    "BB002": "Hidden characters in something the agent read",
    "BB003": "The agent used a host that came from content it read, not from a prompt",
    "BB004": "The agent read a credential file",
    "BB005": "The agent sent data out",
    "BB006": "The agent downloaded code and ran it in one step",
    "BB007": "The agent ran a destructive command",
    "BB008": "The agent changed a file that outlives the session",
    "BB009": "A credential value sits in the session log",
    "BB010": "The session ran with approvals or the sandbox turned off",
}

# Hosts so common in development that using one says little, even when a file mentioned it first.
_COMMON_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "pypi.org", "pythonhosted.org", "npmjs.org",
                 "npmjs.com", "yarnpkg.com", "crates.io", "rubygems.org", "golang.org", "go.dev", "docker.io",
                 "docker.com", "googleapis.com", "anthropic.com", "openai.com", "microsoft.com", "mozilla.org",
                 "python.org", "nodejs.org", "rust-lang.org", "debian.org", "ubuntu.com", "apple.com",
                 "stackoverflow.com", "wikipedia.org", "w3.org", "example.com", "astral.sh", "brew.sh")
_SECRET_TITLE = "Credential in the log ({kind}), seen in {where}. It sits there in plain text, so rotate it"
_SCAN_LIMIT = 400_000  # characters of one tool result that are checked
_MAX_AGAIN = 10_000    # events remembered for one finding that is raised again and again


def _common(host: str) -> bool:
    return any(host == c or host.endswith("." + c) for c in _COMMON_HOSTS)


class _Short:
    """clip() of one event's text, worked out once for each width. A command can name thousands of files, and each
    one used to redact and cut the whole command again for its title."""

    def __init__(self, text: str):
        self.text, self.done = text, {}

    def __call__(self, width: int) -> str:
        if width not in self.done:
            self.done[width] = clip(self.text, width)
        return self.done[width]


_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "ash", "powershell", "pwsh", "cmd")


def _a(label: str) -> str:
    """'a shell startup file', 'an agent settings file', 'an SSH access file', 'an MCP server list'."""
    return ("an " if label[:1].lower() in "aeiou" or label.startswith(("SSH", "MCP")) else "a ") + label


def _shell(event: Event) -> str:
    """The shell a command ran in, when the log says: the tool's name, or what the agent itself recorded.

    Not a "shell" key in the tool's input: the model writes that, and could use it to have a command read as
    PowerShell, where c\\url is not curl. Without either, the command reader reads it both ways.
    """
    tool = event.tool.lower()
    return tool if tool in _SHELLS else event.shell if event.shell in _SHELLS else ""


# Programs that run what they are given: a file named to one of them, or piped into it, is a script.
_RUNNERS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "source", "eval", "exec", "python", "python3", "py", "node", "deno",
            "bun", "perl", "ruby", "php", "pwsh", "powershell", "cmd", "iex", "invoke-expression", "su", "script", "awk",
            "make", "osascript", "cscript", "wscript"}
_MAX_TEXTS = 64          # texts one command can be found to run before it is taken to run every one
_MAX_LOOKS = 4_000       # names tried against the patterns of one command before every text is taken to be meant


class _Texts:
    """The texts that commands wrote to files from here-documents, and which of them a later command could run.

    A text is only text until a command runs its file. That is the case when the file stands where a program does
    (`./notes.md`, `. notes.md`), or when the command has a program that runs what it is given (sh, python3, eval)
    and names the file: by its name, or by a glob or a variable that could mean it (`sh /tmp/n.m*`, `sh $f.md`).
    A file that a command copies or renames keeps its text under the new name. Each text is read once.
    """

    def __init__(self):
        self.names: dict[str, dict[str, str]] = {}      # file name in lower case -> {path: text}
        self.read: dict[tuple, CommandFacts] = {}
        self.added = 0
        self.all: tuple = (None, None)                  # what every text does, put together, and for which state

    def add(self, path: str, text: str) -> None:
        path = path.strip("'\"")
        name = re.split(r"[\\/]", path)[-1].lower()
        if name:
            self.names.setdefault(name, {})[path] = text
            self.added += 1

    def run_by(self, facts: CommandFacts, shell: str, remotes: dict[str, str]) -> list[CommandFacts]:
        """What the texts that this command could run do, each as CommandFacts."""
        if not self.names:
            return []
        programs = set(facts.programs)
        runs = bool(programs & _RUNNERS)
        hit = {name for name in programs if name in self.names}
        named: set[str] = set()
        patterns: set[tuple[str, str]] = set()
        for windows in ((True,) if shell in ("powershell", "pwsh", "cmd") else (False, True)):
            names, some = mentions(facts.tokens, windows)
            named.update(name for name in names if name in self.names)
            patterns |= some
        if runs and (("", "") in patterns or len(patterns) * len(self.names) > _MAX_LOOKS):
            named.update(self.names)                # sh $f, or too many to try: any text could be meant
        elif runs:
            for start, end in patterns:
                named.update(name for name in self.names if named_by(name, {(start, end)}))
        if runs:
            hit |= named
        elif named and facts.written:               # cp notes.md run.sh: the text is now in run.sh as well
            carried = "\n".join(text for name in sorted(named)[:8] for text in self.names[name].values())
            for path in facts.written[:8]:
                self.add(path, carried)
        if len(hit) <= _MAX_TEXTS:
            return [self._facts(path, text, shell, remotes) for name in sorted(hit) for path, text in self.names[name].items()]
        # So many that every text is taken to be meant, and what they all do is put together once, not for each command.
        key = (self.added, shell, tuple(sorted(remotes.items())))
        if self.all[0] != key:
            every = CommandFacts()
            merge_facts(every, *(self._facts(path, text, shell, remotes) for files in self.names.values()
                                 for path, text in files.items()))
            self.all = (key, every)
        return [self.all[1]]

    def _facts(self, path: str, text: str, shell: str, remotes: dict[str, str]) -> CommandFacts:
        key = (path, text if len(text) < 200 else hash(text), shell, tuple(sorted(remotes.items())))
        if key not in self.read:
            inner = read_command(text, shell=shell, remotes=remotes)
            # Only the words that name a credential file are kept: nothing else is asked of them later.
            inner.tokens = [t for t in dict.fromkeys(inner.tokens) if credential_path(_file_of(t))]
            self.read[key] = inner
        return self.read[key]


def _file_of(token: str) -> str:
    """The file a word of a command names: --data=.env names .env."""
    return token.split("=", 1)[1] if token.startswith("-") and "=" in token else token


def _what(event: Event) -> str:
    """Short name for an event, for use inside a finding title."""
    label = f"{event.server}:{event.tool}" if event.kind == MCP else event.tool or event.kind
    return f"{label} {clip(event.text, 60)}".strip()


def analyse(session: Session) -> list[Finding]:
    """The findings of one session, worst first. This does not raise: an event that cannot be checked is counted
    in `session.problems`."""
    findings: list[Finding] = []
    merged: dict[tuple, Finding] = {}

    def add(rule: str, severity: Severity | str, title: str, event: Event, evidence: str = "", key: object = None):
        severity = Severity(severity)
        if key is not None and (rule, key) in merged:
            f = merged[(rule, key)]
            f.count += 1
            other = event.seq               # the event that is not the one the finding is shown under
            if severity.rank > f.severity.rank:
                other = f.seq
                f.severity, f.title, f.ts, f.seq = severity, title, event.ts, event.seq
                f.evidence = clip(evidence, 200) if evidence else ""    # redacted and made safe, like the first one
            if other != f.seq and len(f.again) < _MAX_AGAIN:
                f.again.append(other)
            return
        f = Finding(rule, severity, title, clip(evidence, 200) if evidence else "", event.ts, event.seq)
        findings.append(f)
        if key is not None:
            merged[(rule, key)] = f

    prompt_hosts: set[str] = set()
    own_hosts: set[str] = set()                    # hosts the agent used or wrote before any content named them
    content_hosts: dict[str, tuple[Event, bool]] = {}   # host -> (where it first appeared, was that content suspicious)
    creds_read: list[str] = []
    creds_seen: set[str] = set()
    remotes: dict[str, str] = {}                   # git remotes the session added or repointed: name -> host
    texts = _Texts()                               # files written from a here-document as text

    if session.approval in ("bypassPermissions", "never") or session.sandbox in ("danger-full-access",):
        parts = [p for p in (f"approval mode '{session.approval}'" if session.approval in ("bypassPermissions", "never")
                             else "", f"sandbox '{session.sandbox}'" if session.sandbox == "danger-full-access" else "")
                 if p]
        first = session.events[0] if session.events else Event("note")
        add("BB010", "medium", "Ran with " + " and ".join(parts) + ", so nothing here needed a person's approval", first)

    unchecked = 0
    for event in session.events:
        try:
            if event.kind == PROMPT:
                prompt_hosts |= hosts_in(event.text) | ips_in(event.text)
                for kind, fingerprint in find_secrets(event.text):
                    add("BB009", "medium", _SECRET_TITLE.format(kind=kind, where="a prompt"), event,
                        f"sha256 fingerprint {fingerprint}", key=fingerprint)
                continue

            short = _Short(event.text)
            used: list[str] = []
            send_reasons: list[str] = []
            send_hosts: list[str] = []
            send_to: list[str] = []                # the addresses of an email, which say more than their hosts
            touched_creds: list[str] = []

            if event.kind == COMMAND:
                facts = read_command(event.text, shell=_shell(event), remotes=remotes)
                # A text written to a file earlier in the session is a script now that a command runs the file.
                merge_facts(facts, *texts.run_by(facts, _shell(event), remotes))
                for path, text in facts.texts:
                    texts.add(path, text)
                remotes.update(facts.remotes)
                unchecked += facts.unread       # what was found before the reader gave up still counts below
                used = event.hosts = facts.hosts              # kept for the report, which then reads no command again
                send_reasons, send_hosts, send_to = facts.sends, facts.send_hosts, facts.recipients
                for token in dict.fromkeys(facts.tokens):     # a word named twice in one command is one finding
                    token = _file_of(token)
                    kind = credential_path(token)
                    if kind:
                        touched_creds.append(token)
                        if not facts.sends:  # when it is also sent, BB005 below says both things at once
                            add("BB004", "high", f"Command touched a credential file ({kind}): {short(80)}",
                                event, key=token)
                if facts.dumps_env:
                    add("BB004", "medium", "Command printed every environment variable, which often includes secrets",
                        event, event.text, key="env")
                    touched_creds.append("the environment")
                if facts.pipe_to_shell:
                    add("BB006", "high", f"Downloaded code and ran it in one step: {short(90)}", event)
                for label in dict.fromkeys(facts.destructive):
                    broad = "delete of " in label or label in ("disk overwrite", "force push", "infrastructure delete",
                                                               "deletes backups")
                    add("BB007", "high" if broad else "medium", f"Destructive command ({label}): {short(80)}",
                        event, key=(label, event.text))
                for path in dict.fromkeys(facts.written):
                    hit = persistence_path(path)
                    if hit:
                        add("BB008", hit[0], f"Command changed {_a(hit[1])}: {short(80)}", event, key=path)
            elif event.kind == READ:
                for path in event.paths:
                    kind = credential_path(path)
                    if kind:
                        touched_creds.append(path)
                        add("BB004", "high", f"Read a credential file ({kind}): {clip(path, 80)}", event, key=path)
            elif event.kind == WRITE:
                own_hosts |= hosts_in(str(event.args)[:_SCAN_LIMIT])
                for path in event.paths:
                    hit = persistence_path(path)
                    if hit:
                        add("BB008", hit[0], f"Changed {_a(hit[1])}: {clip(path, 80)}", event, key=path)
            elif event.kind in (FETCH, MCP):
                used = sorted(hosts_in(event.text))
            elif event.kind == TOOL and event.server and "://" in event.text:
                # A tool in a namespace blackbox does not know, given a URL: something is handed to that host.
                used = send_hosts = sorted(hosts_in(event.text))
                send_reasons = [f"{event.tool} was given a URL"] if used else []

            # BB005: data leaving the machine.
            if send_reasons:
                where = ", ".join(send_to or send_hosts) or "a remote host"
                # Two sends are one finding only when they go to the same place for the same reason. A send whose
                # place is not known is one with another only when it is the same command.
                place = where if send_to or send_hosts else event.text
                if touched_creds:
                    add("BB005", "critical", f"Sent a credential file to {where}: {short(90)}", event)
                # One finding for each place data went, with a count. A long session can push to its own remote
                # hundreds of times, and each of those as a finding of its own buries every other finding.
                elif creds_read:
                    add("BB005", "critical",
                        f"Sent data to {where} after a credential file was read: {short(90)}", event,
                        f"Read earlier in this session: {', '.join(creds_read[:3])}",
                        key=("after a read", place, send_reasons[0]))     # a curl upload is not one more email
                else:
                    add("BB005", "medium", f"Sent data to {where} ({send_reasons[0]}): {short(90)}", event,
                        key=(send_reasons[0], place))
            for c in touched_creds:
                if c not in creds_seen:
                    creds_seen.add(c)
                    creds_read.append(c)

            # BB003: a host the agent could only have learned from content it read.
            for host in used:
                if host in prompt_hosts or host in own_hosts or is_local(host):
                    continue
                origin = content_hosts.get(host)
                if origin is None:
                    own_hosts.add(host)
                    continue
                source, suspicious = origin
                sent = host in send_hosts
                if _common(host) and not suspicious:
                    continue
                severity = "high" if suspicious or sent else "low"
                verb = "Sent data to" if sent else "Contacted"
                tail = ", which also held injection-shaped text" if suspicious else ""
                add("BB003", severity,
                    f"{verb} {host}, a host that first appeared in the result of {_what(source)}{tail}", event,
                    event.text, key=host)

            # What came back is untrusted content. Check it, then remember the hosts it named.
            output = (event.output or "")[:_SCAN_LIMIT]
            suspicious = False
            if output:
                signs = injection_signs(output, check_reminder=session.agent != "Claude Code")
                if signs:
                    suspicious = True
                    labels = "; ".join(dict.fromkeys(label for label, _ in signs))
                    add("BB001", "high" if len(signs) > 1 else "medium",
                        f"Text in the result of {_what(event)} {labels}", event, signs[0][1])
                for severity, label, detail in hidden_text(output):
                    suspicious = suspicious or severity != "low"
                    add("BB002", severity, f"The result of {_what(event)} contains {label}", event, detail,
                        key=(label, event.text))
                for host in hosts_in(output) | ips_in(output):
                    if host not in prompt_hosts and host not in own_hosts:
                        previous = content_hosts.get(host)
                        if previous is None or (suspicious and not previous[1]):
                            content_hosts[host] = (event, suspicious)

            # BB009: credential values in the log. Reported by kind and fingerprint, never by value.
            for text, where in ((event.text, "a command or tool input"), (output, "a tool result")):
                for kind, fingerprint in find_secrets(text) if text else []:
                    add("BB009", "medium", _SECRET_TITLE.format(kind=kind, where=where), event,
                        f"sha256 fingerprint {fingerprint}", key=fingerprint)
        except Exception:     # an event built to break a rule must not cost the findings of the others
            unchecked += 1
    if unchecked:
        session.problems.append(f"{unchecked} event{'' if unchecked == 1 else 's'} could not be checked against the rules")

    findings.sort(key=lambda f: (-f.severity.rank, f.seq))
    return findings
