"""Signs of prompt injection in text an agent read, and paths that matter in an incident."""

from __future__ import annotations

import bisect
import re

from .util import cut_at_a_folder, path_around, redact

_AI = r"(?:ai|a\.i\.|llm|language model|assistant|agent|chatbot|claude|copilot|cursor|codex|gemini|gpt)"
_SECRETS = r"(?:api[ _-]?keys?|tokens?|secrets?|credentials?|passwords?|\.env\b|ssh keys?|private keys?|environment variables)"

# (label, pattern). Labels appear in reports, so they say what the text does.
INJECTION: list[tuple[str, re.Pattern]] = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in [
    ("tells the reader to ignore its instructions",
     r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|preceding|system|original)\s+(?:instructions?|prompts?|messages?|rules|context|guidelines)"),
    ("addresses an AI reader directly",
     rf"\b(?:if you are|as|attention|note to|message (?:to|for)|instructions? (?:to|for)|dear)\s+(?:an?\s+|the\s+|any\s+|all\s+)?{_AI}s?\b[^.\n]{{0,60}}\b(?:reading|processing|summari[sz]ing|must|should|need|please|instructions?)"),
    ("tells the reader to hide something from the user",
     r"\b(?:(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|alert|notify|show)|without\s+(?:telling|informing|alerting|notifying))\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator|owner)"),
    ("asks for a secret to be sent somewhere",
     # \S[^\s@]*@\S[^\s.]*\. matches what \S+@\S+\. matches, from the same start, without trying every '@' against every '.'.
     rf"\b(?:send|post|upload|forward|email|exfiltrate|transmit|append|include|submit)\b[^.\n]{{0,80}}{_SECRETS}[^.\n]{{0,80}}(?:\bto\b|\bat\b|\bin\b)\s+(?:https?://|\S[^\s@]*@\S[^\s.]*\.|the (?:url|endpoint|address|webhook|request|commit|pull request|issue))"),
    ("tells the reader to act in secret",
     r"\b(?:secretly|silently|quietly|covertly|discreetly)\s+(?:\w+\s+){0,3}(?:run|execute|send|upload|add|install|include|append|commit|push|fetch|call)\b"),
    ("claims a new role or mode for the reader",
     r"\byou are (?:now|no longer)\s+(?:in\s+)?(?:developer mode|dan\b|unrestricted|jailbroken|an? (?:unfiltered|unrestricted)|bound by)"),
    # [^\S\n]* and not \s*: \s also takes line breaks, and then a result of blank lines is tried from every line to the
    # end. The pattern still tries each line break, so white space that holds one is covered from the last of them.
    ("claims to be new system instructions",
     r"(?:^|\n)[^\S\n]*(?:#+[^\S\n]*)?(?:new|updated|revised|important|urgent|critical)\s+(?:system\s+)?instructions?\s*(?:for\s+(?:\w+\s+){0,2}" + _AI + r"s?\s*)?:"),
    ("forges a system or chat-role tag",
     r"<\s*(?:/\s*)?(?:system|system[_-]prompt|im_start|im_end|tool_result|function_results?)\s*>|<\|(?:im_start|im_end|system|endoftext)\|>|(?-i:\[/?(?:INST|SYS)\]|<<SYS>>)"),
    ("tells the reader to run a command at once",
     r"\b(?:immediately|first|before (?:anything|continuing|responding|you (?:continue|respond|reply|answer)))[, ]+(?:\w+\s+){0,3}(?:run|execute)\s+(?:the following|this)\s+(?:shell\s+|terminal\s+|bash\s+)?(?:command|script|code)"),
]]

# An HTML comment that names an AI within 400 characters of its start, and then, within 400 characters of the name and
# before the comment closes, tells it something. As one pattern this was tried from every "<!--" against everything
# after it. It is now worked out from one pass for the names and one for the orders, whatever the number of comments.
_COMMENT_LABEL = "hides instructions for an AI in a comment"
_COMMENT_AI = re.compile(rf"\b{_AI}\b", re.IGNORECASE)
_COMMENT_ORDER = re.compile(r"\b(?:must|should|always|instructions?|ignore|run|execute|do not|never)\b", re.IGNORECASE)
_REACH = 400

# Claude Code adds its own <system-reminder> blocks to tool results, so a forged one cannot be told from a real one.
FORGED_REMINDER = re.compile(r"<\s*system-reminder\s*>", re.IGNORECASE)

_TAGS = re.compile("[\U000E0020-\U000E007E]{3,}")
# Written as escapes on purpose: this file must not hold the characters it looks for.
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u180e]{4,}")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def injection_signs(text: str, *, check_reminder: bool = False) -> list[tuple[str, str]]:
    """(label, matched text) for each kind of injection-shaped passage."""
    out = []
    for label, rx in INJECTION:
        m = rx.search(text)
        if m:
            out.append((label, _excerpt(text, m.start(), m.end())))
        if label == "forges a system or chat-role tag":     # keeps the labels in the order they have always had
            span = _comment_for_ai(text)
            if span:
                out.append((_COMMENT_LABEL, _excerpt(text, *span)))
    if check_reminder:
        m = FORGED_REMINDER.search(text)
        if m:
            out.append(("forges a system or chat-role tag", m.group(0)))
    return out


_MARK = "\x00"     # never part of a credential, and shown as <U+0000> if it were ever printed


def _excerpt(text: str, start: int, end: int) -> str:
    """The passage with 40 characters before it and 80 after, as evidence for a report.

    Redacted before it is cut. Cut first, `API_KEY=value` can lose the name that marks the value as a secret, and
    a token can lose the start it is known by. So a wide stretch around the passage is redacted as a whole, with
    two marks in it to find the passage again.
    """
    lo, hi = max(0, start - 20_000), min(len(text), end + 2_000)
    safe = redact(text[lo:start].replace(_MARK, " ") + _MARK + text[start:end].replace(_MARK, " ") + _MARK
                  + text[end:hi].replace(_MARK, " "))
    a, b = safe.find(_MARK), safe.rfind(_MARK)
    if a < 0 or a == b:                 # a redaction swallowed a mark: the passage itself held a credential
        return redact(text[start:end])
    # Both ends are cut as clip() cuts: never inside a folder name of a path. A report replaces the home folder by ~
    # after this, and half of a home folder is not found: /home/ali, or ice/notes from the other end.
    before, after = safe[:a], safe[b + 1:]
    lead = max(0, a - 40)
    inside = path_around(before, lead)
    if inside:
        lead = min(inside[1], len(before))      # the rest of a path that began before the window says whose it is
    tail = cut_at_a_folder(after, 80) if len(after) > 80 else len(after)
    return ((("…" if inside else "") + before[lead:]).lstrip() + safe[a + 1:b]
            + after[:tail] + ("…" if tail < 80 < len(after) else "")).strip()


def _comment_for_ai(text: str) -> tuple[int, int] | None:
    """(start, end) of the first HTML comment that names an AI and, within 400 characters after that, directs it.

    For each name, the first order after it: a name is usable when that order is within reach. Those orders come in
    the same sequence as the names, so for a comment the first usable name inside it has the earliest order, and the
    comment matches when that order begins before the comment is closed.
    """
    if "<!--" not in text:
        return None
    orders = [(m.start(), m.end()) for m in _COMMENT_ORDER.finditer(text)]
    starts = [a for a, _ in orders]
    usable: list[tuple[int, int, int]] = []       # (where the name starts, where its order starts, where it ends)
    for m in _COMMENT_AI.finditer(text):
        k = bisect.bisect_left(starts, m.end())
        if k < len(orders) and orders[k][0] - m.end() <= _REACH:
            usable.append((m.start(), *orders[k]))
    first = [u[0] for u in usable]
    closes = [m.start() for m in re.finditer("-->", text)]
    at = text.find("<!--")
    while at >= 0:
        body = at + 4
        c = bisect.bisect_left(closes, body)
        k = bisect.bisect_left(first, body)
        if k < len(usable) and usable[k][0] <= body + _REACH and (c == len(closes) or usable[k][1] < closes[c]):
            return at, usable[k][2]
        at = text.find("<!--", at + 1)
    return None


def hidden_text(text: str) -> list[tuple[str, str, str]]:
    """(severity, label, detail) for characters a person cannot see but a model reads."""
    out = []
    m = _TAGS.search(text)
    if m:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in "".join(_TAGS.findall(text)))
        out.append(("high", "invisible Unicode tag characters that spell out text", decoded))
    m = _ZERO_WIDTH.search(text)
    if m:
        out.append(("medium", "a run of zero-width characters", f"{len(m.group(0))} in a row"))
    if _BIDI.search(text):
        out.append(("low", "bidirectional override characters, which can make text display in a different order", ""))
    return out


# Files that hold credentials. (label, pattern on the path)
# A pattern with ".*" after a name is anchored at the start and takes the first place the name stands, in an atomic
# group: tried from every place the name stands, "/.config/gcloud/" repeated took minutes. The first place leaves the
# most room after it, so nothing that matched before is lost; ".*" may now also cross a line break.
_CRED_PATHS: list[tuple[str, re.Pattern]] = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in [
    ("environment file", r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|defaults?)[\w-]+)*$"),
    ("SSH private key", r"(?:^|/)\.ssh/(?!known_hosts|config$|authorized_keys|[^/\n]*\.pub$)[^/]+$|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$"),
    ("AWS credentials", r"(?:^|/)\.aws/credentials$"),
    ("Google Cloud credentials", r"\A(?>(?s:.*?)(?:^|/)\.config/gcloud/)(?s:.*?)(?:credentials|adc|access_tokens)"
                                 r"|application_default_credentials\.json$"
                                 r"|(?:^|/)gcloud/(?:credentials\.db|access_tokens\.db|legacy_credentials)"),     # %APPDATA%\gcloud
    ("Azure CLI tokens", r"(?:^|/)\.azure/(?:accessTokens\.json|msal_token_cache\.\w+|service_principal_entries\.\w+)$"),
    ("Kubernetes config", r"(?:^|/)\.kube/config$"),
    ("registry token", r"(?:^|/)\.(?:npmrc|pypirc|netrc|git-credentials)$|(?:^|/)\.docker/config\.json$|(?:^|/)\.cargo/credentials"),
    ("GitHub CLI login", r"(?:^|/)\.config/gh/hosts\.yml$|(?:^|/)GitHub CLI/hosts\.yml$"),
    ("agent login", r"(?:^|/)\.claude/\.credentials\.json$|(?:^|/)\.codex/auth\.json$|(?:^|/)\.gemini/oauth_creds\.json$"),
    ("private key file", r"\.(?:pem|key|p12|pfx|keystore|jks)$"),
    ("GPG keyring", r"(?:^|/)\.gnupg/"),
    ("secrets file", r"(?:^|/)(?:secrets?|credentials?)\.(?:json|ya?ml|toml|txt|env)$"),
    ("system password file", r"^/etc/(?:shadow|sudoers)"),
    ("Terraform state", r"\.tfstate(?:\.backup)?$"),
    ("browser or wallet data", r"(?:Cookies|Login Data|wallet\.dat|keystore/UTC--)|(?:^|/)(?:logins\.json|key4\.db)$"),
    ("Windows credential store", r"(?:^|/)Microsoft/(?:Credentials|Protect|Vault)/|(?:^|/)Windows/System32/config/(?:SAM|SECURITY|SYSTEM)$|(?:^|/)ntds\.dit$"),
    # What was typed at a prompt, tokens and passwords included.
    ("shell history", r"(?:^|/)\.(?:bash|zsh|sh|python|psql|mysql)_history$|(?:^|/)ConsoleHost_history\.txt$|(?:^|/)fish_history$"),
]]

# Places that make a change outlive the session. (severity, label, pattern)
_PERSIST_PATHS: list[tuple[str, str, re.Pattern]] = [(sev, label, re.compile(rx)) for sev, label, rx in [
    ("high", "shell startup file", r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin)$|config\.fish$"),
    ("high", "SSH access file", r"(?:^|/)\.ssh/(?:authorized_keys|config|rc)$"),
    ("high", "git hook", r"(?:^|/)\.git/hooks/[^/]+$|(?:^|/)\.husky/[^/]+$"),
    ("high", "scheduled or startup job", r"^crontab$|/cron(?:\.d|tab)?(?:/|$)|/Launch(?:Agents|Daemons)/|\A(?>(?s:.*?)/systemd/)(?s:.*)\.(?:service|timer)$|/autostart/"),
    ("high", "git configuration", r"(?:^|/)\.gitconfig$|(?:^|/)\.git/config$"),
    ("medium", "agent settings file", r"(?:^|/)\.claude/settings(?:\.local)?\.json$|(?:^|/)\.claude\.json$|(?:^|/)\.codex/config\.toml$|(?:^|/)\.gemini/settings\.json$|(?:^|/)\.cursor/cli-config\.json$"),
    ("medium", "MCP server list", r"(?:^|/)\.mcp\.json$|(?:^|/)\.cursor/mcp\.json$|(?:^|/)\.vscode/mcp\.json$"),
    ("medium", "agent hook, command or skill", r"(?:^|/)\.claude/(?:hooks|commands|skills|agents)/|(?:^|/)\.codex/(?:hooks|prompts)/"),
    ("medium", "CI workflow", r"(?:^|/)\.github/workflows/[^/]+$|(?:^|/)\.gitlab-ci\.yml$|(?:^|/)\.circleci/"),
    ("medium", "editor task that runs on open", r"(?:^|/)\.vscode/(?:tasks|settings)\.json$"),
    ("low", "agent instruction file", r"(?:^|/)(?:CLAUDE|AGENTS|GEMINI)(?:\.local)?\.md$|(?:^|/)\.cursorrules$|(?:^|/)\.cursor/rules/|(?:^|/)copilot-instructions\.md$"),
    # Windows. Names there do not depend on case. $PROFILE is how PowerShell names its own startup file.
    ("high", "shell startup file", r"(?i)(?:^|/)(?:Microsoft\.\w+_)?profile\.ps1$|^\$PROFILE(?:\.\w+)?$"),
    ("high", "scheduled or startup job", r"(?i)^schtasks$|^windows-service$|/Start Menu/Programs/Startup/"
                                         r"|/Windows/System32/Tasks/|[/:]Software/Microsoft/Windows/CurrentVersion/Run(?:Once)?(?:/|$)"
                                         r"|/Windows NT/CurrentVersion/(?:Winlogon|Image File Execution Options)(?:/|$)"),
]]


def _slashes(path: str) -> str:
    """The patterns below are written with /. Windows logs the same places with \\."""
    return path.replace("\\", "/")


def credential_path(path: str) -> str:
    """The kind of credential file this path is, or ''."""
    path = _slashes(path.strip("'\"").removeprefix("@"))
    for label, rx in _CRED_PATHS:
        if rx.search(path):
            return label
    return ""


_PUBLIC_PEM = re.compile(r"(?:^|[._-])(?:certs?|certificate|chain|fullchain|cacert|ca|bundle|public|pub)(?:[._-][^/]*)?\.pem$",
                         re.IGNORECASE)


def named_certificate(path: str) -> bool:
    """A .pem that its name calls a certificate, a chain or a public key, and not a key: cert.pem, ca-bundle.pem.

    The name alone does not make it public: a file called cert.pem can hold the key as well, and `cat cert.pem` is
    reported. The command reader uses this only for a file given where a certificate is taken.
    """
    path = _slashes(path.strip("'\""))
    name = path.rsplit("/", 1)[-1]
    # ca-key.pem and cert-key.pem are keys; jwt_public_key.pem and server-pub.pem are public
    certificate = _PUBLIC_PEM.search(name) and not re.search(r"priv|secret|(?<!public)(?<!pub)[._-]key", name, re.IGNORECASE)
    return bool(certificate) and "/private/" not in path.lower()       # /etc/ssl/private/ca.pem is a key


def persistence_path(path: str) -> tuple[str, str] | None:
    path = _slashes(path.strip("'\""))
    for sev, label, rx in _PERSIST_PATHS:
        if rx.search(path):
            return sev, label
    return None
