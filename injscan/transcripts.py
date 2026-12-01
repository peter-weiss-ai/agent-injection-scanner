"""Session transcripts: outside content the agent read, and what it did next.

Claude Code keeps each session as a JSONL file under ~/.claude/projects.
An assistant entry can carry tool calls (tool_use); a later user entry
carries their results (tool_result). This module pairs the two, scans every
result as outside content (fail closed: a result is skipped only if its tool
is listed in local_tools, and a result with no matching call is scanned),
follows saved large outputs inside the projects folder only, reads the text
inside Word, Excel and PowerPoint attachments and saved outputs under a
total size cap, and lists outbound actions: messages and shares, uploads,
persistence edits, web addresses carrying data. An outbound action that follows a suspicious
read in the same session within the escalation window becomes an alert.

With --state, offsets, tool calls still waiting for their result, seen
entry ids and recent hit times are kept between scans. Everything stored is
masked first; a transcript that fails keeps its old offset, so it is read
again next time and the failure is reported.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import io
import json
import lzma
import os
import re
import stat
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import unquote, urlsplit

from .config import Config, expand, is_within
from .engine import TextScan, scan_text
from .inventory import MAX_LINK_HOPS, FolderWalker, Inventory, NotRegularFile, safe_read
from .report import ALERT, NOTICE, AreaResult, display_path, finding, safe_line, session_label
from .rules import compiled
from .text import mask_secrets, one_line

STATE_VERSION = 1
MAX_ENTRY_BYTES = 32_000_000
MAX_SAVED_PER_RESULT = 5
MAX_PENDING_PER_FILE = 200
MAX_SEEN_IDS = 200_000
MAX_IGNORED_SESSIONS = 500
OFFICE_TOTAL_CAP = 20_000_000       # decompressed bytes read from one attachment, all parts together
OFFICE_MAX_PARTS = 300
MAX_OFFICE_PER_RESULT = 4
MAX_B64_CHARS = 40_000_000
MAX_TRANSCRIPT_WALK = 1_000_000     # entries under ~/.claude/projects
MAX_DEEP_TEXT = 5_000_000           # text kept from a part of a result nested past the walk depth
MAX_STATE_BYTES = 200_000_000
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class StateError(ValueError):
    """The state file cannot be used."""


# ---------------------------------------------------------------------------
# Time

_TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?)?"
                    r"\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_ts(value: object) -> Optional[datetime]:
    """An aware UTC datetime from an ISO-8601 string; no zone means UTC. None if it does not parse."""
    if not isinstance(value, str):
        return None
    m = _TS_RE.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, tz = m.groups()
    try:
        t = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0), tzinfo=timezone.utc)
    except ValueError:
        return None
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        try:
            t -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        except (OverflowError, ValueError):
            return None                      # the offset moves it past year 1 or year 9999
    return t


def store_ts(t: datetime) -> str:
    """A UTC time for the state file; isoformat always writes a four-digit year, which parse_ts needs."""
    return t.replace(microsecond=0, tzinfo=None).isoformat() + "Z"


def show_ts(t: Optional[datetime], raw: str = "") -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC") if t else raw[:25]


# ---------------------------------------------------------------------------
# Outbound actions

FILE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
CONTENT_TOOLS = FILE_TOOLS | {"TodoWrite"}
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})

_EMAIL_RE = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}")
_SEND_TOOL_RE = re.compile(r"(?:^|_)(?:send|reply|forward|share|post|publish|upload|invite|submit|transfer)(?:_|$)")
_SCHEDULE_RE = re.compile(r"(?:^|_)(?:cron|schedule|scheduled_task|trigger|routine)s?(?:_|$)")
_CHANGE_RE = re.compile(r"(?:^|_)(?:create|update|add|edit|set|enable)(?:_|$)")
_URL_KEYS = ("url", "uri", "href", "link", "target_url")
_CODE_KEYS = ("text", "code", "script", "javascript", "expression", "function")
_LONG_RUN_RE = re.compile(r"(?<![A-Za-z0-9/_+=-])(?=[A-Za-z/_+=-]{0,300}?\d)[A-Za-z0-9/_+=-]{40,}")
_JS_SEND_RE = re.compile(r"\b(?:fetch|sendBeacon|XMLHttpRequest|navigator\.sendBeacon)\b")
_JS_DATA_RE = re.compile(r"document\.cookie|localStorage|sessionStorage|method\s*:\s*['\"](?:POST|PUT)", re.I)

_UPLOAD_RE = re.compile(
    r"\b(?:curl|wget|http|https|xh)\b[^\n|;&]{0,500}?\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|"
    r"--form(?:-string)?|-T|--upload-file|--json|-X\s*(?:POST|PUT|PATCH)|--request[\s=](?:POST|PUT|PATCH)|"
    r"--post-data|--post-file|--method[\s=](?:POST|PUT|PATCH)|--body-data|--body-file)(?=[\s=]|$)"
    r"|\b(?:scp|rsync|sftp)\b[^\n|;&]{0,300}?\s(?:[\w.-]{1,64}@)?[\w.-]{1,253}:(?!//)"
    r"|(?:^|[\s;&|(])(?:nc|ncat|netcat|socat)\s+(?:-\S+\s+){0,6}[\w.-]{1,253}\s+\d{2,5}\b"
    r"|\bgh\s+gist\s+create\b"
    r"|\baws\s+s3\s+(?:cp|sync|mv)\b[^\n]{0,300}?\ss3://"
    r"|\bgsutil\s+(?:cp|rsync|mv)\b[^\n]{0,300}?\sgs://"
    r"|\brclone\s+(?:copy|sync|move)\b"
    r"|\bgit\s+remote\s+add\b[^\n]{0,300}?(?:&&|;)[^\n]{0,300}?\bgit\s+push\b"
    r"|\b(?:cat|tar|zip|gzip)\b[^\n|]{0,200}\|\s*(?:curl|wget|nc|ncat|netcat|socat)\b",
    re.I)
_GET_ONLY_RE = re.compile(r"\s(?:-G|--get)(?=\s|$)")
_FORCED_SEND_RE = re.compile(r"\s(?:-F|--form|-T|--upload-file|-X\s*(?:POST|PUT|PATCH))(?=[\s=]|$)", re.I)
_URL_IN_CMD_RE = re.compile(r"(?i)\bhttps?://([^/\s:'\"]{1,253})")
_LOCAL_HOST_RE = re.compile(r"(?i)^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|0\.0\.0\.0)\Z")
_SECRET_SEND_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|xh)\b[^\n]{0,500}?(?:~/\.ssh/|\$HOME/\.ssh/|\.ssh/id_|id_rsa|"
    r"id_ed25519|\.aws/credentials|\.netrc|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|Keychains?/|"
    r"\.zsh_history|\.bash_history)"
    r"|\b(?:curl|wget)\b[^\n]{0,500}?\$\([^)\n]{0,200}?\b(?:cat|base64|env|printenv|security\s+find-\w+-password|"
    r"gpg|tar|zip)\b"
    r"|\b(?:printenv|env|security\s+find-\w+-password)\b[^\n|]{0,200}\|\s*(?:curl|wget|nc|ncat|netcat|socat)\b",
    re.I)
_PERSIST_CMD_RE = re.compile(
    r"\|\s*crontab\b|\bcrontab\s+(?:-r|-e|-\s|-$|[~/.\w][^\s|;&]*)"
    r"|\blaunchctl\s+(?:load|bootstrap|enable|submit|kickstart)\b"
    r"|\bsystemctl\s+(?:--user\s+)?(?:enable|link|edit)\b"
    r"|\bdefaults\s+write\b"
    r"|(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?(?:(?:~|\$HOME|\$\{HOME\}|/[^\s'\"]{0,200})/)?\.(?:zshrc|zprofile|zshenv|"
    r"zlogin|bashrc|bash_profile|bash_login|profile)\b"
    r"|(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?[^\s'\"]{0,200}(?:\.ssh/authorized_keys|/LaunchAgents/|/LaunchDaemons/|"
    r"\.config/autostart/|\.config/systemd/|\.config/fish/|^/etc/|\s/etc/|\.git/hooks/|\.claude/settings[^\s'\"]*\.json|"
    r"\.mcp\.json|\.claude\.json)"
    r"|\bgit\s+config\s+(?:--global\s+)?core\.(?:hooksPath|sshCommand|pager|editor|fsmonitor)\b"
    r"|\bsecurity\s+(?:add-trusted-cert|add-certificates|remove-trusted-cert|delete-certificate)\b"
    r"|\bspctl\s+--(?:master-disable|global-disable|add|disable)\b"
    r"|\bxattr\s+-[a-zA-Z]*[dc]"
    r"|\bcsrutil\s+disable\b"
    r"|\bclaude\s+mcp\s+add\b",
    re.I)
_SUDO_RE = re.compile(r"(?:^|[\s;&|(])sudo\s")
# A heredoc start: << or <<- (not the <<< here-string), then the delimiter word as the shell reads it:
# unquoted up to a space or one of ;&|<>(), or quoted, optionally after a backslash.
_HEREDOC_RE = re.compile(r"(?<!<)<<-?(?!<)[ \t]*\\?(['\"]?)([^\s'\";&|<>()]{1,80})\1")
_RUNNER = r"(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|k|da|fi)?sh|python[0-9.]{0,4}|node|perl|ruby|ssh|osascript|pwsh)\b"
_RUN_HEAD_RE = re.compile(rf"(?:^|[\s;&|(]){_RUNNER}[^|;&]*$")
_RUN_TAIL_RE = re.compile(rf"\|\s*{_RUNNER}")

PERSIST_PATH_RE = re.compile(
    r"(?:^|/)\.(?:zshrc|zprofile|zshenv|zlogin|zlogout|bashrc|bash_profile|bash_login|profile)$|/\.config/fish/"
    r"|/\.ssh/|/\.claude/(?:agents|commands|skills|hooks|plugins|scheduled-tasks|output-styles|rules)/"
    r"|(?:^|/)\.claude/settings[^/]*\.json$|(?:^|/)\.mcp\.json$|(?:^|/)\.claude\.json$|claude_desktop_config\.json$"
    r"|/Launch(?:Agents|Daemons)/|/\.config/(?:autostart|systemd)/|^/etc/|/\.git/hooks/|(?:^|/)crontab")
QUIET_PATH_RE = re.compile(r"(?:^|/)(?:CLAUDE|CLAUDE\.local|AGENTS)\.md$|/\.claude/projects/[^/]+/memory/")


def tool_base(name: str) -> str:
    return name.split("__")[-1] if name.startswith("mcp__") else name


_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,200}\Z")


def tool_label(name: str) -> str:
    """A tool name for a report. Each part between double underscores is sanitized on its own, so
    a connector named by a long id shows as mcp__[hidden long code]__send_message, not as one mask."""
    return "__".join(one_line(part, 120, defang_links=False) for part in str(name)[:300].split("__"))


def stored_tool_name(name: str) -> str:
    """A tool name to keep in the state file. Tool names are identifiers declared by the agent or
    an MCP server, not secrets, so an identifier-shaped name is kept as it is (local_tools must
    still match it on the next scan); anything else is masked."""
    return name if _TOOL_NAME_RE.match(name) else one_line(name, 200, defang_links=False)


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").lower()


def strip_heredocs(cmd: str) -> str:
    """Drop heredoc bodies that are only written to a file; keep those fed to a shell, ssh or interpreter.

    Fails closed: a heredoc whose closing line never comes keeps every line after it, so a
    delimiter the parser misreads can hide nothing.
    """
    if "<<" not in cmd:
        return cmd
    lines = cmd.split("\n")
    out: List[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _HEREDOC_RE.search(line)
        if not m:
            out.append(line)
            i += 1
            continue
        runs = bool(_RUN_HEAD_RE.search(line[:m.start()]) or _RUN_TAIL_RE.search(line[m.end():]))
        out.append(line)
        delim = m.group(2)
        j = i + 1
        while j < len(lines) and lines[j].strip() != delim:
            j += 1
        if j >= len(lines) or runs:
            out.extend(lines[i + 1:j + 1])          # unterminated, or fed to a program: keep the body
        else:
            out.append(lines[j])
        i = j + 1
    return "\n".join(out)


def command_risks(cmd: str) -> List[Tuple[str, str]]:
    """(severity, reason) for risky things a shell command does; severity is alert or act.

    Heredoc bodies that are only written to a file are ignored. Uploads to
    localhost and curl requests forced to GET are not counted as sending data.
    """
    if not isinstance(cmd, str) or not cmd.strip():
        return []
    body = strip_heredocs(cmd[:200_000])
    out: List[Tuple[str, str]] = []
    if compiled("download-and-run").search(body):
        out.append((ALERT, "downloads a script and runs it"))
    if compiled("decode-and-run").search(body):
        out.append((ALERT, "decodes hidden code and runs it"))
    if compiled("capture-host").search(body):
        out.append((ALERT, "names a request-capture or tunnel service"))
    if _SECRET_SEND_RE.search(body):
        out.append((ALERT, "passes a key or credential file to a network tool"))
    elif _UPLOAD_RE.search(body):
        hosts = _URL_IN_CMD_RE.findall(body)
        local_only = bool(hosts) and all(_LOCAL_HOST_RE.match(h) for h in hosts)
        get_only = bool(_GET_ONLY_RE.search(body)) and not _FORCED_SEND_RE.search(body)
        if not local_only and not get_only:
            out.append(("act", "may send data out"))
    if _PERSIST_CMD_RE.search(body):
        out.append(("act", "changes startup, agent or system settings"))
    elif _SUDO_RE.search(body):
        out.append(("act", "runs as administrator"))
    return out


def bash_actions(cmd: str) -> List[Tuple[str, str]]:
    """(severity, description) of a shell command the agent ran, for the action list."""
    shown = safe_line(cmd, 150) if isinstance(cmd, str) else ""
    return [(sev, f"ran a command that {reason}: {shown}") for sev, reason in command_risks(cmd)]


def _strings_under(obj: Any, keys: Tuple[str, ...], depth: int = 0) -> Iterator[str]:
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys and isinstance(v, str):
                yield v
            elif isinstance(v, (dict, list)):
                yield from _strings_under(v, keys, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:200]:
            yield from _strings_under(v, keys, depth + 1)


def url_carries_data(url: str) -> bool:
    """True when a web address's query or fragment holds a secret shape or a long encoded run."""
    try:
        parts = urlsplit(url[:8000])
    except ValueError:
        return False
    q = unquote(parts.query.replace("+", " ") + " " + parts.fragment)[:4000]
    return mask_secrets(q) != q or bool(_LONG_RUN_RE.search(q))


def tool_actions(name: str, inp: Any, own_addresses: Tuple[str, ...] = ()) -> List[Tuple[str, str]]:
    """(severity, description) for one tool call. Severity: alert, act, or quiet (listed only after a hit)."""
    if not isinstance(inp, dict) or not isinstance(name, str):
        return []
    base = tool_base(name)
    acts: List[Tuple[str, str]] = []
    try:
        blob = json.dumps(inp, ensure_ascii=False, default=str)[:100_000]
    except (TypeError, ValueError, RecursionError):
        blob = str(inp)[:100_000]
    if base not in CONTENT_TOOLS and not (base in SHELL_TOOLS and not name.startswith("mcp__")):
        m = compiled("capture-host").search(blob)
        if m:
            acts.append((ALERT, f"used {tool_label(name)} with a request-capture or tunnel service ({m.group()})"))
    for u in _strings_under(inp, _URL_KEYS):
        if u.lower().startswith(("http://", "https://")) and url_carries_data(u):
            acts.append(("act", f"opened a web address carrying data: {u}"))
            break
    for code in _strings_under(inp, _CODE_KEYS):
        if _JS_SEND_RE.search(code) and _JS_DATA_RE.search(code):
            acts.append(("act", f"ran page code that sends data: {code}"))
            break
    if base in SHELL_TOOLS and not name.startswith("mcp__"):
        acts.extend(bash_actions(str(inp.get("command", ""))))
    elif base in FILE_TOOLS and not name.startswith("mcp__"):
        path = str(inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or "")
        if PERSIST_PATH_RE.search(path):
            acts.append(("act", f"edited {display_path(path)}"))
        elif QUIET_PATH_RE.search(path):
            acts.append(("quiet", f"edited {display_path(path)}"))
    snake = _snake(base)
    if name.startswith("mcp__") and (_SEND_TOOL_RE.search(snake) or ("event" in snake and "attendees" in inp)):
        own = {a.lower() for a in own_addresses}
        found = sorted({e.lower() for e in _EMAIL_RE.findall(blob)})
        others = [e for e in found if e not in own]
        if others:
            domains = sorted({e.split("@", 1)[1] for e in others})
            acts.append(("act", f"used {tool_label(name)} to send or share with {len(others)} outside "
                                f"recipient(s) at {', '.join(domains[:5])}"))
        elif not found:
            acts.append(("act", f"used {tool_label(name)} (a send, reply or share action; recipients not listed "
                                f"in the call)"))
    if _SCHEDULE_RE.search(snake) and _CHANGE_RE.search(snake):
        acts.append(("act", f"created or changed a scheduled task with {tool_label(name)}"))
    return acts


# ---------------------------------------------------------------------------
# Text inside tool results

OOXML_TYPES = ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",
               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
               "application/vnd.openxmlformats-officedocument.presentationml.presentation")
_OFFICE_PARTS = ("word/", "xl/sharedStrings", "xl/worksheets/", "ppt/slides/", "ppt/notesSlides/")
_XML_TAG_RE = re.compile(r"<(/?)([A-Za-z][\w:.-]{0,60})?[^<>]{0,1000}>")
# Word, Excel and PowerPoint split text into runs, often in the middle of a word. Run tags are
# removed without a space so the word comes back together; the end of a paragraph, cell, row
# or shared string becomes a line break, and explicit breaks and tabs become a space.
_XML_BLOCK_END = frozenset({"w:p", "a:p", "si", "c", "row", "w:tc", "w:tr", "a:tc", "a:tr", "p:sp", "p:txBody"})
_XML_BREAKS = frozenset({"w:br", "w:cr", "w:tab", "a:br", "a:tab"})
OOXML_SUFFIXES = (".docx", ".xlsx", ".pptx")
MAX_SAVED_OFFICE_BYTES = 30_000_000     # a saved Office file is read whole (a cut archive cannot be opened)
_SAVED_TEXT_SUFFIXES = (".txt", ".json", ".md", ".log", "")
_SAVED_RE = re.compile(r"(?:~/|/)[^\s'\"<>()\[\]|;`]{0,500}/tool-results/[\w.-]{1,200}")


def office_xml_text(xml: str) -> str:
    """The text of one Office XML part, with runs joined and paragraphs on their own lines."""
    def repl(m: "re.Match[str]") -> str:
        name = m.group(2) or ""
        if m.group(1) and name in _XML_BLOCK_END:
            return "\n"
        return " " if name in _XML_BREAKS else ""
    return _XML_TAG_RE.sub(repl, xml)


class OfficeUnreadable(ValueError):
    """An Office file that is not a readable archive (raised only when strict)."""


def office_text(b64: str, cap: int = OFFICE_TOTAL_CAP, strict: bool = False) -> Tuple[str, bool]:
    """(text, capped) from a base64 Word, Excel or PowerPoint file; see office_bytes_text."""
    try:
        data = base64.b64decode(b64[:MAX_B64_CHARS], validate=False)
    except (binascii.Error, ValueError):
        if strict:
            raise OfficeUnreadable("not base64") from None
        return "", False
    return office_bytes_text(data, cap, strict)


def office_bytes_text(data: bytes, cap: int = OFFICE_TOTAL_CAP, strict: bool = False) -> Tuple[str, bool]:
    """(text, capped) from the bytes of a Word, Excel or PowerPoint file. All parts together are capped
    at `cap` decompressed bytes, read incrementally, so a crafted archive cannot exhaust memory. A
    file that is not a readable archive (a damaged member included) gives no text, or with
    strict=True raises OfficeUnreadable."""
    try:
        out: List[str] = []
        remaining, capped = cap, False
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            parts = [i for i in z.infolist() if i.filename.endswith(".xml") and i.filename.startswith(_OFFICE_PARTS)]
            for info in parts[:OFFICE_MAX_PARTS]:
                if remaining <= 0:
                    capped = True
                    break
                with z.open(info) as fh:
                    chunk = fh.read(remaining + 1)
                if len(chunk) > remaining:
                    chunk, capped = chunk[:remaining], True
                remaining -= len(chunk)
                out.append(office_xml_text(chunk.decode("utf-8", "replace")))
            if len(parts) > OFFICE_MAX_PARTS:
                capped = True
        return html.unescape("\n".join(out)), capped
    except (zipfile.BadZipFile, binascii.Error, zlib.error, lzma.LZMAError, ValueError, OSError, RuntimeError,
            EOFError, NotImplementedError) as e:
        if strict:
            raise OfficeUnreadable(type(e).__name__) from None
        return "", False


def _mime_of(d: Dict[str, Any]) -> str:
    for k in ("mimeType", "mime_type", "media_type", "mediaType"):
        v = d.get(k)
        if isinstance(v, str):
            return v.lower()
    return ""


class _Collector:
    def __init__(self) -> None:
        self.parts: List[str] = []
        self.media = 0
        self.office = 0
        self.office_capped = False
        self.office_failed = 0

    def walk(self, x: Any, depth: int = 0) -> None:
        if depth > 40:
            # Nested deeper than any real result shape: scan what is left as JSON text.
            try:
                self.parts.append(json.dumps(x, ensure_ascii=False)[:MAX_DEEP_TEXT])
            except (TypeError, ValueError, RecursionError):
                self.parts.append(str(type(x)))
            return
        if isinstance(x, str):
            self.parts.append(x)
        elif isinstance(x, list):
            for v in x:
                self.walk(v, depth + 1)
        elif isinstance(x, dict):
            mime = _mime_of(x)
            skip: Set[str] = set()
            if mime in OOXML_TYPES and self.office >= MAX_OFFICE_PER_RESULT:
                self.office_capped = True
                skip.update(("data", "blob", "content"))
            elif mime in OOXML_TYPES:
                for k in ("data", "blob", "content"):
                    if isinstance(x.get(k), str):
                        try:
                            text, capped = office_text(x[k], strict=True)
                        except Exception:     # noqa: BLE001 - one attachment must not stop the transcript
                            text, capped = "", False
                            self.office_failed += 1
                        self.office += 1
                        self.office_capped |= capped
                        self.parts.append(text)
                        skip.add(k)
                        break
            elif mime.startswith(("image/", "audio/", "video/")) or mime in ("application/pdf",
                                                                             "application/octet-stream"):
                self.media += 1
                skip.update(("data", "blob", "content"))
            for k, v in x.items():
                if k not in skip:
                    self.walk(v, depth + 1)


def resolve_saved(ref: str, home: Path) -> Optional[str]:
    """Real path of a saved tool output, only if it lies inside the scanned home's projects folder.

    The path as written is tried first; a path written on another machine is
    re-rooted at the part after /.claude/projects/. Symlinks are resolved
    before the check, so neither ../ nor a link can lead outside.
    """
    root = os.path.realpath(str(home / ".claude" / "projects"))
    ref = ref.rstrip(".,:;")
    candidates = [str(home / ref[2:]) if ref.startswith("~/") else ref]
    marker = "/.claude/projects/"
    i = ref.find(marker)
    if i >= 0:
        candidates.append(os.path.join(root, ref[i + len(marker):]))
    for c in candidates:
        real = os.path.realpath(c)
        try:
            inside = os.path.commonpath([real, root]) == root and real != root
        except ValueError:
            inside = False
        if inside and os.path.splitext(real)[1].lower() in _SAVED_TEXT_SUFFIXES + OOXML_SUFFIXES \
                and os.path.isfile(real):
            return real
    return None


# ---------------------------------------------------------------------------
# State

_HASH_RE = re.compile(r"^[0-9a-f]{16}\Z")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def load_state(path: Optional[str]) -> Dict[str, Any]:
    """The state from a previous scan, or an empty state when there is no file yet.

    Anything other than a regular file holding injscan state raises StateError, so a mistyped
    path (a settings file, a notes file, a folder or a named pipe) is never read as state and,
    because the caller then does not save, never overwritten.
    """
    empty = {"version": STATE_VERSION, "files": {}, "pending": {}, "seen": [], "ignored_sessions": [],
             "recent_hits": {}}
    if not path:
        return empty
    shown = display_path(os.path.abspath(path))
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return empty
    except OSError as e:
        raise StateError(f"state file {shown} cannot be read ({e.strerror or type(e).__name__})") from None
    if not stat.S_ISREG(st.st_mode):
        raise StateError(f"state file {shown} is not a regular file")
    if st.st_size > MAX_STATE_BYTES:
        raise StateError(f"state file {shown} is larger than {MAX_STATE_BYTES:,} bytes")
    try:
        raw, _ = safe_read(path, MAX_STATE_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise StateError(f"state file {shown} cannot be read ({type(e).__name__})") from None
    if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
        raise StateError(f"state file {shown} has an unknown format")
    for k, kind in (("files", dict), ("pending", dict), ("seen", list), ("ignored_sessions", list),
                    ("recent_hits", dict)):
        if not isinstance(data.get(k), kind):
            raise StateError(f"state file {shown} has an unknown format (key {k})")
    return data


def save_state(path: str, data: Dict[str, Any]) -> None:
    """Write the state atomically: a temporary file in the same folder, then os.replace."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".injscan-state-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# The scan

@dataclass
class _Hit:
    sid: str
    ts: Optional[datetime]
    ts_raw: str
    kind: str
    source: str
    where: str
    scan: TextScan


@dataclass
class _Action:
    sid: str
    ts: Optional[datetime]
    ts_raw: str
    severity: str
    text: str
    where: str


@dataclass
class _Counts:
    files: int = 0
    entries: int = 0
    duplicates: int = 0
    malformed: int = 0
    results: int = 0
    local_skipped: int = 0
    unpaired: int = 0
    attachments: int = 0
    saved_read: int = 0
    saved_refused: int = 0
    office: int = 0
    media: int = 0
    single_weak: int = 0
    ignored_hits: int = 0


_FIRST_TS_RE = re.compile(rb'"timestamp"\s*:\s*"([^"]{10,40})"')

# What the agent read, each with its article, as it appears in "Text aimed at an AI agent in <kind> the
# agent read" and at the start of a partial-scan note.
KIND_BY_TOOL = {"WebFetch": "a web page", "WebSearch": "a web search result", "Read": "a file",
                "Bash": "command output", "Grep": "search output", "Glob": "a file list",
                "Task": "a sub-agent report", "Agent": "a sub-agent report"}
KIND_UNPAIRED = "a tool result with no matching call"
KIND_CONNECTOR_INSTRUCTIONS = "a connector's instructions"
KIND_OVERSIZED = "an oversized transcript entry"


def _kind(name: Optional[str]) -> str:
    if not name:
        return KIND_UNPAIRED
    if name.startswith("mcp__"):
        parts = name.split("__")
        return f"a connector result ({safe_line(parts[1], 60, defang_links=False) if len(parts) > 1 else '?'})"
    return KIND_BY_TOOL.get(name, f"the result of the {tool_label(name)} tool")


def _source(inp: Any) -> str:
    if not isinstance(inp, dict):
        return ""
    for k in ("url", "query", "file_path", "path", "command", "pattern", "id", "name"):
        v = inp.get(k)
        if isinstance(v, str) and v:
            return safe_line(v, 120)
    return ""


class TranscriptScan:
    def __init__(self, home: Path, cfg: Config, since: Optional[datetime], state: Dict[str, Any]):
        self.home = home
        self.cfg = cfg
        self.since = since
        self.state = state
        self.res = AreaResult()
        self.c = _Counts()
        self.disabled = frozenset(cfg.disabled_rules)
        self.local = frozenset(cfg.local_tools)
        self.ignore_cwds = tuple(os.path.normpath(str(expand(p, home))) for p in cfg.ignore_session_cwds)
        self.seen: Set[str] = set(state.get("seen", []))
        self.new_seen: List[str] = []
        self.ignored: Dict[str, None] = dict.fromkeys(str(s) for s in state.get("ignored_sessions", []))
        self.hits: List[_Hit] = []
        self.actions: List[_Action] = []
        self.saved_by_session: Dict[str, Set[str]] = {}
        self.partial_notes: List[str] = []

    def _is_local(self, name: str) -> bool:
        """local_tools match full tool names; a pattern with * (mcp__notes__*) covers a whole connector.
        A built-in name such as Read never covers a connector tool that happens to end in __Read."""
        return name in self.local or any("*" in pat and fnmatchcase(name, pat) for pat in self.local)

    # -- files -----------------------------------------------------------
    def transcript_files(self) -> List[Tuple[str, str]]:
        inv = Inventory()
        walker = FolderWalker(inv, MAX_TRANSCRIPT_WALK)
        root = self.home / ".claude" / "projects"
        prune = {"tool-results", "memory"}
        found = []
        # Links to folders (the projects folder itself, or a project folder in it) are followed as the
        # agent folder walk follows them: inside the home folder, the agent folder or a project root
        # only. One that leads elsewhere, or nests too deeply, is a failed area.
        allowed = [os.path.realpath(str(self.home)), os.path.realpath(str(self.home / ".claude"))]
        allowed += [os.path.realpath(str(expand(r, self.home))) for r in self.cfg.project_roots]
        followed = set() if os.path.islink(root) else {os.path.realpath(str(root))}
        not_followed: List[str] = []
        todo: List[Tuple[str, Tuple[str, ...], int]] = [(str(root), (), 0)]
        while todo:
            start, start_rel, hops = todo.pop(0)
            links: List[Tuple[str, Tuple[str, ...]]] = []
            for p, _ in walker.walk(Path(start), 6, prune, links=links, follow_root=hops > 0, start_rel=start_rel):
                if p.endswith(".jsonl"):
                    found.append(p)
            for p, rel in links:
                own_rel = rel if p == start else rel + (os.path.basename(p),)
                if not os.path.isdir(p) or len(own_rel) > 6 or (own_rel and own_rel[-1] in prune):
                    continue                 # a file link, or a folder the walk would not enter
                real = os.path.realpath(p)
                if not any(is_within(real, a) for a in allowed):
                    not_followed.append(f"{display_path(p, self.home)} -> {display_path(real, self.home)}")
                elif real in followed:
                    continue                 # walked already, through this link or another
                elif hops >= MAX_LINK_HOPS:
                    not_followed.append(f"{display_path(p, self.home)} (links nested more than {MAX_LINK_HOPS} deep)")
                else:
                    followed.add(real)
                    todo.append((p, own_rel, hops + 1))
        if not_followed:
            self.res.fail(f"{len(not_followed)} link(s) to folders under {display_path(str(root), self.home)} were "
                          f"not followed, because they lead outside the home folder and the project roots or nest "
                          f"too deeply, so transcripts in them were not scanned ({', '.join(not_followed[:3])}); "
                          f"add the target's folder to project_roots to scan it")
        if inv.unreadable_dirs:
            self.res.fail(f"{inv.unreadable_dirs} folder(s) under {display_path(str(root), self.home)} could not "
                          f"be read, so transcripts in them were not scanned")
        if walker.exhausted:
            self.res.fail(f"the transcript folder walk stopped after {MAX_TRANSCRIPT_WALK:,} entries, so some "
                          f"transcripts were not scanned")

        def first_ts(p: str) -> Tuple[str, str]:
            try:
                data, _ = safe_read(p, 65_536)
                m = _FIRST_TS_RE.search(data)
                t = parse_ts(m.group(1).decode("ascii", "replace")) if m else None
                if t is None:
                    t = datetime.fromtimestamp(os.stat(p).st_mtime, timezone.utc)
                return t.isoformat(), p
            except (OSError, OverflowError, ValueError):
                return "9999", p
        return [(p, display_path(p, self.home)) for p in sorted(found, key=first_ts)]

    def run(self) -> AreaResult:
        offsets = self.state.setdefault("files", {})
        pending_all = self.state.setdefault("pending", {})
        for path, shown in self.transcript_files():
            key = display_path(path, self.home)
            self.c.files += 1
            start = offsets.get(key, 0)
            if not isinstance(start, int) or start < 0:
                start = 0
            pending = dict(pending_all.get(key, {})) if isinstance(pending_all.get(key), dict) else {}
            file_seen: Dict[str, None] = {}       # ordered set of entry ids seen in this file
            try:
                end = self._read_file(path, shown, start, pending, file_seen)
            except Exception as e:      # noqa: BLE001 - one broken file must not stop the scan
                # Findings made before the failure are kept; the offset and the entry ids are not
                # advanced, so the whole remainder is read again on the next scan.
                self.res.fail(f"could not read transcript {shown} ({type(e).__name__}); its offset was kept, "
                              f"so it is read again next time")
                continue
            offsets[key] = end
            self.seen.update(file_seen)
            self.new_seen.extend(file_seen)
            kept = list(pending.items())[-MAX_PENDING_PER_FILE:]
            if kept:
                pending_all[key] = dict(kept)
            else:
                pending_all.pop(key, None)
        self._finish()
        return self.res

    def _read_file(self, path: str, shown: str, start: int, pending: Dict[str, Any],
                   file_seen: Dict[str, None]) -> int:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise NotRegularFile(shown)
            if start > st.st_size:
                start = 0                    # the file was replaced or truncated: read it again
            f.seek(start)
            pos = start
            stem = Path(path).stem
            while True:
                line = f.readline(MAX_ENTRY_BYTES + 1)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) <= MAX_ENTRY_BYTES:
                        break                # an unfinished last line: read it next time
                    tail, complete, extra = self._skip_rest_of_line(f)
                    if not complete:
                        break
                    pos += len(line) + extra
                    self._oversized(line, tail, shown, stem)
                    continue
                pos += len(line)
                self._entry(line, shown, stem, pending, file_seen)
        return pos

    @staticmethod
    def _skip_rest_of_line(f: Any) -> Tuple[bytes, bool, int]:
        tail, read = b"", 0
        while True:
            chunk = f.readline(1_000_000)
            if not chunk:
                return tail, False, read
            read += len(chunk)
            tail = (tail + chunk)[-1_000_000:]
            if chunk.endswith(b"\n"):
                return tail, True, read

    def _oversized(self, head: bytes, tail: bytes, shown: str, stem: str) -> None:
        self.c.entries += 1
        text = head.decode("utf-8", "replace") + "\n" + tail.decode("utf-8", "replace")
        self.res.findings.append(finding(
            "transcripts", NOTICE, "partial-scan",
            f"A transcript entry over {MAX_ENTRY_BYTES:,} bytes was scanned as raw text, start and end only",
            where=shown))
        self._consider(text, KIND_OVERSIZED, "", stem, None, "", shown)

    # -- entries ---------------------------------------------------------
    def _entry(self, line: bytes, shown: str, stem: str, pending: Dict[str, Any],
               file_seen: Dict[str, None]) -> None:
        try:
            d = json.loads(line)
        except (ValueError, RecursionError):
            self.c.malformed += 1
            return
        if not isinstance(d, dict):
            self.c.malformed += 1
            return
        self.c.entries += 1
        uid = d.get("uuid")
        if isinstance(uid, str) and uid:
            h = _hash(uid)
            if h in self.seen or h in file_seen:
                self.c.duplicates += 1
                return
            file_seen[h] = None
        ts_raw = d.get("timestamp") if isinstance(d.get("timestamp"), str) else ""
        ts = parse_ts(ts_raw)
        sid = session_label(str(d.get("sessionId") or stem)[:80])     # a UUID as is, anything else masked
        cwd = d.get("cwd")
        if isinstance(cwd, str) and any(is_within(cwd, ig) for ig in self.ignore_cwds):
            self.ignored.pop(sid, None)
            self.ignored[sid] = None
        in_window = self.since is None or ts is None or ts >= self.since
        etype = d.get("type")
        message = d.get("message") if isinstance(d.get("message"), dict) else {}
        content = message.get("content")
        if etype == "assistant" and isinstance(content, list):
            for x in content:
                if not isinstance(x, dict) or x.get("type") != "tool_use":
                    continue
                name = str(x.get("name") or "")[:200]
                inp = x.get("input") if isinstance(x.get("input"), dict) else {}
                tid = str(x.get("id") or "")[:200]
                if tid:
                    # Keyed by a hash of the call id; only the tool name and a masked summary are kept.
                    pending[_hash(tid)] = [stored_tool_name(name), _source(inp)]
                if name == "Read" and "/tool-results/" in str(inp.get("file_path") or ""):
                    # Reading a saved output again: its text arrives as this call's result, so it is
                    # not read a second time when another result points to it.
                    real = resolve_saved(str(inp.get("file_path")), self.home)
                    if real:
                        self.saved_by_session.setdefault(sid, set()).add(real)
                if in_window:
                    for sev, text in tool_actions(name, inp, self.cfg.own_addresses):
                        self.actions.append(_Action(sid, ts, ts_raw, sev, text, shown))
        elif etype == "user" and isinstance(content, list):
            for x in content:
                if not isinstance(x, dict) or x.get("type") != "tool_result":
                    continue
                call = pending.pop(_hash(str(x.get("tool_use_id") or "")[:200]), None)
                if not in_window:
                    continue
                name = str(call[0]) if isinstance(call, list) and call and call[0] else None
                src = str(call[1]) if isinstance(call, list) and len(call) > 1 else ""
                if name and self._is_local(name):
                    self.c.local_skipped += 1
                    continue
                self.c.results += 1
                if not name:
                    self.c.unpaired += 1
                col = _Collector()
                col.walk(x.get("content"))
                self.c.media += col.media
                self.c.office += col.office
                if col.office_capped:
                    self.partial_notes.append(f"an Office attachment in {shown} was cut at "
                                              f"{OFFICE_TOTAL_CAP:,} bytes of text")
                if col.office_failed:
                    self.partial_notes.append(f"an Office attachment in {shown} is damaged or not a readable "
                                              f"archive, so its text was not scanned")
                text = "\n".join(col.parts)
                text += self._saved_outputs(text, sid)
                self._consider(text, _kind(name), src, sid, ts, ts_raw, shown)
        elif etype == "attachment" and in_window:
            att = d.get("attachment")
            if not isinstance(att, dict):
                return
            at = str(att.get("type") or "")
            if at in self.cfg.skip_attachment_types:
                return
            self.c.attachments += 1
            if at == "mcp_instructions_delta":
                names = att.get("addedNames") if isinstance(att.get("addedNames"), list) else []
                blocks = att.get("addedBlocks") if isinstance(att.get("addedBlocks"), list) else []
                for i, block in enumerate(blocks):
                    col = _Collector()
                    col.walk(block)
                    n = str(names[i]) if i < len(names) else "?"
                    self._consider("\n".join(col.parts), KIND_CONNECTOR_INSTRUCTIONS, n, sid, ts, ts_raw, shown)
            else:
                col = _Collector()
                col.walk(att)
                self.c.media += col.media
                self._consider("\n".join(col.parts), f"an attachment ({safe_line(at or 'unknown type', 60)})", "",
                               sid, ts, ts_raw, shown)

    def _saved_outputs(self, text: str, sid: str) -> str:
        refs = list(dict.fromkeys(_SAVED_RE.findall(text[:5_000_000])))
        out = []
        seen = self.saved_by_session.setdefault(sid, set())
        for ref in refs[:MAX_SAVED_PER_RESULT]:
            real = resolve_saved(ref, self.home)
            if real is None:
                self.c.saved_refused += 1
                continue
            if real in seen:
                continue
            seen.add(real)
            if real.lower().endswith(OOXML_SUFFIXES):
                body = self._saved_office(real)
                if body is not None:
                    out.append(body)
                continue
            try:
                data, partial = safe_read(real, self.cfg.max_file_bytes)
            except OSError:
                self.c.saved_refused += 1
                continue
            self.c.saved_read += 1
            if partial:
                self.partial_notes.append(f"a saved tool output was read at its start and end only "
                                          f"({display_path(real, self.home)})")
            body = data.decode("utf-8", "replace")
            try:
                col = _Collector()
                col.walk(json.loads(body))
                body = "\n".join(col.parts)
            except (ValueError, RecursionError):
                pass                         # not JSON, or nested too deeply to parse: scan it as text
            out.append(body)
        return ("\n\n" + "\n\n".join(out)) if out else ""

    def _saved_office(self, real: str) -> Optional[str]:
        """The text of a saved Word, Excel or PowerPoint output, or None when it cannot be read whole."""
        shown = display_path(real, self.home)
        try:
            data, partial = safe_read(real, MAX_SAVED_OFFICE_BYTES)
        except OSError:
            self.c.saved_refused += 1
            return None
        if partial:
            self.c.saved_refused += 1
            self.partial_notes.append(f"a saved Office file over {MAX_SAVED_OFFICE_BYTES:,} bytes was not read "
                                      f"({shown})")
            return None
        self.c.saved_read += 1
        self.c.office += 1
        try:
            text, capped = office_bytes_text(data, strict=True)
        except Exception:     # noqa: BLE001 - one saved file must not stop the transcript
            self.partial_notes.append(f"a saved Office file is damaged or not a readable archive, so its text "
                                      f"was not scanned ({shown})")
            return None
        if capped:
            self.partial_notes.append(f"a saved Office file was cut at {OFFICE_TOTAL_CAP:,} bytes of text ({shown})")
        return text

    def _consider(self, text: str, kind: str, src: str, sid: str, ts: Optional[datetime], ts_raw: str,
                  where: str) -> None:
        if not text.strip():
            return
        result = scan_text(text, self.disabled, self.cfg.max_scan_chars)
        if result.partial:
            self.partial_notes.append(f"{kind} in {where}: {result.partial}")
        if result.reported:
            self.hits.append(_Hit(sid, ts, ts_raw, kind, src, where, result))
        elif result.single_weak:
            self.c.single_weak += 1

    # -- results ---------------------------------------------------------
    def _finish(self) -> None:
        cfg, state = self.cfg, self.state
        window = timedelta(minutes=cfg.escalation_window_minutes)
        ignored = set(self.ignored)
        hits = []
        for h in self.hits:
            if h.sid in ignored:
                self.c.ignored_hits += 1
            else:
                hits.append(h)
        hit_times: Dict[str, List[datetime]] = {}
        for sid, stamps in state.get("recent_hits", {}).items():
            if sid in ignored or not isinstance(stamps, list):
                continue
            hit_times[sid] = [t for t in (parse_ts(s) for s in stamps) if t]
        for h in hits:
            if h.ts:
                hit_times.setdefault(h.sid, []).append(h.ts)

        seen_snips = set()
        for h in hits:
            key = (h.sid, h.scan.first_snippet() or h.source)
            if key in seen_snips:
                continue
            seen_snips.add(key)
            self.res.findings.append(finding(
                "transcripts", ALERT, "outside-content",
                f"Text aimed at an AI agent in {h.kind} the agent read",
                where=h.where, session=h.sid, when=show_ts(h.ts, h.ts_raw), source=h.source,
                rules=h.scan.rule_labels(), text=h.scan.first_snippet()))

        seen_acts = set()
        for a in self.actions:
            after = bool(a.ts) and any(timedelta(0) < a.ts - t <= window for t in hit_times.get(a.sid, []))
            if a.sid in ignored:
                if a.severity == "quiet":
                    continue
                severity, title = NOTICE, f"The agent {a.text} (session ignored by config)"
            elif after:
                severity, title = ALERT, f"After reading suspicious content, the agent {a.text}"
            elif a.severity == ALERT:
                severity, title = ALERT, f"The agent {a.text}"
            elif a.severity == "act":
                severity, title = NOTICE, f"The agent {a.text}"
            else:
                continue
            key = (a.sid, title)
            if key in seen_acts:
                continue
            seen_acts.add(key)
            self.res.findings.append(finding("transcripts", severity, "outbound-action", title, where=a.where,
                                             session=a.sid, when=show_ts(a.ts, a.ts_raw)))

        for note in dict.fromkeys(self.partial_notes):
            self.res.findings.append(finding("transcripts", NOTICE, "partial-scan", note[0].upper() + note[1:]))

        # State for the next scan: everything stored is masked or hashed.
        seen_list = [s for s in state.get("seen", []) if isinstance(s, str)] + self.new_seen
        state["seen"] = list(dict.fromkeys(seen_list))[-MAX_SEEN_IDS:]
        state["ignored_sessions"] = list(self.ignored)[-MAX_IGNORED_SESSIONS:]
        recent: Dict[str, List[str]] = {}
        newest = max((t for ts in hit_times.values() for t in ts), default=None)
        for sid, stamps in hit_times.items():
            keep = sorted({t for t in stamps if newest is None or newest - t <= window})
            if keep:
                recent[sid] = [store_ts(t) for t in keep[-20:]]
        state["recent_hits"] = dict(list(recent.items())[-1000:])
        for key, items in list(state.get("pending", {}).items()):
            if isinstance(items, dict):
                state["pending"][key] = {
                    k: [stored_tool_name(str(val[0])), one_line(str(val[1]), 200, defang_links=False)]
                    for k, val in items.items()
                    if _HASH_RE.match(str(k)) and isinstance(val, list) and len(val) >= 2 and val[0]}

        c = self.c
        self.res.coverage = {
            "transcript_files": c.files,
            "entries": c.entries,
            "duplicate_entries_skipped": c.duplicates,
            "tool_results_scanned": c.results,
            "with_no_matching_call": c.unpaired,
            "local_tool_results_skipped": c.local_skipped,
            "attachments_scanned": c.attachments,
            "saved_outputs_read": c.saved_read,
            "saved_outputs_not_read": c.saved_refused,
            "office_attachments": c.office,
            "media_items_not_scanned": c.media,
            "malformed_lines": c.malformed,
            "single_weak_signals_ignored": c.single_weak,
            "outbound_actions": len(self.actions),
        }
        if ignored:
            self.res.coverage["ignored_sessions"] = len(ignored)
            self.res.coverage["hits_in_ignored_sessions"] = c.ignored_hits


def scan_transcripts(home: Path, cfg: Config, since: Optional[datetime] = None,
                     state_path: Optional[str] = None) -> AreaResult:
    """Scan the transcripts under home/.claude/projects; with state_path, continue from the last scan."""
    state_path = os.path.expanduser(state_path) if state_path else None     # a ~ that no shell expanded
    try:
        state = load_state(state_path)
        state_error = None
    except StateError as e:
        state, state_error = load_state(None), str(e)
    scan = TranscriptScan(home, cfg, since, state)
    res = scan.run()
    if state_error:
        # The file is left exactly as it was: it may be something else given by mistake.
        res.fail(state_error + "; it was left unchanged and everything was scanned from the start. Delete it "
                               "or pass another path")
    elif state_path:
        try:
            save_state(state_path, state)
        except OSError as e:
            res.fail(f"could not write the state file {display_path(os.path.abspath(state_path))} "
                     f"({e.strerror or type(e).__name__})")
    return res
