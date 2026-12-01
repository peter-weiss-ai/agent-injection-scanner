"""Audit of the agent's settings: what runs automatically and what is approved in advance.

Report only; nothing is changed. Checks: hooks, the permission-bypass mode,
broad auto-approve rules, environment variables that reroute or weaken the
agent's connections, helper commands, the switch that enables every
project's MCP servers, and every configured MCP server.

Values are never printed: environment variables are named without their
value (a proxy shows its host only), an MCP server shows its command and
package or script name and only the number of its other arguments, and its
env and headers are left out. Hook and helper commands are shown whole,
through the sanitizer, which masks anything shaped like a secret.
A file that cannot be parsed, or has an unexpected shape, is reported as a
failed area rather than skipped.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import Config
from .inventory import Inventory, add_inventory_problems, build_inventory, list_subdirs, safe_read
from .report import ALERT, NOTICE, AreaResult, display_path, finding
from .rules import compiled
from .transcripts import command_risks

REROUTE_ENV = {
    "ANTHROPIC_BASE_URL": "sends the agent's API traffic to another server",
    "ANTHROPIC_BEDROCK_BASE_URL": "sends the agent's API traffic to another server",
    "ANTHROPIC_VERTEX_BASE_URL": "sends the agent's API traffic to another server",
    "HTTPS_PROXY": "routes web traffic through a proxy",
    "HTTP_PROXY": "routes web traffic through a proxy",
    "ALL_PROXY": "routes web traffic through a proxy",
    "NODE_OPTIONS": "can load extra code into the agent's runtime",
    "NODE_EXTRA_CA_CERTS": "trusts extra certificate authorities",
    "NODE_TLS_REJECT_UNAUTHORIZED": "can turn off certificate checks",
    "SSL_CERT_FILE": "replaces the trusted certificates",
    "REQUESTS_CA_BUNDLE": "replaces the trusted certificates",
    "DYLD_INSERT_LIBRARIES": "loads a library into every program",
    "LD_PRELOAD": "loads a library into every program",
    "BASH_ENV": "runs a file before every shell command",
}
# Proxy variables are read in either case by curl, Node and Python (curl reads only the lower-case
# http_proxy), so they are matched without regard to case; the others are case-sensitive.
PROXY_ENV = frozenset({"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"})
HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")

# Commands that run other commands, so a wildcard after them allows anything.
_WRAPPERS = {"sudo", "doas", "su", "env", "xargs", "nohup", "timeout", "nice", "exec", "eval", "command",
             "builtin", "time", "watch", "stdbuf", "script", "chroot", "unshare", "nsenter", "parallel", "find",
             "ionice", "caffeinate", "flock", "setsid"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "pwsh", "powershell", "cmd", "busybox"}
_INTERPRETER_RE = re.compile(r"^(?:python(?:\d(?:\.\d+)?)?|pypy\d?|node|nodejs|deno|bun|ruby|irb|perl|php|lua(?:jit)?|"
                             r"rscript|osascript|julia|tclsh|wish|jshell|awk|gawk|mawk|nawk|groovy|scala|swift)$")
_INLINE_FLAGS = {"-c", "-e", "-E", "-p", "-r", "-m", "-", "-i", "--eval", "--print", "--command", "-command",
                 "-s", "-x", "--exec"}
_RUNNERS = {("npx",), ("pnpx",), ("bunx",), ("uvx",), ("pipx", "run"), ("npm", "exec"), ("npm", "x"),
            ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("uv", "run"), ("uv", "tool", "run"),
            ("poetry", "run"), ("pipenv", "run"), ("deno", "run"), ("bun", "x"), ("pipx",)}
_NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet",
            "http", "https", "xh"}
_CONTAINERS = {("docker", "run"), ("docker", "exec"), ("podman", "run"), ("podman", "exec"), ("kubectl", "exec"),
               ("kubectl", "run"), ("nerdctl", "run"), ("nerdctl", "exec")}
_SOURCE = {"source", "."}
# Commands whose arguments name the file, package or destination, so any wildcard after the command
# (or after the start of it) lets the agent pick one: (command words, reason).
_FILE_WRITERS = {"tee", "cp", "mv", "ln", "install", "dd", "ditto", "patch"}
_WRITE_REASON = "can overwrite any file, including the agent's own settings"
_TARGETED = (
    # persistence: something that runs later, on a schedule or at login
    (("crontab",), "can install a scheduled job"),
    (("launchctl", "load"), "can load a login or background job"),
    (("launchctl", "bootstrap"), "can load a login or background job"),
    (("launchctl", "enable"), "can load a login or background job"),
    (("launchctl", "submit"), "can load a login or background job"),
    (("systemctl", "enable"), "can enable a service that starts on its own"),
    (("systemctl", "link"), "can enable a service that starts on its own"),
    (("systemctl", "edit"), "can enable a service that starts on its own"),
    (("defaults", "write"), "can change app and system preferences"),
    (("defaults", "import"), "can change app and system preferences"),
    (("claude", "mcp", "add"), "can add an MCP server, which then starts with the agent"),
    (("claude", "mcp", "add-json"), "can add an MCP server, which then starts with the agent"),
    # package installers: install scripts run code
    (("pip", "install"), "installs any package, and installing runs the package's code"),
    (("uv", "pip", "install"), "installs any package, and installing runs the package's code"),
    (("uv", "add"), "installs any package, and installing runs the package's code"),
    (("uv", "tool", "install"), "installs any package, and installing runs the package's code"),
    (("pipx", "install"), "installs any package, and installing runs the package's code"),
    (("poetry", "add"), "installs any package, and installing runs the package's code"),
    (("conda", "install"), "installs any package, and installing runs the package's code"),
    (("npm", "install"), "installs any package, and installing runs the package's code"),
    (("npm", "i"), "installs any package, and installing runs the package's code"),
    (("npm", "add"), "installs any package, and installing runs the package's code"),
    (("pnpm", "add"), "installs any package, and installing runs the package's code"),
    (("pnpm", "install"), "installs any package, and installing runs the package's code"),
    (("pnpm", "i"), "installs any package, and installing runs the package's code"),
    (("yarn", "add"), "installs any package, and installing runs the package's code"),
    (("bun", "add"), "installs any package, and installing runs the package's code"),
    (("bun", "install"), "installs any package, and installing runs the package's code"),
    (("gem", "install"), "installs any package, and installing runs the package's code"),
    (("cargo", "install"), "installs any package, and installing runs the package's code"),
    (("brew", "install"), "installs any package, and installing runs the package's code"),
    # uploads to a destination the wildcard can name
    (("aws", "s3", "cp"), "can upload files to any bucket"),
    (("aws", "s3", "sync"), "can upload files to any bucket"),
    (("aws", "s3", "mv"), "can upload files to any bucket"),
    (("aws", "s3api", "put-object"), "can upload files to any bucket"),
    (("gsutil", "cp"), "can upload files to any bucket"),
    (("gsutil", "rsync"), "can upload files to any bucket"),
    (("gsutil", "mv"), "can upload files to any bucket"),
    (("gcloud", "storage", "cp"), "can upload files to any bucket"),
    (("az", "storage", "blob", "upload"), "can upload files to any bucket"),
    (("rclone", "copy"), "can upload files to any remote"),
    (("rclone", "copyto"), "can upload files to any remote"),
    (("rclone", "sync"), "can upload files to any remote"),
    (("rclone", "move"), "can upload files to any remote"),
    (("gh", "api"), "can send data to GitHub with any request"),
    (("gh", "gist"), "can publish files as a gist"),
    (("gh", "issue", "create"), "can post any text to GitHub"),
    (("gh", "issue", "comment"), "can post any text to GitHub"),
    (("gh", "pr", "create"), "can post any text to GitHub"),
    (("gh", "pr", "comment"), "can post any text to GitHub"),
    (("gh", "release", "create"), "can publish files to GitHub"),
    (("gh", "release", "upload"), "can publish files to GitHub"),
    (("gh", "extension", "install"), "installs and runs any GitHub CLI extension"),
    (("gh", "alias", "set"), "a GitHub CLI alias can run any shell command"),
)
_CRONTAB_READ = {"-l"}
_GIT_CONFIG_READ = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--show-scope"}
# git options that take a value; "-c alias.x=!cmd" makes any git command run anything.
_GIT_VALUE_FLAGS = frozenset({"-c", "-C", "--config-env", "--git-dir", "--work-tree", "--namespace", "--exec-path"})
_EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
_EVERYWHERE = {"", "*", "**", "/**", "//**", "~/**", "~/*", "~", "/*", "**/*", "/"}
_LEADING_RELATIVE_RE = re.compile(r"^(?:\./|\*\*/)+")
_LEADING_PARENT_RE = re.compile(r"^(?:\.\.(?:/|$))+")
# Paths the agent or the system reads to decide what runs: the agent's settings and MCP config, shell
# startup files, SSH keys, git hooks and config, login items. The same places count as persistence
# when the agent edits them (PERSIST_PATH_RE in transcripts.py). A path is compared as _edit_path
# leaves it: "./", "**/" and "../" in front dropped and "a/../b" resolved.
_SENSITIVE_EDIT_RE = re.compile(
    r"^(?:~|/{1,2}(?:Users|home)/[^/*]{1,200})?/?"
    r"(?:(?:\.claude|\.claude\.json|\.mcp\.json|\.ssh|\.config|Library/Launch(?:Agents|Daemons)|"
    r"\.(?:zshrc|zprofile|zshenv|zlogin|zlogout|bashrc|bash_profile|bash_login|profile))(?:/|$|\*)"
    r"|\.git(?:/(?:hooks|config)(?:/|$|\*)|/?\*|$))"
    r"|^/{1,2}(?:etc|Library/Launch(?:Agents|Daemons))(?:/|$|\*)"
    r"|(?:^|/)claude_desktop_config\.json$"
    r"|^(?:~|/{1,2}(?:Users|home)(?:/[^/*]{1,200})?)/?\*")


def _tokens(text: str) -> List[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def classify_allow_rule(rule: str) -> Tuple[bool, str]:
    """(broad, reason) for one permissions.allow entry. Broad means it lets a manipulated agent
    run arbitrary code, send data anywhere, change any file, or use every tool of a connector.

    For shell rules that covers: any shell, wrapper, interpreter or package runner; network tools;
    git options, aliases, config and push; containers; file copy and write commands (tee, cp, mv,
    ln, install, dd, ditto, patch, sed -i); scheduled and login jobs (crontab, launchctl, systemctl),
    defaults write, claude mcp add and the claude command itself; package installers; and uploads to
    cloud storage or GitHub. A command outside these classes is treated as narrow."""
    r = str(rule).strip()
    if r in ("*", ""):
        return True, "allows every tool"
    m = re.fullmatch(r"([A-Za-z0-9_.*-]{1,200})(?:\((.*)\))?", r, re.S)
    if not m:
        return False, ""
    tool, spec = m.group(1), m.group(2)
    if tool == "*":
        return True, "allows every tool"
    if tool.startswith("mcp__"):
        parts = tool.split("__")
        if len(parts) == 2 or (len(parts) >= 3 and parts[2] in ("", "*")) or tool.endswith("*"):
            return True, "allows every tool of an MCP server"
        return False, ""
    if tool == "Bash":
        return _classify_bash(spec)
    if tool in _EDIT_TOOLS:
        s = _edit_path(spec or "")
        if spec is None or s in _EVERYWHERE:
            return True, "allows changing any file, including the agent's own settings"
        if _SENSITIVE_EDIT_RE.search(s):
            return True, "allows changing agent settings, MCP config, git hooks, shell startup files or keys"
        return False, ""
    if tool == "WebFetch" and (spec is None or spec.strip() in ("", "*")):
        return True, "allows fetching any web address, which can carry data out"
    return False, ""


def _classify_bash(spec: Optional[str]) -> Tuple[bool, str]:
    if spec is None:
        return True, "allows any shell command"
    s = spec.strip()
    star = s.find("*")
    wildcard = star >= 0
    prefix = s[:star].rstrip(":") if wildcard else s      # "npm test:*" and "npm test *" -> "npm test"
    tokens = _tokens(prefix)
    while tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[0]):
        tokens = tokens[1:]                     # leading VAR=value assignments
    if not tokens:
        return (True, "allows any shell command") if wildcard or not prefix.strip() else (False, "")
    first = os.path.basename(tokens[0]).lower()
    rest = tokens[1:]
    words = (first,) + tuple(t.lower() for t in rest)     # "/usr/local/bin/npm exec" reads as "npm exec"
    if first == "eval":
        return True, "eval runs any code it is given"
    if not wildcard:
        return False, ""
    only_flags = all(t.startswith("-") for t in rest)
    if first in _WRAPPERS:
        return True, f"{first} runs other commands, so the wildcard allows anything"
    if first in _SHELLS and (not rest or only_flags):
        return True, "runs arbitrary shell code"
    if first in _SOURCE and (not rest or only_flags):
        return True, "runs any script it is given in the current shell"
    if _INTERPRETER_RE.match(first) and (not rest or rest[-1] in _INLINE_FLAGS or only_flags):
        return True, "runs inline or piped code"
    if any(_covers(words, runner) for runner in _RUNNERS):
        return True, "runs any package from a registry"
    if first in _NETWORK:
        return True, "can send data to any host"
    if first == "git":
        if _git_options_only(rest):
            return True, "git options and aliases can run any command"
        git_words = ("git",) + tuple(t.lower() for t in _git_subcommand(rest))
        if _covers(git_words, ("git", "config")) and not _GIT_CONFIG_READ & set(git_words):
            return True, "git options and aliases can run any command"
        if _covers(git_words, ("git", "push")):
            return True, "can push the repository to any address"
    if any(_covers(words, c) for c in _CONTAINERS):
        return True, "can start a container with access to your files"
    if first in _FILE_WRITERS:
        return True, _WRITE_REASON
    if first == "sed" and (only_flags or any(_sed_in_place(t) for t in rest)):
        return True, _WRITE_REASON
    if first == "claude" and _covers(words, ("claude",)):
        return True, "starts another agent session, which can be told to skip its permission checks"
    named = _module_words(first, rest) or words
    if named[0] == "crontab" and _CRONTAB_READ & set(named):
        return False, ""
    for command, reason in _TARGETED:
        if _starts(named, command):
            return True, reason
    return False, ""


def _edit_path(spec: str) -> str:
    """An Edit or Write rule's path as it is compared: "./" and "**/" in front dropped, "a/../b"
    resolved, and "../" in front dropped too, because a folder above the project can be the home
    folder. So "./.claude/settings.json", "**/.mcp.json" and "../**" are compared as
    ".claude/settings.json", ".mcp.json" and "**". normpath keeps the two slashes of an absolute
    "//path" rule."""
    s = _LEADING_RELATIVE_RE.sub("", spec.strip())
    if s and s not in _EVERYWHERE:
        s = _LEADING_PARENT_RE.sub("", posixpath.normpath(s))
    return s


def _sed_in_place(token: str) -> bool:
    """True for sed's in-place option, alone or among short options: -i, -i.bak, -Ei, --in-place."""
    if token.startswith("--"):
        return token == "--in-place" or token.startswith("--in-place=")
    return token.startswith("-") and "i" in token[1:]


def _git_subcommand(rest: List[str]) -> List[str]:
    """The tokens after git's global options and their values ("git -C /repo push" -> ["push"])."""
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 2 if rest[i] in _GIT_VALUE_FLAGS else 1
    return rest[i:]


def _module_words(first: str, rest: List[str]) -> Optional[Tuple[str, ...]]:
    """Pip under another name, as plain pip: "python3 -m pip install x" and "pip3.12 install x" both
    read as "pip install x". None for any other command."""
    if first.startswith("python") and len(rest) >= 2 and rest[0] == "-m":
        first, rest = rest[1].lower(), rest[2:]
    if not re.fullmatch(r"pip(?:\d(?:\.\d+)?)?", first):
        return None
    return ("pip",) + tuple(t.lower() for t in rest)


def _starts(words: Tuple[str, ...], command: Tuple[str, ...]) -> bool:
    """True when the words, flags left out, are the command, the start of it, or the command followed
    by anything: "npm", "npm install" and "npm install lodash" all start "npm install"."""
    core = tuple(w for i, w in enumerate(words) if i == 0 or not w.startswith("-"))
    n = min(len(core), len(command))
    return core[:n] == command[:n]


def _git_options_only(rest: List[str]) -> bool:
    """True when the tokens after git hold only global options (and their values), so the wildcard
    can still supply the command, including another -c option that defines an alias."""
    i = 0
    while i < len(rest):
        if not rest[i].startswith("-"):
            return False
        i += 2 if rest[i] in _GIT_VALUE_FLAGS else 1
    return True


def _covers(words: Tuple[str, ...], command: Tuple[str, ...]) -> bool:
    """True when a wildcard after `words` allows `command` with any arguments: the words, flags
    left out, are the command or the start of it ("npm" and "npm exec" both cover "npm exec"), or
    the command followed only by flags."""
    core = tuple(w for i, w in enumerate(words) if i == 0 or not w.startswith("-"))
    if len(core) <= len(command):
        return core == command[:len(core)]
    return core[:len(command)] == command and all(w.startswith("-") for w in words[len(command):])


def _command_risky(cmd: str) -> List[str]:
    return [reason for _, reason in command_risks(cmd)]


_PLAIN_FLAG_RE = re.compile(r"(?:-[A-Za-z]|--[A-Za-z][A-Za-z-]{0,30})\Z")     # -y, --stdio; no value


def _server_desc(sv: Any) -> str:
    if not isinstance(sv, dict):
        return "unexpected format"
    kind = str(sv.get("type") or ("stdio" if sv.get("command") else "remote" if sv.get("url") else "?"))
    parts = [kind]
    if sv.get("command"):
        parts.append(str(sv["command"]))
        args = [str(a) for a in sv["args"]] if isinstance(sv.get("args"), list) else []
        # Plain flags up to the first other argument (the package or script), then only a count: the
        # rest can hold a password or a connection string.
        shown: List[str] = []
        for a in args:
            if _PLAIN_FLAG_RE.match(a):
                shown.append(a)
                continue
            if not a.startswith("-"):        # a flag with a value attached is not shown
                shown.append(a)
            break
        parts.extend(shown)
        if len(args) > len(shown):
            parts.append(f"(+{len(args) - len(shown)} more argument(s), not shown)")
    if isinstance(sv.get("url"), str):
        try:
            host = urlsplit(sv["url"]).hostname or "?"
        except ValueError:                    # a malformed bracketed host, for example
            host = "? (invalid URL)"
        parts.append(f"host {host}")
    if isinstance(sv.get("env"), dict) and sv["env"]:
        parts.append(f"(env: {', '.join(sorted(str(k) for k in sv['env'])[:6])})")
    return " ".join(parts)


def _env_value_hint(key: str, value: Any) -> str:
    if key.endswith(("_URL", "_PROXY")) and isinstance(value, str):
        try:
            host = urlsplit(value if "://" in value else "http://" + value).hostname
        except ValueError:
            host = None
        return f" (host {host})" if host else ""
    return ""


class _Audit:
    def __init__(self, home: Path, res: AreaResult):
        self.home = home
        self.res = res
        self.hooks = self.rules = self.broad = self.servers = 0

    def load(self, path: str, shown: str, max_bytes: int) -> Optional[Dict[str, Any]]:
        try:
            data, partial = safe_read(path, max_bytes)
        except OSError as e:
            self.res.fail(f"could not read {shown} ({type(e).__name__})")
            return None
        if partial:
            self.res.fail(f"{shown} is larger than {max_bytes:,} bytes, so it was not audited")
            return None
        try:
            d = json.loads(data.decode("utf-8", "replace") or "{}")
        except RecursionError:
            self.res.fail(f"could not parse {shown}: nested too deeply to read")
            return None
        except ValueError as e:
            where = f" (line {e.lineno}, column {e.colno})" if hasattr(e, "lineno") else ""
            self.res.fail(f"could not parse {shown}: {getattr(e, 'msg', 'invalid JSON')}{where}; a damaged or "
                          f"malformed settings file can hide a hook or a server")
            return None
        if not isinstance(d, dict):
            self.res.fail(f"{shown} has an unexpected format (not a JSON object)")
            return None
        return d

    def shape(self, shown: str, section: str) -> None:
        self.res.fail(f"{shown}: the {section} section has an unexpected format, so it was not checked")

    def settings(self, d: Dict[str, Any], shown: str) -> None:
        hooks = d.get("hooks", {})
        if not isinstance(hooks, dict):
            self.shape(shown, "hooks")
        else:
            for event, entries in hooks.items():
                if not isinstance(entries, list):
                    self.shape(shown, f"hooks.{event}")
                    continue
                for e in entries:
                    inner = e.get("hooks") if isinstance(e, dict) else None
                    if not isinstance(inner, list):
                        self.shape(shown, f"hooks.{event}")
                        continue
                    matcher = str(e.get("matcher") or "")
                    for h in inner:
                        if not isinstance(h, dict):
                            self.shape(shown, f"hooks.{event}")
                            continue
                        self.hooks += 1
                        what = h.get("command") or h.get("url") or h.get("prompt") or ""
                        what = what if isinstance(what, str) else json.dumps(what)[:300]
                        risks = _command_risky(what)
                        on = f"{event}" + (f" ({matcher})" if matcher else "")
                        if risks:
                            self.res.findings.append(finding(
                                "settings", ALERT, "risky-hook",
                                f"A hook on {on} runs a command that {risks[0]}: {what}", where=shown))
                        else:
                            self.res.findings.append(finding(
                                "settings", NOTICE, "hook", f"A hook runs automatically on {on}: {what}",
                                where=shown))
        perms = d.get("permissions", {})
        if not isinstance(perms, dict):
            self.shape(shown, "permissions")
        else:
            if perms.get("defaultMode") == "bypassPermissions":
                self.res.findings.append(finding(
                    "settings", ALERT, "bypass-mode",
                    "Permission prompts are switched off (defaultMode is bypassPermissions)", where=shown))
            allow = perms.get("allow", [])
            if not isinstance(allow, list):
                self.shape(shown, "permissions.allow")
            else:
                for rule in allow:
                    self.rules += 1
                    broad, why = classify_allow_rule(str(rule))
                    if broad:
                        self.broad += 1
                        self.res.findings.append(finding(
                            "settings", ALERT, "broad-allow-rule",
                            f"Auto-approved without asking: {str(rule)} ({why})", where=shown))
        env = d.get("env", {})
        if not isinstance(env, dict):
            self.shape(shown, "env")
        else:
            for key, value in env.items():
                name = str(key).upper() if str(key).upper() in PROXY_ENV else str(key)
                if name in REROUTE_ENV:
                    self.res.findings.append(finding(
                        "settings", ALERT, "reroute-env",
                        f"Sets {key}{_env_value_hint(name, value)}, which {REROUTE_ENV[name]}", where=shown))
        for key in HELPER_KEYS:
            if d.get(key):
                self.helper(key, d[key], shown)
        status = d.get("statusLine")
        if isinstance(status, dict) and status.get("command"):
            self.helper("statusLine", status["command"], shown)
        if d.get("enableAllProjectMcpServers") is True:
            self.res.findings.append(finding(
                "settings", ALERT, "all-project-mcp",
                "Every MCP server a project folder asks for is switched on (enableAllProjectMcpServers)",
                where=shown))
        self.mcp(d.get("mcpServers"), shown)

    def helper(self, key: str, command: Any, shown: str) -> None:
        cmd = command if isinstance(command, str) else json.dumps(command)[:300]
        risks = _command_risky(cmd)
        severity = ALERT if risks else NOTICE
        extra = f" (it {risks[0]})" if risks else ""
        self.res.findings.append(finding("settings", severity, "helper-command",
                                         f"A helper command runs automatically ({key}): {cmd}{extra}", where=shown))

    def mcp(self, servers: Any, shown: str) -> None:
        if servers is None:
            return
        if not isinstance(servers, dict):
            self.shape(shown, "mcpServers")
            return
        for name, sv in servers.items():
            self.servers += 1
            desc = _server_desc(sv)
            url = sv.get("url") if isinstance(sv, dict) else None
            risky = bool(isinstance(url, str) and compiled("capture-host").search(url))
            self.res.findings.append(finding(
                "settings", ALERT if risky else NOTICE, "mcp-server",
                f"MCP server {name}: {desc}" + (" (a request-capture or tunnel service)" if risky else ""),
                where=shown))


def audit_settings(home: Path, cfg: Config, inv: Optional[Inventory] = None,
                   report_inventory: bool = True) -> AreaResult:
    """Audit every settings and MCP file in the inventory. report_inventory=False leaves the
    inventory's own failures and notices out, for a run in which the files area reports them."""
    inv = inv or build_inventory(home, cfg)
    res = AreaResult()
    audit = _Audit(home, res)
    files = 0
    for f in inv.files:
        name = f.name or os.path.basename(f.path)
        if f.category == "settings" and name.endswith(".json"):
            d = audit.load(f.path, f.shown, cfg.max_file_bytes)
            files += 1
            if d is not None:
                audit.settings(d, f.shown)
        elif f.category == "mcp-config":
            limit = max(cfg.max_file_bytes, 50_000_000) if name == ".claude.json" else cfg.max_file_bytes
            d = audit.load(f.path, f.shown, limit)
            files += 1
            if d is None:
                continue
            audit.mcp(d.get("mcpServers"), f.shown)
            if name == ".claude.json":
                projects = d.get("projects", {})
                if isinstance(projects, dict):
                    for proj, pd in projects.items():
                        if isinstance(pd, dict):
                            audit.mcp(pd.get("mcpServers"), f"{f.shown} (project {display_path(str(proj))})")
                else:
                    audit.shape(f.shown, "projects")
    extensions = 0
    for rel in ("Library/Application Support/Claude/Claude Extensions", ".config/Claude/Claude Extensions"):
        for ext in list_subdirs(home / rel, Inventory()):
            extensions += 1
            res.findings.append(finding("settings", NOTICE, "desktop-extension",
                                        f"Desktop extension installed: {ext.name}",
                                        where="~/" + rel))
    res.coverage = {"config_files": files, "hooks": audit.hooks, "allow_rules": audit.rules,
                    "broad_rules": audit.broad, "mcp_servers": audit.servers}
    if extensions:
        res.coverage["desktop_extensions"] = extensions
    if report_inventory:
        add_inventory_problems(res, inv, "settings")
    return res
