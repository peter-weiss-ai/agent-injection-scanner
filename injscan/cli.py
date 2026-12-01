"""Command line: python3 -m injscan <command> [options].

Commands: scan-files, scan-transcripts, audit-settings, all, rules.
Exit codes: 0 clean, 1 findings, 2 error (including a part of the scan
that failed).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import json
import os
import re
import shutil
import signal
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from . import __version__
from .config import ConfigError, is_text, load_config
from .inventory import build_inventory, scan_files
from .report import EXIT_CLEAN, EXIT_ERROR, Report, safe_line, to_json, to_text
from .rules import HIDDEN_TEXT_ID, RULES
from .settings_audit import audit_settings
from .transcripts import parse_ts, scan_transcripts

MAX_PACKED_BYTES = 20_000_000
MAX_PACKED_FILES = 500


class UsageError(Exception):
    """A mistake in how the command was called; printed without a traceback."""


class Stopped(BaseException):
    """Raised by the SIGTERM handler, so a killed run still removes its temporary demo home (the
    cleanup in run() is a finally block) and exits 2 instead of looking clean."""


def _on_sigterm(signum, frame) -> None:
    raise Stopped()


# ---------------------------------------------------------------------------
# Packed homes: a fake home folder stored as one JSON file

def _content_bytes(content: object) -> Optional[bytes]:
    """The bytes of one packed file, or None when the content has an unsupported form."""
    if isinstance(content, str):
        return content.encode("utf-8")
    if isinstance(content, list):
        return "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in content).encode("utf-8")
    if isinstance(content, dict) and isinstance(content.get("rot13"), str):
        return codecs.decode(content["rot13"], "rot13").encode("utf-8")
    if isinstance(content, dict) and isinstance(content.get("base64"), str):
        return base64.b64decode(content["base64"], validate=True)
    return None


def unpack_home(packed: Path, dest: Path) -> None:
    """Write the files of a packed home (JSON: {"files": {relative path: content}}) under dest.

    Content is a string (text), a list (each item written as one JSON line),
    {"rot13": "..."} (text stored ROT13-encoded, so the planted samples of the
    demo home are not read as instructions by an agent that opens the file),
    or {"base64": "..."} (binary). Paths must be relative and stay inside dest.
    """
    if packed.stat().st_size > MAX_PACKED_BYTES:
        raise UsageError(f"packed home is larger than {MAX_PACKED_BYTES:,} bytes: {packed}")
    try:
        data = json.loads(packed.read_text(encoding="utf-8"))
    except RecursionError:
        raise UsageError(f"packed home {packed} is nested too deeply to read") from None
    except ValueError as e:                  # includes text that is not UTF-8
        raise UsageError(f"packed home {packed} is not valid JSON: {getattr(e, 'msg', e)}") from None
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict) or len(files) > MAX_PACKED_FILES:
        raise UsageError(f"packed home {packed} must have a 'files' object with at most {MAX_PACKED_FILES} entries")
    root = os.path.realpath(dest)
    for rel, content in files.items():
        if (not isinstance(rel, str) or not rel or rel.startswith(("/", "~")) or "\\" in rel or "\x00" in rel
                or any(part in ("", ".", "..") for part in rel.split("/")) or len(rel) > 300
                or not is_text(rel)):
            raise UsageError(f"packed home {packed}: invalid path {rel!r}")
        target = os.path.realpath(os.path.join(root, rel))
        if not target.startswith(root + os.sep):
            raise UsageError(f"packed home {packed}: path leaves the home folder: {rel!r}")
        try:
            raw = _content_bytes(content)
        except UnicodeEncodeError:           # a lone surrogate, written as an escape in the JSON
            raise UsageError(f"packed home {packed}: {rel!r} holds text that is not valid Unicode") from None
        except RecursionError:
            raise UsageError(f"packed home {packed}: {rel!r} is nested too deeply to write") from None
        except (binascii.Error, ValueError):
            raise UsageError(f"packed home {packed}: {rel!r} is not valid base64") from None
        if raw is None:
            raise UsageError(f"packed home {packed}: unsupported content for {rel!r}")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(raw)


# ---------------------------------------------------------------------------
# Options

_REL_RE = re.compile(r"^(\d{1,5})\s*([dhm])$")


def parse_since(value: Optional[str], now: Optional[datetime] = None) -> Optional[datetime]:
    """--since: an ISO date or date-time (UTC unless it has an offset), or a span such as 7d, 12h, 30m."""
    if value is None:
        return None
    m = _REL_RE.match(value.strip())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"d": timedelta(days=n), "h": timedelta(hours=n), "m": timedelta(minutes=n)}[unit]
        return (now or datetime.now(timezone.utc)) - delta
    t = parse_ts(value)
    if t is None:
        raise UsageError(f"--since must be a date such as 2025-06-01, a date-time, or a span such as 7d; "
                         f"got {value!r}")
    return t


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", metavar="PATH",
                        help="home folder to scan instead of your own, or a packed home .json file "
                             "(used by the tests and the demo)")
    common.add_argument("--config", metavar="FILE", help="JSON settings file (see config.example.json)")
    common.add_argument("--json", action="store_true", help="print the report as JSON")
    tr = argparse.ArgumentParser(add_help=False)
    tr.add_argument("--since", metavar="WHEN",
                    help="only transcript entries at or after this time: 2025-06-01, an ISO date-time, or 7d / 12h "
                         "(with --state, older entries are passed over for good)")
    tr.add_argument("--state", metavar="FILE",
                    help="remember offsets between runs in this file, so the next run reads only new entries; "
                         "it must be a new file or one injscan wrote, and any other file is left untouched")

    p = argparse.ArgumentParser(
        prog="python3 -m injscan",
        description="Read-only scanner for prompt-injection text, hidden characters and risky follow-on "
                    "actions in the files a coding agent (Claude Code) loads and in its session transcripts. "
                    "Exit codes: 0 clean, 1 findings, 2 error.")
    p.add_argument("--version", action="version", version=f"injscan {__version__}")
    sub = p.add_subparsers(dest="command", metavar="command")
    sub.add_parser("scan-files", parents=[common], help="scan instruction, memory, skill, plugin and settings files",
                   description="Find the files the agent reads on its own and scan them for text aimed at an AI.")
    sub.add_parser("scan-transcripts", parents=[common, tr], help="scan session transcripts",
                   description="Scan outside content in session transcripts and list outbound actions.")
    sub.add_parser("audit-settings", parents=[common], help="audit hooks, permissions, env and MCP servers",
                   description="Report hooks, bypass mode, broad auto-approve rules, rerouting variables, "
                               "helper commands and MCP servers. Nothing is changed.")
    sub.add_parser("all", parents=[common, tr], help="all three scans",
                   description="Run scan-files, audit-settings and scan-transcripts.")
    sub.add_parser("rules", help="list the rule pack", description="List the 12 rules and the hidden-text detector.")
    return p


def _rules_text() -> str:
    lines = [f"{'#':>2}  {'id':<22} {'tier':<7} label"]
    for r in RULES:
        lines.append(f"{r.number:>2}  {r.id:<22} {r.tier:<7} {r.label}")
    lines.append(f"{'-':>2}  {HIDDEN_TEXT_ID:<22} {'strong':<7} Hidden characters that can carry instructions")
    return "\n".join(lines) + "\n"


def _resolve_home(arg: Optional[str], tmp: List[str]) -> Tuple[Path, str]:
    if arg is None:
        return Path.home(), "~"
    p = Path(arg).expanduser()
    if p.is_file() and p.suffix == ".json":
        folder = tempfile.mkdtemp(prefix="injscan-home-")
        tmp.append(folder)
        unpack_home(p, Path(folder))
        return Path(os.path.realpath(folder)), arg
    if not p.is_dir():
        raise UsageError(f"home folder not found: {arg}")
    return Path(os.path.realpath(p)), arg


def run(argv: Optional[Sequence[str]] = None, out=None) -> int:
    out = out or sys.stdout
    parser = _parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(out)
        return EXIT_ERROR
    if args.command == "rules":
        out.write(_rules_text())
        return EXIT_CLEAN
    tmp: List[str] = []
    try:
        cfg = load_config(args.config)
        since = parse_since(getattr(args, "since", None))
        home, label = _resolve_home(args.home, tmp)
        report = Report(args.command, label)
        if args.command in ("scan-files", "audit-settings", "all"):
            inv = build_inventory(home, cfg)
            if args.command in ("scan-files", "all"):
                report.areas["files"] = scan_files(home, cfg, inv)
            if args.command in ("audit-settings", "all"):
                # In "all" the files area already reports the inventory's own problems.
                report.areas["settings"] = audit_settings(home, cfg, inv, report_inventory=args.command != "all")
        if args.command in ("scan-transcripts", "all"):
            report.areas["transcripts"] = scan_transcripts(home, cfg, since, getattr(args, "state", None))
        out.write(to_json(report) + "\n" if args.json else to_text(report))
        return report.exit_code()
    except (ConfigError, UsageError) as e:
        print(f"injscan: error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as e:
        print(f"injscan: error: {safe_line(e.strerror or e, 160)}: {safe_line(getattr(e, 'filename', '') or '', 200)}",
              file=sys.stderr)
        return EXIT_ERROR
    except Exception as e:                   # last resort: a scan that stopped early must not look clean
        print(f"injscan: error: unexpected {type(e).__name__} ({safe_line(e, 160, defang_links=False)}); "
              f"the scan stopped and no report was printed", file=sys.stderr)
        return EXIT_ERROR
    finally:
        for folder in tmp:
            shutil.rmtree(folder, ignore_errors=True)


def main() -> None:
    # A report can quote text in any script; on a console or file whose encoding cannot show it
    # (cp1252 on Windows, for example), print an escape instead of stopping with an error.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="backslashreplace")
            except (ValueError, OSError):
                pass
    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):                # not the main thread, or no such signal here
        pass
    try:
        code = run()
    except (KeyboardInterrupt, Stopped):
        print("injscan: interrupted; nothing was reported", file=sys.stderr)
        code = EXIT_ERROR
    sys.exit(code)
