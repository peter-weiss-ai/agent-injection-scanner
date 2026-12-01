"""Settings: defaults, loading from a JSON file, and validation.

Defaults are strict. Every exemption (local tools, ignored session folders,
paths tracked but not scanned, rules ignored in agent files, disabled
rules, skipped attachment types, your own addresses) is empty, so nothing
is skipped unless you say so. config.example.json lists every key.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .rules import HIDDEN_TEXT_ID, RULE_IDS


class ConfigError(ValueError):
    """A configuration file that cannot be used; the message says why."""


@dataclass(frozen=True)
class Config:
    # Where to look for project-level agent files (CLAUDE.md, AGENTS.md, .claude/, .mcp.json).
    project_roots: Tuple[str, ...] = ("~",)
    project_max_depth: int = 6
    prune_dirs: Tuple[str, ...] = (".git", "node_modules", "__pycache__", "site-packages", ".venv", "venv")
    # Media folders, the bin and package caches hold no agent files; skipping them also keeps the walk
    # out of folders the operating system asks permission for.
    prune_paths: Tuple[str, ...] = ("~/Library", "~/.Trash", "~/.cache", "~/Pictures", "~/Music", "~/Movies",
                                    "~/.npm", "~/.cargo", "~/.rustup", "~/.gradle", "~/.m2", "~/.nvm", "~/.pyenv",
                                    "~/go/pkg")
    max_walk_entries: int = 200_000
    # Size limits.
    max_file_bytes: int = 5_000_000
    max_scan_chars: int = 16_000_000
    # Transcripts.
    escalation_window_minutes: int = 60
    own_addresses: Tuple[str, ...] = ()
    # Exemptions: all empty by default.
    local_tools: Tuple[str, ...] = ()
    ignore_session_cwds: Tuple[str, ...] = ()
    skip_scan_paths: Tuple[str, ...] = ()
    agent_file_ignore_rules: Tuple[str, ...] = ()
    disabled_rules: Tuple[str, ...] = ()
    skip_attachment_types: Tuple[str, ...] = ()


_INT_LIMITS = {
    "project_max_depth": (0, 50),
    "max_walk_entries": (1, 50_000_000),
    "max_file_bytes": (1_000, 2_000_000_000),
    "max_scan_chars": (1_000_000, 2_000_000_000),
    "escalation_window_minutes": (1, 7 * 24 * 60),
}
_RULE_LISTS = ("agent_file_ignore_rules", "disabled_rules")
MAX_CONFIG_BYTES = 1_000_000


def is_text(s: str) -> bool:
    """False for a string that cannot be written as UTF-8 (one holding a lone surrogate)."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def config_from_dict(data: Dict[str, Any]) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("the configuration must be a JSON object")
    known = {f.name for f in fields(Config)}
    values = {}
    for key, value in data.items():
        if key.startswith("_"):
            continue                                     # comments
        if key not in known:
            raise ConfigError(f"unknown setting {key!r}; known settings: {', '.join(sorted(known))}")
        if key in _INT_LIMITS:
            lo, hi = _INT_LIMITS[key]
            if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
                raise ConfigError(f"{key} must be a whole number from {lo} to {hi}")
            values[key] = value
            continue
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise ConfigError(f"{key} must be a list of non-empty strings")
        if not all(is_text(v) for v in value):
            raise ConfigError(f"{key} holds a string that is not valid Unicode (a lone surrogate escape)")
        if key in _RULE_LISTS:
            bad = [v for v in value if v not in RULE_IDS and v != HIDDEN_TEXT_ID]
            if bad:
                raise ConfigError(f"{key} names unknown rule id(s): {', '.join(bad)}; "
                                  f"run 'python3 -m injscan rules' to list them")
        values[key] = tuple(value)
    return replace(Config(), **values)


def load_config(path: Optional[str]) -> Config:
    """Read a JSON configuration file, or return the defaults when path is None."""
    if path is None:
        return Config()
    p = Path(path).expanduser()
    try:
        if not p.is_file():
            raise ConfigError(f"configuration file not found: {path}")
        if p.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"configuration file is larger than {MAX_CONFIG_BYTES:,} bytes: {path}")
        raw = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"configuration file {path} is not UTF-8 text") from None
    except OSError as e:
        raise ConfigError(f"cannot read configuration file {path}: {e.strerror or e}") from None
    try:
        data = json.loads(raw)
    except RecursionError:
        raise ConfigError(f"configuration file {path} is nested too deeply to read") from None
    except ValueError as e:
        msg = getattr(e, "msg", str(e))
        where = f" (line {e.lineno}, column {e.colno})" if hasattr(e, "lineno") else ""
        raise ConfigError(f"configuration file {path} is not valid JSON: {msg}{where}") from None
    return config_from_dict(data)


def expand(path: str, home: Path) -> Path:
    """Expand a leading ~ against the scanned home (not the real one), so a fake home stays self-contained."""
    if path == "~":
        return home
    if path.startswith("~/"):
        return home / path[2:]
    return Path(path)


def is_within(path: str, folder: str) -> bool:
    """True when path is folder or inside it (plain string comparison of normalized paths)."""
    p = os.path.normpath(path)
    f = os.path.normpath(folder)
    return p == f or p.startswith(f.rstrip(os.sep) + os.sep)
