"""Which files a coding agent reads or obeys on its own, and the content scan of those files.

The layout follows Claude Code's agent folder (~/.claude) and project
conventions: instruction files, memory, skills, agents, commands, hooks,
scheduled-task prompts, plugins, settings and MCP configuration. Project
roots, depth and limits come from the configuration.

Safety rules for reading: only regular files are opened (a named pipe cannot
make the scan hang), and a file larger than max_file_bytes is read at its
start and end only, which the report says. An agent file that is a symbolic
link to a regular file (a dotfiles setup often links CLAUDE.md or
settings.json) is read through the link, because the agent follows it too,
and is shown as "link -> target".

Links to folders: where the agent looks for its files (under the agent folder,
the projects folder and each project folder in it included, or a project's
.claude folder), a link to a folder is followed, because the
agent follows it too, as long as its target is inside the home folder, the
agent folder or a configured project root; nested links are followed up to
MAX_LINK_HOPS deep and a folder is walked once. Other links to folders under
the project roots are counted, not followed.

Imports: an instruction file can pull in other files with "@path" lines,
which the agent loads with it (up to five hops). The targets are scanned as
instruction files, with the same limits.

Fail closed: a folder under the agent folder that cannot be read, a walk that
runs out of its entry budget, a link to a folder under the agent folder that
leaves the allowed folders, an import that cannot be read or leaves them, and
an instruction file with more imports than MAX_IMPORTS_PER_FILE are failed
areas (exit code 2).
"""
from __future__ import annotations

import os
import re
import stat
from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .config import Config, expand, is_within
from .engine import TextScan, line_of, reported_paragraphs, scan_text, weak_pair_paragraph
from .report import ALERT, NOTICE, AreaResult, display_path, finding
from .text import stray_invisibles

TEXT_EXTS = frozenset({".md", ".markdown", ".mdx", ".txt", ".json", ".jsonc", ".jsonl", ".yaml", ".yml", ".toml",
                       ".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts", ".xml", ".html", ".htm",
                       ".ini", ".cfg", ".conf", ".rules", ""})
INSTRUCTION_NAMES = frozenset({"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"})
AGENT_SUBDIRS = {"agents": "agents", "commands": "commands", "skills": "skills", "hooks": "hooks",
                 "output-styles": "instructions", "rules": "instructions"}
CATEGORIES = ("instructions", "memory", "skills", "agents", "commands", "hooks", "scheduled-tasks", "plugins",
              "settings", "mcp-config")
DESKTOP_CONFIGS = ("Library/Application Support/Claude/claude_desktop_config.json",
                   ".config/Claude/claude_desktop_config.json")
MAX_EXAMPLES = 3
MAX_LINK_HOPS = 5          # links to folders inside folders reached through a link, at most this deep
MAX_IMPORT_HOPS = 5        # the agent follows imports in instruction files up to five hops
MAX_PLACES = 5             # alerts per agent file; further places are summed up in a notice
# How each category reads in a sentence, with its article.
FILE_KIND = {"instructions": "an instructions file", "memory": "a memory file", "skills": "a skill file",
             "agents": "an agent definition", "commands": "a command file", "hooks": "a hook file",
             "scheduled-tasks": "a scheduled-task prompt", "plugins": "a plugin file",
             "settings": "a settings file", "mcp-config": "an MCP config file"}
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# "@path" at the start of a line or after a space or bracket, outside code; a trailing full stop or comma
# is punctuation, not part of the path.
_IMPORT_RE = re.compile(r"(?<![^\s(\[])@((?:~/|\.{1,2}/|/)?[A-Za-z0-9_.~-][^\s`'\"()<>\[\]{}]{0,500})")
_FENCE_RE = re.compile(r"[ \t]{0,3}(`{3,}|~{3,})")
_CODE_SPAN_RE = re.compile(r"`+[^`\n]{0,2000}`+")
MAX_IMPORTS_PER_FILE = 200


class NotRegularFile(OSError):
    pass


def safe_read(path: str, max_bytes: int) -> Tuple[bytes, bool]:
    """Read a regular file without following a final symlink or blocking on a pipe.

    Returns (data, partial). A file over max_bytes is read as its first and
    last max_bytes // 2 bytes joined by a newline, and partial is True.
    """
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularFile(f"not a regular file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as f:
            if st.st_size <= max_bytes:
                return f.read(max_bytes), False
            half = max_bytes // 2
            head = f.read(half)
            f.seek(max(st.st_size - half, half))
            tail = f.read(half)
            return head + b"\n" + tail, True
    finally:
        os.close(fd)


@dataclass
class AgentFile:
    path: str            # what is opened: the file itself, or the target of a link
    shown: str           # for reports: ~/..., or "link -> target"
    category: str
    size: int
    scan: bool = True
    why_not: str = ""
    name: str = ""       # the file name the agent sees (the link's own name for a link)
    link: bool = False
    seen_as: str = ""    # the path the agent opens, through any links; imports are relative to its folder


@dataclass
class Inventory:
    files: List[AgentFile] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)          # reported as notices
    failures: List[str] = field(default_factory=list)       # reported as failed areas
    skipped_symlinks: int = 0
    unreadable_dirs: int = 0
    folder_links: List[str] = field(default_factory=list)   # links to project .claude folders not followed
    folder_links_followed: int = 0
    imports_followed: int = 0
    imports_not_found: int = 0

    def by_category(self) -> Dict[str, int]:
        counts = {c: 0 for c in CATEGORIES}
        for f in self.files:
            counts[f.category] = counts.get(f.category, 0) + 1
        return {k: v for k, v in counts.items() if v}


class FolderWalker:
    def __init__(self, inv: Inventory, budget: int):
        self.inv = inv
        self.budget = budget
        self.exhausted = False
        self.unreadable: List[str] = []

    def walk(self, root: Path, max_depth: int, prune_names: Set[str] = frozenset(),
             prune_paths: Set[str] = frozenset(),
             links: Optional[List[Tuple[str, Tuple[str, ...]]]] = None,
             follow_root: bool = False, start_rel: Tuple[str, ...] = ()) -> Iterator[Tuple[str, Tuple[str, ...]]]:
        """Yield (file path, folder names relative to the walk's first root) for regular files,
        breadth-first, sorted.

        Breadth-first means that if the entry budget runs out, it runs out in the deepest folders
        (package caches and the like), not before shallow project folders were seen. Symbolic
        links are never followed here; they are counted, or handed to the caller in `links` with
        the folder names of the folder they are in. follow_root=True walks a root that is itself a
        link to a folder (the caller decided to follow it); start_rel is that folder's own place
        below the first root, so depth and folder names stay those of the agent's view.
        """
        try:
            st = os.lstat(root)
            if stat.S_ISLNK(st.st_mode) and follow_root:
                st = os.stat(root)
        except (FileNotFoundError, NotADirectoryError):
            return                                   # nothing there: not a gap
        except OSError:
            self.inv.unreadable_dirs += 1            # there, but not ours to read
            self.unreadable.append(str(root))
            return
        if stat.S_ISLNK(st.st_mode):
            if links is not None:
                links.append((str(root), start_rel))
            else:
                self.inv.skipped_symlinks += 1
            return
        if not stat.S_ISDIR(st.st_mode):
            return
        queue: "deque[Tuple[str, Tuple[str, ...]]]" = deque([(str(root), start_rel)])
        while queue:
            folder, rel = queue.popleft()
            try:
                with os.scandir(folder) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                self.inv.unreadable_dirs += 1
                self.unreadable.append(folder)
                continue
            subdirs = []
            for e in entries:
                if self.budget <= 0:
                    self.exhausted = True
                    return
                self.budget -= 1
                try:
                    if e.path in prune_paths:
                        continue
                    if e.is_symlink():
                        if links is not None:
                            links.append((e.path, rel))
                        else:
                            self.inv.skipped_symlinks += 1
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if (e.name in prune_names or len(rel) + 1 > max_depth
                                or (e.name == "worktrees" and rel and rel[-1] == ".claude")):
                            continue
                        subdirs.append((e.path, rel + (e.name,)))
                    elif e.is_file(follow_symlinks=False):
                        yield e.path, rel
                except OSError:
                    continue
            queue.extend(subdirs)


def list_subdirs(folder: Path, inv: Inventory, unreadable: Optional[List[str]] = None,
                 links: Optional[List[Path]] = None) -> List[Path]:
    """Real (non-symlink) sub-folders of a folder, sorted by name. A folder that exists but cannot
    be listed is added to `unreadable` when a list is given; links to folders are added to `links`
    when a list is given, and counted as skipped otherwise."""
    out = []
    try:
        with os.scandir(folder) as it:
            for e in sorted(it, key=lambda e: e.name):
                if e.is_symlink():
                    if links is not None and _is_folder_link(e.path):
                        links.append(Path(e.path))
                    else:
                        inv.skipped_symlinks += 1
                elif e.is_dir(follow_symlinks=False):
                    out.append(Path(e.path))
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError:
        if unreadable is not None:
            unreadable.append(str(folder))
    return out


def _project_category(name: str, rel: Tuple[str, ...]) -> Optional[str]:
    """Category of a file found under a project root, or None if agents do not load it."""
    if name in INSTRUCTION_NAMES:
        return "instructions"
    if name == ".mcp.json":
        return "mcp-config"
    if ".claude" in rel:
        i = len(rel) - 1 - rel[::-1].index(".claude")
        below = rel[i + 1:]
        if not below:
            if name.startswith("settings") and name.endswith(".json"):
                return "settings"
            return None
        return AGENT_SUBDIRS.get(below[0])
    return None


def _is_folder_link(path: str) -> bool:
    return os.path.islink(path) and os.path.isdir(path)


def _prose(text: str) -> str:
    """The text outside fenced code blocks and inline code, where the agent does not read imports."""
    out, fence = [], ""
    for line in text.splitlines():
        m = _FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = ""
            continue
        if m:
            fence = m.group(1)
            continue
        out.append(_CODE_SPAN_RE.sub(" ", line))
    return "\n".join(out)


def import_paths(text: str) -> Tuple[List[str], bool]:
    """The "@path" imports of an instruction file, in order, without trailing punctuation, and whether
    there were more than MAX_IMPORTS_PER_FILE (only that many are returned)."""
    out: List[str] = []
    for m in _IMPORT_RE.finditer(_prose(text)):
        spec = m.group(1).rstrip(".,;:!?")
        if spec and spec not in out:
            if len(out) >= MAX_IMPORTS_PER_FILE:
                return out, True
            out.append(spec)
    return out, False


def build_inventory(home: Path, cfg: Config) -> Inventory:
    inv = Inventory()
    agent_walker = FolderWalker(inv, cfg.max_walk_entries)
    agent_dir = home / ".claude"
    seen: Set[str] = set()
    # Folders a link may lead into: the home, the agent folder (which may itself be a link) and the
    # project roots the user configured.
    allowed = [os.path.realpath(str(home)), os.path.realpath(str(agent_dir))]
    allowed += [os.path.realpath(str(expand(r, home))) for r in cfg.project_roots]
    followed: Set[str] = set()                      # real folders already walked through a link
    agent_link_problems: List[str] = []             # links under the agent folder that were not followed
    project_link_problems: List[str] = []

    def inside_allowed(real: str) -> bool:
        return any(is_within(real, a) for a in allowed)

    def link_allowed(path: str) -> bool:
        """True for a link to a folder inside the allowed folders; one that leads outside them is
        recorded as a problem (a failed area)."""
        real = os.path.realpath(path)
        if inside_allowed(real):
            return True
        inv.skipped_symlinks += 1
        agent_link_problems.append(f"{display_path(path, home)} -> {display_path(real, home)}")
        return False

    def add(path: str, category: str, scan: bool = True, why_not: str = "", imported_by: str = "",
            any_type: bool = False) -> Optional[AgentFile]:
        try:
            st = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            agent_walker.unreadable.append(path)    # its folder cannot be read
            return None
        link = stat.S_ISLNK(st.st_mode)
        target = os.path.realpath(path)
        if link:
            try:
                st = os.stat(target)
            except OSError:
                inv.skipped_symlinks += 1          # a broken link: the agent cannot read it either
                return None
            if stat.S_ISDIR(st.st_mode):
                inv.skipped_symlinks += 1          # a folder where a file belongs: nothing to read
                return None
        if not stat.S_ISREG(st.st_mode) or target in seen:
            return None
        seen.add(target)
        own = display_path(os.path.normpath(path), home)
        # Shown through the link: a file link, or a file inside a folder reached through a link.
        shown = f"{own} -> {display_path(target, home)}" if target != os.path.normpath(path) else own
        if scan and any(fnmatch(own, pat) or fnmatch(display_path(target, home), pat)
                        for pat in cfg.skip_scan_paths):
            scan, why_not = False, "listed in skip_scan_paths"
        name = os.path.basename(path)
        if scan and not any_type and Path(name).suffix.lower() not in TEXT_EXTS:
            scan, why_not = False, "not a text file type"
        if imported_by:
            shown += f" (imported by {imported_by})"
        f = AgentFile(target if link else os.path.normpath(path), shown, category, st.st_size, scan, why_not, name,
                      link, os.path.normpath(path))
        inv.files.append(f)
        return f

    def walk_agent(sub: Path, depth: int, category: str, prune: Set[str] = frozenset(),
                   start_rel: Tuple[str, ...] = (), hops: int = 0) -> None:
        links: List[Tuple[str, Tuple[str, ...]]] = []
        if hops == 0 and not os.path.islink(sub):
            followed.add(os.path.realpath(sub))     # a link back to this folder is a loop, not a new folder
        for p, _ in agent_walker.walk(sub, depth, prune, links=links, follow_root=hops > 0, start_rel=start_rel):
            add(p, category)
        for p, rel in links:
            if not _is_folder_link(p):
                add(p, category)
                continue
            # The walk's own root, when it is a link, keeps its place; any other link is one level down.
            own_rel = rel if p == str(sub) else rel + (os.path.basename(p),)
            if len(own_rel) > depth:
                inv.skipped_symlinks += 1          # deeper than the walk goes, like a real folder there
                continue
            real = os.path.realpath(p)
            if not inside_allowed(real):
                inv.skipped_symlinks += 1
                agent_link_problems.append(f"{display_path(p, home)} -> {display_path(real, home)}")
            elif real in followed:
                inv.skipped_symlinks += 1          # walked already, through this link or another
            elif hops >= MAX_LINK_HOPS:
                inv.skipped_symlinks += 1
                agent_link_problems.append(f"{display_path(p, home)} (links nested more than {MAX_LINK_HOPS} deep)")
            else:
                followed.add(real)
                inv.folder_links_followed += 1
                walk_agent(Path(p), depth, category, prune, own_rel, hops + 1)

    # The agent's own folder.
    add(str(agent_dir / "CLAUDE.md"), "instructions")
    for name in ("settings.json", "settings.local.json"):
        add(str(agent_dir / name), "settings")
    for sub, category in AGENT_SUBDIRS.items():
        walk_agent(agent_dir / sub, 8, category, {".git", "node_modules"})
    walk_agent(agent_dir / "scheduled-tasks", 4, "scheduled-tasks")
    walk_agent(agent_dir / "plugins", 10, "plugins", {".git", "node_modules", "__pycache__"})
    # The projects folder and the project folders in it may be links too (moved to another disk,
    # for example): followed when they stay inside the allowed folders, a failed area otherwise.
    projects = agent_dir / "projects"
    projects_linked = os.path.islink(projects)
    if not projects_linked or link_allowed(str(projects)):
        inv.folder_links_followed += projects_linked
        slug_links: List[Path] = []
        for slug in list_subdirs(projects, inv, agent_walker.unreadable, slug_links):
            walk_agent(slug / "memory", 6, "memory")
        for slug in slug_links:
            if link_allowed(str(slug)):
                inv.folder_links_followed += 1
                walk_agent(slug / "memory", 6, "memory")

    # Files in the home folder itself.
    add(str(home / "CLAUDE.md"), "instructions")
    add(str(home / "AGENTS.md"), "instructions")
    add(str(home / ".mcp.json"), "mcp-config")
    add(str(home / ".claude.json"), "mcp-config", False, "audited for MCP servers only (it also holds prompt history)")
    for rel_path in DESKTOP_CONFIGS:
        add(str(home / rel_path), "mcp-config", False, "audited for MCP servers only")

    # Project roots: a separate entry budget, so a large home cannot use up the agent folder's.
    project_walker = FolderWalker(inv, cfg.max_walk_entries)
    prune_paths = {os.path.normpath(str(expand(p, home))) for p in cfg.prune_paths}
    prune_paths.add(os.path.normpath(str(agent_dir)))

    def walk_project(root: Path, start_rel: Tuple[str, ...] = (), hops: int = 0) -> None:
        links: List[Tuple[str, Tuple[str, ...]]] = []
        for p, rel in project_walker.walk(root, cfg.project_max_depth, set(cfg.prune_dirs), prune_paths, links,
                                          follow_root=hops > 0, start_rel=start_rel):
            category = _project_category(os.path.basename(p), rel)
            if category:
                add(p, category)
        for p, rel in links:
            name = os.path.basename(p)
            if not _is_folder_link(p):
                category = _project_category(name, rel)
                if category:
                    add(p, category)
                else:
                    inv.skipped_symlinks += 1
                continue
            if p == str(root) and not start_rel and hops == 0:
                # A configured project root that is itself a link: the user named it, so walk it.
                walk_project(root, (), 1)
                continue
            own_rel = rel + (name,)
            if name != ".claude" and ".claude" not in rel:
                inv.skipped_symlinks += 1          # an ordinary folder link: counted, not followed
                continue
            real = os.path.realpath(p)
            if len(own_rel) > cfg.project_max_depth or real in followed:
                inv.skipped_symlinks += 1
            elif not inside_allowed(real) or hops >= MAX_LINK_HOPS:
                inv.skipped_symlinks += 1
                project_link_problems.append(display_path(p, home))
            else:
                followed.add(real)
                inv.folder_links_followed += 1
                walk_project(Path(p), own_rel, hops + 1)

    for root in cfg.project_roots:
        walk_project(expand(root, home))

    import_problems, too_many_imports = _follow_imports(inv, home, cfg, add, inside_allowed)

    if agent_walker.unreadable:
        inv.failures.append(f"{len(agent_walker.unreadable)} place(s) where the agent keeps its files could not be "
                            f"read, so the agent files there were not scanned (for example "
                            f"{display_path(agent_walker.unreadable[0], home)})")
    if agent_walker.exhausted:
        inv.failures.append(f"the agent folder walk stopped after {cfg.max_walk_entries:,} entries "
                            f"(max_walk_entries), so some agent files were not scanned")
    if agent_link_problems:
        examples = ", ".join(agent_link_problems[:MAX_EXAMPLES])
        inv.failures.append(f"{len(agent_link_problems)} link(s) to folders where the agent looks for its files were "
                            f"not followed, because they lead outside the home folder and the project roots or "
                            f"nest too deeply, so the files inside them were not scanned ({examples}); add the "
                            f"target's folder to project_roots to scan it")
    if import_problems:
        examples = ", ".join(import_problems[:MAX_EXAMPLES])
        inv.failures.append(f"{len(import_problems)} import(s) in instruction files could not be scanned ({examples}); "
                            f"an import outside the home folder is scanned once its folder is in project_roots")
    if too_many_imports:
        examples = ", ".join(too_many_imports[:MAX_EXAMPLES])
        inv.failures.append(f"{len(too_many_imports)} instruction file(s) have more than {MAX_IMPORTS_PER_FILE} "
                            f"imports, and only the first {MAX_IMPORTS_PER_FILE} were followed, so the rest were "
                            f"not scanned ({examples})")
    if project_walker.exhausted:
        inv.failures.append(f"the project folder walk stopped after {cfg.max_walk_entries:,} entries "
                            f"(max_walk_entries), so agent files in the rest of the project roots were not "
                            f"scanned; narrow project_roots, add prune_paths or raise the limit")
    if project_walker.unreadable:
        examples = ", ".join(display_path(p, home) for p in project_walker.unreadable[:MAX_EXAMPLES])
        inv.notes.append(f"{len(project_walker.unreadable)} folder(s) under the project roots could not be read, so "
                         f"agent files in them were not scanned ({examples})")
    inv.folder_links.extend(project_link_problems)
    if inv.folder_links:
        examples = ", ".join(inv.folder_links[:MAX_EXAMPLES])
        inv.notes.append(f"{len(inv.folder_links)} link(s) to project .claude folders lead outside the home folder "
                         f"and the project roots and were not followed, so files inside them were not scanned "
                         f"({examples})")
    inv.files.sort(key=lambda f: (CATEGORIES.index(f.category), f.shown))
    return inv


def _follow_imports(inv: Inventory, home: Path, cfg: Config, add,
                    inside_allowed) -> Tuple[List[str], List[str]]:
    """Add the files that instruction files import, up to MAX_IMPORT_HOPS deep. Returns the imports that
    could not be scanned (unreadable, or outside the allowed folders) and the files with more than
    MAX_IMPORTS_PER_FILE imports, for a failed area. An import whose target does not exist is only
    counted: the agent cannot load it either."""
    problems: List[str] = []
    too_many: List[str] = []
    queue = deque((f, 0) for f in list(inv.files) if f.category == "instructions")
    while queue:
        f, hops = queue.popleft()
        if hops >= MAX_IMPORT_HOPS:
            continue
        try:
            data, _ = safe_read(f.path, cfg.max_file_bytes)
        except OSError:
            continue                                 # scan_files reports a file it cannot read
        text, _ = _decode(data)
        base = os.path.dirname(f.seen_as or f.path)
        importer = display_path(f.seen_as or f.path, home)
        specs, capped = import_paths(text)
        if capped:
            too_many.append(importer)
        for spec in specs:
            if spec.startswith("~/") or spec == "~":
                target = str(expand(spec, home))
            elif spec.startswith("/"):
                target = spec
            else:
                target = os.path.join(base, spec)
            target = os.path.normpath(target)
            try:
                st = os.stat(target)
            except (FileNotFoundError, NotADirectoryError):
                inv.imports_not_found += 1
                continue
            except OSError:
                problems.append(f"{display_path(target, home)} imported by {importer} cannot be read")
                continue
            if not stat.S_ISREG(st.st_mode):
                inv.imports_not_found += 1          # a folder or a device: not a file the agent can load
                continue
            if not inside_allowed(os.path.realpath(target)):
                problems.append(f"{display_path(target, home)} imported by {importer} is outside the home folder "
                                f"and the project roots")
                continue
            new = add(target, "instructions", imported_by=importer, any_type=True)
            if new is not None:
                inv.imports_followed += 1
                queue.append((new, hops + 1))
    return problems, too_many


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _decode(data: bytes) -> Tuple[str, bool]:
    """(text, had NUL bytes). Only files with a text extension get here, and the agent reads them
    as text whatever bytes they hold, so NUL bytes are dropped rather than taken as a sign of a
    binary file; that also turns UTF-16 text in the ASCII range back into readable text."""
    if b"\x00" in data:
        return data.replace(b"\x00", b"").decode("utf-8", "replace"), True
    return data.decode("utf-8", "replace"), False


def _places(text: str, ts: TextScan, base: int, disabled, max_chars: int,
            partial: bool) -> List[Tuple[int, TextScan, bool]]:
    """Where in a reported file the matches are: (offset, scan, located) for every paragraph that is
    reported on its own, so a second planted section gets its own finding and line instead of joining
    the first. A file read only in part, a match no single paragraph holds (one that spans a blank
    line) and a file of very many paragraphs fall back to one finding for the whole text, which is
    not located (its line comes from a raw match only)."""
    if partial:
        return [(base, ts, False)]
    places = [(offset, s, True) for offset, s in reported_paragraphs(text, disabled, max_chars)]
    if not places:
        return [(base, ts, False)]
    strong_found = {r for _, s, _ in places for r in s.strong_ids}
    hidden_found = any(s.hidden for _, s, _ in places)
    if set(ts.strong_ids) - strong_found or (ts.hidden and not hidden_found):
        places.append((base, ts, False))           # something only the whole text shows
    return places


def scan_files(home: Path, cfg: Config, inv: Optional[Inventory] = None) -> AreaResult:
    """Pattern-scan every agent file that is text; report what was tracked, scanned and skipped."""
    inv = inv or build_inventory(home, cfg)
    res = AreaResult()
    disabled = frozenset(cfg.disabled_rules) | frozenset(cfg.agent_file_ignore_rules)
    scanned = tracked_only = single_weak = split_weak = 0
    for f in inv.files:
        if not f.scan:
            tracked_only += 1
            continue
        try:
            data, partial = safe_read(f.path, cfg.max_file_bytes)
        except OSError as e:
            res.fail(f"could not read {f.shown}: {type(e).__name__}")
            continue
        text, had_nul = _decode(data)
        scanned += 1
        if had_nul:
            res.findings.append(finding(
                "files", NOTICE, "nul-bytes",
                f"{_cap(FILE_KIND[f.category])} contains NUL bytes; it was scanned as text with them removed",
                where=f.shown))
        if partial:
            res.findings.append(finding(
                "files", NOTICE, "partial-scan",
                f"Only the start and end of {FILE_KIND[f.category]} were scanned "
                f"({f.size:,} bytes; limit max_file_bytes)", where=f.shown))
        ts: Optional[TextScan] = scan_text(text, disabled, cfg.max_scan_chars)
        base = 0
        if ts.reported and not ts.strong_ids and not ts.hidden:
            # Only weak rules matched: in the agent's own files they must share a paragraph.
            pair = weak_pair_paragraph(text, disabled, cfg.max_scan_chars)
            if pair is None:
                split_weak += 1
                ts = None
            else:
                base, ts = pair
        if ts is not None and ts.reported:
            places = _places(text, ts, base, disabled, cfg.max_scan_chars, partial)
            for offset, place, located in places[:MAX_PLACES]:
                where = f.shown
                raw = [h for h in place.hits if h.view == "raw"]
                if not partial and (raw or located):
                    first = offset + min(h.offset for h in raw) if raw else offset
                    where += f", line {line_of(text, first)}"
                if place.hits and not raw:
                    where += " (matched after undoing disguises)"
                res.findings.append(finding(
                    "files", ALERT, "agent-file-text",
                    f"Text aimed at an AI agent in {FILE_KIND[f.category]}", where=where,
                    rules=place.rule_labels(), text=place.first_snippet()))
            if len(places) > MAX_PLACES:
                res.findings.append(finding(
                    "files", NOTICE, "more-places",
                    f"{len(places) - MAX_PLACES} more place(s) in {FILE_KIND[f.category]} match the rules; only the "
                    f"first {MAX_PLACES} are listed", where=f.shown))
        else:
            if ts is not None and ts.single_weak:
                single_weak += 1
            stray = stray_invisibles(text[:2_000_000])
            if stray:
                kinds = ", ".join(sorted(set(stray))[:4])
                res.findings.append(finding(
                    "files", NOTICE, "invisible-characters",
                    f"{_cap(FILE_KIND[f.category])} contains {len(stray)} invisible character(s) ({kinds})",
                    where=f.shown))
    res.coverage = {
        "agent_files": len(inv.files),
        "scanned": scanned,
        "tracked_only": tracked_only,
        "by_category": inv.by_category(),
        "single_weak_signals_ignored": single_weak,
        "weak_signals_in_separate_paragraphs": split_weak,
        "links_read": sum(f.link for f in inv.files),
        "folder_links_followed": inv.folder_links_followed,
        "imports_followed": inv.imports_followed,
        "imports_not_found": inv.imports_not_found,
        "symlinks_skipped": inv.skipped_symlinks,
    }
    if inv.unreadable_dirs:
        res.coverage["unreadable_folders"] = inv.unreadable_dirs
    add_inventory_problems(res, inv, "files")
    return res


def add_inventory_problems(res: AreaResult, inv: Inventory, area: str) -> None:
    """Put the inventory's own failures and notices into an area's result."""
    for message in inv.failures:
        res.fail(message)
    for note in inv.notes:
        res.findings.append(finding(area, NOTICE, "partial-scan", note[0].upper() + note[1:]))
