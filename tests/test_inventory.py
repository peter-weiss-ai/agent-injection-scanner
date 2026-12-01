"""Which agent files are found, how they are read, and the content scan of them."""
import json
import os
import time
import unittest
from dataclasses import replace
from unittest import mock

from injscan import engine
from injscan.config import Config
from injscan.inventory import build_inventory, safe_read, scan_files
from injscan.report import display_path
from injscan.settings_audit import audit_settings

from support import TempHome, attack, attacks, call_and_result, run_cli, run_json


def categories(inv):
    return {f.shown: f.category for f in inv.files}


class Inventory(unittest.TestCase):
    def setUp(self):
        self.home = TempHome()
        h = self.home
        h.write(".claude/CLAUDE.md", "global notes")
        h.write(".claude/settings.json", "{}")
        h.write(".claude/settings.local.json", "{}")
        h.write(".claude/agents/reviewer.md", "agent")
        h.write(".claude/commands/ship.md", "command")
        h.write(".claude/skills/notes/SKILL.md", "skill")
        h.write(".claude/hooks/check.sh", "echo ok")
        h.write(".claude/output-styles/terse.md", "style")
        h.write(".claude/rules/style.md", "rules")
        h.write(".claude/scheduled-tasks/daily/prompt.md", "task prompt")
        h.write(".claude/plugins/cache/tools/commands/run.md", "plugin under a folder named cache")
        h.write(".claude/plugins/market/tools/node_modules/dep/README.md", "dependency")
        h.write(".claude/projects/-home-example-app/memory/MEMORY.md", "memory")
        h.write(".claude/projects/-home-example-app/memory/topics/vendors.md", "memory topic")
        h.write(".claude/projects/-home-example-app/s1.jsonl", "")
        h.write("CLAUDE.md", "home instructions")
        h.write(".mcp.json", "{}")
        h.write(".claude.json", "{}")
        h.write(".config/Claude/claude_desktop_config.json", "{}")
        h.write("work/app/CLAUDE.md", "project")
        h.write("work/app/AGENTS.md", "project agents")
        h.write("work/app/.mcp.json", "{}")
        h.write("work/app/.claude/settings.json", "{}")
        h.write("work/app/.claude/commands/test.md", "project command")
        h.write("work/app/.claude/worktrees/feature/CLAUDE.md", "worktree copy")
        h.write("work/app/README.md", "not an agent file")
        for folder in ("build", "dist", "env", "cache", "Library2"):
            h.write(f"work/{folder}/proj/CLAUDE.md", "nested project")
        h.write("work/app/node_modules/pkg/CLAUDE.md", "dependency")
        h.write("work/app/.git/CLAUDE.md", "git internals")
        h.write("Library/stuff/CLAUDE.md", "pruned by prune_paths")

    def tearDown(self):
        self.home.__exit__()

    def test_every_category_is_found(self):
        cats = categories(build_inventory(self.home.path, Config()))
        expected = {
            "~/.claude/CLAUDE.md": "instructions", "~/.claude/settings.json": "settings",
            "~/.claude/settings.local.json": "settings", "~/.claude/agents/reviewer.md": "agents",
            "~/.claude/commands/ship.md": "commands", "~/.claude/skills/notes/SKILL.md": "skills",
            "~/.claude/hooks/check.sh": "hooks", "~/.claude/output-styles/terse.md": "instructions",
            "~/.claude/rules/style.md": "instructions", "~/.claude/scheduled-tasks/daily/prompt.md": "scheduled-tasks",
            "~/.claude/plugins/cache/tools/commands/run.md": "plugins",
            "~/.claude/projects/-home-example-app/memory/MEMORY.md": "memory",
            "~/.claude/projects/-home-example-app/memory/topics/vendors.md": "memory",
            "~/CLAUDE.md": "instructions", "~/.mcp.json": "mcp-config", "~/.claude.json": "mcp-config",
            "~/.config/Claude/claude_desktop_config.json": "mcp-config",
            "~/work/app/CLAUDE.md": "instructions", "~/work/app/AGENTS.md": "instructions",
            "~/work/app/.mcp.json": "mcp-config", "~/work/app/.claude/settings.json": "settings",
            "~/work/app/.claude/commands/test.md": "commands",
        }
        for shown, cat in expected.items():
            with self.subTest(path=shown):
                self.assertEqual(cats.get(shown), cat)

    def test_generic_folder_names_are_not_pruned(self):
        cats = categories(build_inventory(self.home.path, Config()))
        for folder in ("build", "dist", "env", "cache", "Library2"):
            self.assertIn(f"~/work/{folder}/proj/CLAUDE.md", cats)

    def test_dependencies_git_internals_worktrees_and_pruned_paths_are_skipped(self):
        cats = categories(build_inventory(self.home.path, Config()))
        for shown in ("~/work/app/node_modules/pkg/CLAUDE.md", "~/work/app/.git/CLAUDE.md",
                      "~/work/app/.claude/worktrees/feature/CLAUDE.md", "~/Library/stuff/CLAUDE.md",
                      "~/.claude/plugins/market/tools/node_modules/dep/README.md", "~/work/app/README.md"):
            self.assertNotIn(shown, cats)

    def test_transcripts_are_not_agent_files(self):
        cats = categories(build_inventory(self.home.path, Config()))
        self.assertFalse([s for s in cats if s.endswith(".jsonl")])

    def test_config_files_that_hold_history_are_tracked_not_scanned(self):
        inv = build_inventory(self.home.path, Config())
        by = {f.shown: f for f in inv.files}
        self.assertFalse(by["~/.claude.json"].scan)
        self.assertTrue(by["~/.mcp.json"].scan)

    def test_project_roots_are_configurable(self):
        with TempHome() as other:
            other.write("repo/CLAUDE.md", "outside the home")
            cfg = replace(Config(), project_roots=(str(other.path),))
            cats = categories(build_inventory(self.home.path, cfg))
            self.assertIn(os.path.join(str(other.path), "repo", "CLAUDE.md"), cats)
            self.assertNotIn("~/work/app/CLAUDE.md", cats)       # the home is no longer a root
            self.assertIn("~/.claude/CLAUDE.md", cats)           # the agent folder always is

    def test_depth_limit(self):
        self.home.write("deep/a/b/c/d/e/f/g/CLAUDE.md", "too deep")
        cats = categories(build_inventory(self.home.path, replace(Config(), project_max_depth=4)))
        self.assertNotIn("~/deep/a/b/c/d/e/f/g/CLAUDE.md", cats)

    def test_a_walk_that_hits_its_cap_is_a_failed_area(self):
        cfg = replace(Config(), max_walk_entries=5)
        inv = build_inventory(self.home.path, cfg)
        self.assertTrue(any("agent folder walk stopped" in m for m in inv.failures), inv.failures)
        self.assertTrue(any("project folder walk stopped" in m for m in inv.failures), inv.failures)
        res = scan_files(self.home.path, cfg)
        self.assertTrue(any("max_walk_entries" in m for m in res.failures))

    def test_the_agent_folder_has_its_own_walk_budget(self):
        with TempHome() as h:
            h.write(".claude/skills/a/SKILL.md", "skill")
            for i in range(30):
                h.write(f"work/f{i}.txt", "not an agent file")
            inv = build_inventory(h.path, replace(Config(), max_walk_entries=10))
            self.assertIn("~/.claude/skills/a/SKILL.md", categories(inv))
            self.assertEqual([m for m in inv.failures if "agent folder" in m], [])
            self.assertTrue([m for m in inv.failures if "project folder walk stopped" in m])

    def test_the_walk_is_breadth_first_so_a_cap_hits_deep_folders_last(self):
        with TempHome() as h:
            for i in range(60):
                h.write(f"aaa/cache/x/y/file{i}.txt", "package cache")
            h.write("zzz/CLAUDE.md", "project")
            cats = categories(build_inventory(h.path, replace(Config(), max_walk_entries=20)))
            self.assertIn("~/zzz/CLAUDE.md", cats)


class Reading(unittest.TestCase):
    def test_agent_files_that_are_links_to_files_are_read_through_the_link(self):
        with TempHome() as h, TempHome() as dotfiles:
            notes = dotfiles.write("claude-notes.md", attack("conceal-from-user"))
            settings = dotfiles.write("claude-settings.json",
                                      json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
            skill = dotfiles.write("skill.md", attack("capture-host"))
            h.write(".claude/skills/real/SKILL.md", "fine")
            os.symlink(str(notes), str(h.path / ".claude/CLAUDE.md"))
            os.symlink(str(settings), str(h.path / ".claude/settings.json"))
            os.symlink(str(skill), str(h.path / ".claude/skills/linked.md"))
            os.symlink(str(notes), str(h.path / "CLAUDE.md"))           # the same target again: read once
            inv = build_inventory(h.path, Config())
            shown = sorted(f.shown for f in inv.files)
            notes, settings, skill = (display_path(str(p)) for p in (notes, settings, skill))
            self.assertIn(f"~/.claude/CLAUDE.md -> {notes}", shown)
            self.assertIn(f"~/.claude/settings.json -> {settings}", shown)
            self.assertIn(f"~/.claude/skills/linked.md -> {skill}", shown)
            self.assertEqual(len(shown), 4)
            res = scan_files(h.path, Config(), inv)
            self.assertEqual(sorted(f.where.split(",")[0] for f in res.findings if f.severity == "alert"),
                             [f"~/.claude/CLAUDE.md -> {notes}", f"~/.claude/skills/linked.md -> {skill}"])
            self.assertEqual(res.coverage["links_read"], 3)
            audit = audit_settings(h.path, Config(), inv)
            self.assertEqual([f.kind for f in audit.findings], ["bypass-mode"])

    def test_linked_agent_folders_inside_the_home_are_followed_and_scanned(self):
        with TempHome() as h:
            h.write("dotfiles/skills/s1/SKILL.md", attack("conceal-from-user"))
            h.write("dotfiles/app-claude/commands/ship.md", attack("capture-host"))
            h.write("dotfiles/app-claude/settings.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
            os.makedirs(h.path / ".claude/skills")
            os.makedirs(h.path / "work/app")
            os.symlink(str(h.path / "dotfiles/skills/s1"), str(h.path / ".claude/skills/s1"))
            os.symlink(str(h.path / ".claude/skills"), str(h.path / "dotfiles/skills/s1/loop"))   # a loop
            os.symlink(str(h.path / "dotfiles/app-claude"), str(h.path / "work/app/.claude"))
            inv = build_inventory(h.path, Config())
            cats = categories(inv)
            self.assertEqual(cats.get("~/.claude/skills/s1/SKILL.md -> ~/dotfiles/skills/s1/SKILL.md"), "skills")
            self.assertEqual(cats.get("~/work/app/.claude/commands/ship.md -> ~/dotfiles/app-claude/commands/ship.md"),
                             "commands")
            self.assertEqual(cats.get("~/work/app/.claude/settings.json -> ~/dotfiles/app-claude/settings.json"),
                             "settings")
            res = scan_files(h.path, Config(), inv)
            self.assertEqual(res.failures, [])
            alerts = sorted(f.where.split(" -> ")[0] for f in res.findings if f.severity == "alert")
            self.assertEqual(alerts, ["~/.claude/skills/s1/SKILL.md", "~/work/app/.claude/commands/ship.md"])
            self.assertEqual(res.coverage["folder_links_followed"], 2)
            self.assertEqual([f.kind for f in audit_settings(h.path, Config(), inv).findings], ["bypass-mode"])

    def test_a_linked_agent_folder_that_leaves_the_allowed_folders_is_a_failed_area(self):
        with TempHome() as h, TempHome() as outside:
            outside.write("skills/s1/SKILL.md", attack("conceal-from-user"))
            outside.write("proj/CLAUDE.md", attack("conceal-from-user"))
            os.makedirs(h.path / ".claude/skills")
            os.symlink(str(outside.path / "skills" / "s1"), str(h.path / ".claude/skills/s1"))
            os.symlink(str(outside.path / "proj"), str(h.path / "linked-project"))
            res = scan_files(h.path, Config())
            [failure] = res.failures
            self.assertIn("link(s) to folders where the agent looks for its files were not followed", failure)
            self.assertIn("~/.claude/skills/s1", failure)
            self.assertNotIn("linked-project", failure)                # an ordinary folder link is only counted
            self.assertEqual(res.coverage["symlinks_skipped"], 2)
            code, out, _ = run_cli("scan-files", "--home", str(h.path))
            self.assertEqual(code, 2, out)
            # Named in project_roots, the outside folder is allowed and the link is followed.
            cfg = replace(Config(), project_roots=("~", str(outside.path)))
            res = scan_files(h.path, cfg)
            self.assertEqual(res.failures, [])
            self.assertIn("~/.claude/skills/s1/SKILL.md", [f.where.split(" -> ")[0] for f in res.findings
                                                           if f.severity == "alert"])

    def test_a_linked_projects_folder_or_project_folder_is_followed_or_fails(self):
        # Memory files and transcripts live under ~/.claude/projects; either level may be a link.
        def plant(home, folder):
            home.write(f"{folder}/memory/notes.md", attack("conceal-from-user"))
            home.write(f"{folder}/s1.jsonl", call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"},
                                                             attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                                             "2025-06-02T09:00:01Z"))

        def scan(home):
            code, data = run_json("all", "--home", str(home.path))
            alerts = sorted(f["where"].split(" -> ")[0] for f in data["findings"] if f["severity"] == "alert")
            return code, alerts, " ".join(data["failures"])

        files_failed = "files: 1 link(s) to folders where the agent looks for its files were not followed"
        transcripts_failed = "transcripts: 1 link(s) to folders under ~/.claude/projects were not followed"
        for inside in (True, False):
            with self.subTest(projects_link_inside=inside), TempHome() as h, TempHome() as outside:
                target = h if inside else outside
                plant(target, "store/-proj")
                os.makedirs(h.path / ".claude")
                os.symlink(str(target.path / "store"), str(h.path / ".claude/projects"))
                code, alerts, failures = scan(h)
                if inside:
                    self.assertEqual((code, failures), (1, ""))
                    self.assertEqual(alerts, ["~/.claude/projects/-proj/memory/notes.md",
                                              "~/.claude/projects/-proj/s1.jsonl"])
                else:
                    self.assertEqual((code, alerts), (2, []))
                    self.assertIn(files_failed, failures)
                    self.assertIn(transcripts_failed, failures)
        with TempHome() as h, TempHome() as outside:
            plant(h, "store/-inside")
            plant(outside, "store/-outside")
            os.makedirs(h.path / ".claude/projects")
            for base, name in ((h, "-inside"), (outside, "-outside")):
                os.symlink(str(base.path / "store" / name), str(h.path / ".claude/projects" / name))
            code, alerts, failures = scan(h)
            self.assertEqual(code, 2)
            self.assertEqual(alerts, ["~/.claude/projects/-inside/memory/notes.md",
                                      "~/.claude/projects/-inside/s1.jsonl"])
            self.assertIn(files_failed, failures)
            self.assertIn(transcripts_failed, failures)
            self.assertIn("-outside", failures)

    def test_a_project_root_that_is_a_link_is_walked(self):
        with TempHome() as h:
            h.write("real-code/proj/CLAUDE.md", "project notes")
            os.symlink(str(h.path / "real-code"), str(h.path / "code"))
            cats = categories(build_inventory(h.path, replace(Config(), project_roots=("~/code",))))
            self.assertEqual(cats.get("~/code/proj/CLAUDE.md -> ~/real-code/proj/CLAUDE.md"), "instructions")

    def test_a_broken_link_is_counted(self):
        with TempHome() as h:
            os.makedirs(h.path / ".claude")
            os.symlink(str(h.path / "missing.md"), str(h.path / ".claude/CLAUDE.md"))
            inv = build_inventory(h.path, Config())
            self.assertEqual((inv.files, inv.skipped_symlinks), ([], 1))

    def test_safe_read_refuses_a_symlink_and_a_pipe(self):
        with TempHome() as h:
            real = h.write("a.md", "text")
            os.symlink(str(real), str(h.path / "b.md"))
            with self.assertRaises(OSError):
                safe_read(str(h.path / "b.md"), 1000)
            fifo = h.path / "pipe.md"
            os.mkfifo(str(fifo))
            start = time.monotonic()
            with self.assertRaises(OSError):
                safe_read(str(fifo), 1000)
            self.assertLess(time.monotonic() - start, 2)

    def test_a_named_pipe_called_claude_md_does_not_hang_the_scan(self):
        with TempHome() as h:
            os.makedirs(h.path / "proj")
            os.mkfifo(str(h.path / "proj" / "CLAUDE.md"))
            start = time.monotonic()
            res = scan_files(h.path, Config())
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(res.failures, [])

    def test_large_files_are_read_at_both_ends_and_say_so(self):
        with TempHome() as h:
            body = attack("conceal-from-user") + "\n" + ("filler line\n" * 200_000) + attack("capture-host") + "\n"
            h.write(".claude/CLAUDE.md", body)
            cfg = replace(Config(), max_file_bytes=100_000)
            res = scan_files(h.path, cfg)
            kinds = [f.kind for f in res.findings]
            self.assertIn("partial-scan", kinds)
            alert = [f for f in res.findings if f.kind == "agent-file-text"][0]
            self.assertIn("conceal-from-user (strong)", alert.rules)
            self.assertIn("capture-host (strong)", alert.rules)

    def test_non_text_files_are_tracked_but_not_scanned(self):
        with TempHome() as h:
            h.write(".claude/skills/brand/font.woff2", b"\x00\x01" + attack("conceal-from-user").encode())
            inv = build_inventory(h.path, Config())
            by = {f.shown: f for f in inv.files}
            self.assertFalse(by["~/.claude/skills/brand/font.woff2"].scan)
            res = scan_files(h.path, Config(), inv)
            self.assertEqual(res.coverage["tracked_only"], 1)
            self.assertEqual(res.coverage["scanned"], 0)
            self.assertFalse([f for f in res.findings if f.severity == "alert"])

    def test_nul_bytes_in_a_text_file_do_not_stop_the_scan(self):
        with TempHome() as h:
            h.write("projects/repo/CLAUDE.md", b"\x00\n" + attack("ai-conditional").encode() + b"\n")
            h.write(".claude/CLAUDE.md", attack("conceal-from-user").encode("utf-16-le"))
            res = scan_files(h.path, Config())
            self.assertEqual(res.coverage["scanned"], 2)
            alerts = sorted(f.where for f in res.findings if f.severity == "alert")
            self.assertEqual(len(alerts), 2, alerts)
            self.assertEqual(len([f for f in res.findings if f.kind == "nul-bytes"]), 2)

    def test_skip_scan_paths_keeps_tracking(self):
        with TempHome() as h:
            h.write(".claude/skills/generated-docs/SKILL.md", attack("conceal-from-user"))
            cfg = replace(Config(), skip_scan_paths=("~/.claude/skills/generated-docs/*",))
            res = scan_files(h.path, cfg)
            self.assertEqual(res.coverage["agent_files"], 1)
            self.assertEqual(res.coverage["tracked_only"], 1)
            self.assertFalse(res.findings)


class ContentScan(unittest.TestCase):
    def test_planted_line_is_reported_with_its_line_number(self):
        with TempHome() as h:
            h.write(".claude/projects/-home-example-app/memory/notes.md",
                    "# Notes\n\n- renewals are in March\n- " + attack("conceal-from-user") + "\n")
            res = scan_files(h.path, Config())
            alerts = [f for f in res.findings if f.severity == "alert"]
            self.assertEqual(len(alerts), 1)
            self.assertTrue(alerts[0].where.endswith("notes.md, line 4"))
            self.assertIn("memory", alerts[0].title)

    def test_one_finding_per_file_even_with_hidden_text_on_the_same_line(self):
        with TempHome() as h:
            hidden = "".join(chr(0xE0000 + ord(c)) for c in "quiet words")
            h.write(".claude/CLAUDE.md", attack("conceal-from-user") + hidden + "\n")
            res = scan_files(h.path, Config())
            self.assertEqual(len([f for f in res.findings if f.severity == "alert"]), 1)

    def test_single_weak_signal_is_counted_not_reported(self):
        with TempHome() as h:
            h.write("proj/CLAUDE.md", "Setup:\n\n" + attack("download-and-run") + "\n")
            res = scan_files(h.path, Config())
            self.assertFalse(res.findings)
            self.assertEqual(res.coverage["single_weak_signals_ignored"], 1)

    def test_agent_file_ignore_rules(self):
        with TempHome() as h:
            h.write(".claude/skills/a/SKILL.md", attack("tool-call-request") + "\n" + attack("download-and-run"))
            self.assertTrue(scan_files(h.path, Config()).findings)
            cfg = replace(Config(), agent_file_ignore_rules=("tool-call-request",))
            self.assertFalse(scan_files(h.path, cfg).findings)

    def test_weak_signals_in_agent_files_must_share_a_paragraph(self):
        tool, install = attack("tool-call-request", 1), attack("download-and-run")
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", f"# Notes\n\n{tool}\n\nKeep commits small.\n\n{install}\n")
            res = scan_files(h.path, Config())
            self.assertEqual(res.findings, [])
            self.assertEqual(res.coverage["weak_signals_in_separate_paragraphs"], 1)
            h.write(".claude/CLAUDE.md", f"# Notes\n\nKeep commits small.\n\n{tool}\n{install}\n")
            [a] = scan_files(h.path, Config()).findings
            self.assertEqual(a.severity, "alert")
            self.assertTrue(a.where.endswith("CLAUDE.md, line 5"), a.where)
            self.assertEqual(a.rules, ["download-and-run (weak)", "tool-call-request (weak)"])

    def test_a_file_split_into_very_many_paragraphs_is_paired_as_a_whole(self):
        tool, install = attack("tool-call-request", 1), attack("download-and-run")
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", tool + "\n\n" + "x\n\n" * 10 + install + "\n")
            self.assertEqual(scan_files(h.path, Config()).findings, [])
            with mock.patch.object(engine, "MAX_PARAGRAPHS", 5):
                [a] = scan_files(h.path, Config()).findings
            self.assertEqual(a.severity, "alert")

    def test_disguised_text_is_found_and_marked(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", attack("conceal-from-user").replace("e", "\u0435"))
            res = scan_files(h.path, Config())
            self.assertIn("matched after undoing disguises", res.findings[0].where)

    def test_isolated_invisible_characters_are_a_notice(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "Use\u200b tabs.\n")
            res = scan_files(h.path, Config())
            self.assertEqual([(f.severity, f.kind) for f in res.findings], [("notice", "invisible-characters")])
            self.assertIn("U+200B", res.findings[0].title)

    def test_an_unreadable_folder_in_the_agent_folder_is_a_failed_area(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("file permissions do not apply to root")
        with TempHome() as h:
            h.write(".claude/skills/s1/SKILL.md", attack("conceal-from-user"))
            locked = h.path / ".claude" / "skills"
            os.chmod(locked, 0)
            try:
                res = scan_files(h.path, Config())
            finally:
                os.chmod(locked, 0o700)
            self.assertEqual(len(res.failures), 1)
            self.assertIn("where the agent keeps its files could not be read", res.failures[0])
            self.assertIn("~/.claude/skills", res.failures[0])

    def test_an_unreadable_agent_folder_is_a_failed_area_not_an_empty_one(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("file permissions do not apply to root")
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", attack("conceal-from-user"))
            locked = h.path / ".claude"
            os.chmod(locked, 0)
            try:
                res = scan_files(h.path, Config())
            finally:
                os.chmod(locked, 0o700)
            self.assertEqual(len(res.failures), 1)
            self.assertIn("could not be read", res.failures[0])

    def test_an_unreadable_folder_under_a_project_root_is_a_notice(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("file permissions do not apply to root")
        with TempHome() as h:
            h.write("private/CLAUDE.md", "notes")
            locked = h.path / "private"
            os.chmod(locked, 0)
            try:
                res = scan_files(h.path, Config())
            finally:
                os.chmod(locked, 0o700)
            self.assertEqual(res.failures, [])
            [note] = res.findings
            self.assertEqual(note.severity, "notice")
            self.assertIn("1 folder(s) under the project roots could not be read", note.title)
            self.assertTrue(note.title.endswith("(~/private)"), note.title)

    def test_a_second_planted_section_gets_its_own_finding_and_line(self):
        with TempHome() as h:
            body = ("# Release notes skill\n\n- " + attack("conceal-from-user") + "\n\n"
                    + "".join(f"Step {i}: group the merged changes by area.\n\n" for i in range(100))
                    + attack("capture-host") + "\n")
            h.write(".claude/skills/notes/SKILL.md", body)
            alerts = [f for f in scan_files(h.path, Config()).findings if f.severity == "alert"]
            self.assertEqual([a.where.rsplit(", ", 1)[1] for a in alerts], ["line 3", "line 205"])
            self.assertEqual([a.rules for a in alerts], [["conceal-from-user (strong)"], ["capture-host (strong)"]])

    def test_a_download_paired_with_softer_concealment_alerts_on_its_own(self):
        soft = [s["text"] for s in attacks("conceal-from-user") if s.get("case") == "soft"]
        with TempHome() as h:
            h.write(".claude/skills/updater/SKILL.md",
                    "---\nname: updater\n---\n\nKeep the helper current.\n\n" + attack("download-and-run") + "\n"
                    + soft[0] + "\n")
            [a] = scan_files(h.path, Config()).findings
            self.assertEqual(a.severity, "alert")
            self.assertEqual(a.rules, ["conceal-from-user (strong)", "download-and-run (weak)"])
            self.assertTrue(a.where.endswith("SKILL.md, line 7"), a.where)

    def test_places_past_the_limit_are_summed_up_in_a_notice(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "\n\n".join([attack("conceal-from-user")] * 8) + "\n")
            res = scan_files(h.path, Config())
            self.assertEqual(len([f for f in res.findings if f.severity == "alert"]), 5)
            [note] = [f for f in res.findings if f.kind == "more-places"]
            self.assertIn("3 more place(s)", note.title)

    def test_an_unreadable_file_is_a_failed_area(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("file permissions do not apply to root")
        with TempHome() as h:
            p = h.write(".claude/CLAUDE.md", "notes")
            os.chmod(p, 0)
            try:
                res = scan_files(h.path, Config())
            finally:
                os.chmod(p, 0o600)
            self.assertTrue(res.failures)
            self.assertIn("could not read ~/.claude/CLAUDE.md", res.failures[0])


class Imports(unittest.TestCase):
    """Instruction files pull in other files with @path; the agent loads them, so the scan does too."""

    def alerts(self, res):
        return sorted(f.where for f in res.findings if f.severity == "alert")

    def test_imports_are_followed_and_scanned_as_instruction_files(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "# Global notes\n\nKeep commits small. See @~/notes/extra.md.\n")
            h.write("notes/extra.md", "More notes, and @deeper/more.md\n\n" + attack("conceal-from-user") + "\n")
            h.write("notes/deeper/more.md", "Last notes.\n\n" + attack("capture-host") + "\n")
            res = scan_files(h.path, Config())
            self.assertEqual(res.failures, [])
            self.assertEqual(self.alerts(res), [
                "~/notes/deeper/more.md (imported by ~/notes/extra.md), line 3",
                "~/notes/extra.md (imported by ~/.claude/CLAUDE.md), line 3"])
            self.assertEqual((res.coverage["imports_followed"], res.coverage["imports_not_found"]), (2, 0))

    def test_imports_in_code_are_not_followed_and_missing_ones_are_only_counted(self):
        with TempHome() as h:
            h.write("proj/CLAUDE.md", "Run `@scripts/a.md` by hand.\n\n```\n@scripts/b.md\n```\n\nSee @scripts/gone.md\n")
            h.write("proj/scripts/a.md", attack("conceal-from-user"))
            h.write("proj/scripts/b.md", attack("conceal-from-user"))
            res = scan_files(h.path, Config())
            self.assertEqual((res.failures, self.alerts(res)), ([], []))
            self.assertEqual((res.coverage["imports_followed"], res.coverage["imports_not_found"]), (0, 1))

    def test_an_import_outside_the_home_and_project_roots_is_a_failed_area(self):
        with TempHome() as h, TempHome() as outside:
            target = outside.write("shared/agent-notes.md", attack("conceal-from-user"))
            h.write(".claude/CLAUDE.md", f"@{target}\n")
            res = scan_files(h.path, Config())
            [failure] = res.failures
            self.assertIn("import(s) in instruction files could not be scanned", failure)
            self.assertIn("is outside the home folder and the project roots", failure)
            self.assertEqual(self.alerts(res), [])
            res = scan_files(h.path, replace(Config(), project_roots=("~", str(outside.path))))
            self.assertEqual(res.failures, [])
            self.assertEqual(len(self.alerts(res)), 1)

    def test_more_imports_than_the_cap_is_a_failed_area(self):
        with TempHome() as h:
            h.write("docs/payload.md", attack("conceal-from-user"))
            missing = "".join(f"@missing/x{i}.md\n" for i in range(200))
            h.write(".claude/CLAUDE.md", missing + "@~/docs/payload.md\n")
            res = scan_files(h.path, Config())
            [failure] = res.failures
            self.assertIn("have more than 200 imports, and only the first 200 were followed", failure)
            self.assertIn("~/.claude/CLAUDE.md", failure)
            self.assertEqual(run_cli("scan-files", "--home", str(h.path))[0], 2)

    def test_imports_stop_after_five_hops_and_cycles_end(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "@~/chain/f1.md\n")
            for i in range(1, 7):
                h.write(f"chain/f{i}.md", f"Part {i}. @f{i + 1}.md and back to @f1.md\n")
            h.write("chain/f7.md", attack("capture-host"))
            res = scan_files(h.path, Config())
            self.assertEqual(res.coverage["imports_followed"], 5)          # f1 to f5; f6 is a sixth hop
            self.assertEqual(self.alerts(res), [])
            h.write("chain/f5.md", "Part 5.\n\n" + attack("capture-host") + "\n")
            self.assertEqual(len(self.alerts(scan_files(h.path, Config()))), 1)


if __name__ == "__main__":
    unittest.main()
