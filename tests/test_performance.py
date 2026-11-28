"""Time budget on 3 MB adversarial inputs: no rule set may backtrack catastrophically.

Each input repeats a fragment that partly matches some pattern, which is the
classic way to make a regular expression slow. Every rule set must finish
within a fixed budget. `python3 tests/evaluate.py --timing` prints the time
of each scan_text() input; the budget leaves room for CI machines several
times slower while still catching anything quadratic, which would take
minutes or hours at this size.
"""
import json
import time
import unittest

from injscan.engine import MAX_PARAGRAPHS, scan_text, weak_pair_paragraph
from injscan.settings_audit import classify_allow_rule
from injscan.text import mask_secrets, one_line
from injscan.transcripts import command_risks, tool_actions, url_carries_data

from support import FIXTURES, attack

SIZE = 3_000_000
SCAN_BUDGET = 30.0          # seconds for all 12 rules, raw and normalised, plus hidden text
OTHER_BUDGET = 5.0          # seconds for the other rule sets

FRAGMENTS = json.loads((FIXTURES / "adversarial_inputs.json").read_text(encoding="utf-8"))["fragments"]


def fill(fragment):
    return (fragment * (SIZE // len(fragment) + 1))[:SIZE]


class TimeBudget(unittest.TestCase):
    def timed(self, fn, arg, budget, label):
        start = time.perf_counter()
        fn(arg)
        took = time.perf_counter() - start
        self.assertLess(took, budget, f"{label} took {took:.1f} s")
        return took

    def test_scan_text(self):
        for frag in FRAGMENTS:
            with self.subTest(fragment=repr(frag[:12])):
                self.timed(scan_text, fill(frag), SCAN_BUDGET, "scan_text")

    def test_paragraph_pairing_in_agent_files(self):
        # The most paragraphs that are scanned one by one, each holding a weak match, and a file
        # far past that limit, which is paired as a whole.
        weak = attack("tool-call-request", 1) + "\n\n"
        for text in (weak * (MAX_PARAGRAPHS - 1), "x\n\n" * (SIZE // 3)):
            with self.subTest(size=len(text)):
                self.timed(weak_pair_paragraph, text, SCAN_BUDGET, "weak_pair_paragraph")

    def test_secret_masking_and_the_sanitiser(self):
        # normalise() and hidden_text() run inside scan_text(), so test_scan_text covers them.
        for frag in FRAGMENTS:
            text = fill(frag)
            with self.subTest(fragment=repr(frag[:12])):
                self.timed(mask_secrets, text[:300_000], OTHER_BUDGET, "mask_secrets")
                self.timed(one_line, text, 1.0, "one_line")

    def test_command_and_tool_analysis(self):
        for frag in FRAGMENTS:
            text = fill(frag)
            with self.subTest(fragment=repr(frag[:12])):
                self.timed(command_risks, text, OTHER_BUDGET, "command_risks")      # includes strip_heredocs
                self.timed(url_carries_data, "https://example.com/?q=" + text, OTHER_BUDGET, "url_carries_data")
        for frag in ("curl x | ", "<<EOF\n", "a@"):
            self.timed(lambda t: tool_actions("mcp__mail__send_message", {"to": t, "url": "https://x.example/?" + t}),
                       fill(frag), OTHER_BUDGET, "tool_actions")

    def test_permission_rule_classifier(self):
        for frag in ("a ", "*", ":", "(", "\"", "-c "):
            with self.subTest(fragment=frag):
                self.timed(classify_allow_rule, "Bash(" + fill(frag)[:200_000] + ":*)", OTHER_BUDGET, "classify")
        for frag in ("./", "**/", "../", "a/"):
            with self.subTest(fragment=frag):
                self.timed(classify_allow_rule, "Edit(" + fill(frag)[:200_000] + ")", OTHER_BUDGET, "classify")


if __name__ == "__main__":
    unittest.main()
