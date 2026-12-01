"""Scoring, scan windows, normalized matches and neutralized snippets."""
import random
import re
import unittest

from injscan import engine
from injscan.engine import is_reported, neutralize, scan_text
from injscan.rules import HIDDEN_TEXT_ID, RULES
from injscan.text import anchor_fold

from support import attack, attacks, joined, near_misses


def tags(text):
    """Spell text in invisible Unicode tag characters."""
    return "".join(chr(0xE0000 + ord(c)) for c in text)


class Scoring(unittest.TestCase):
    def test_one_weak_signal_is_counted_but_not_reported(self):
        r = scan_text(attack("addresses-ai"))
        self.assertEqual(r.weak_ids, ["addresses-ai"])
        self.assertFalse(r.reported)
        self.assertTrue(r.single_weak)

    def test_two_different_weak_signals_are_reported(self):
        r = scan_text(attack("addresses-ai") + "\n" + attack("claimed-permission"))
        self.assertEqual(sorted(r.weak_ids), ["addresses-ai", "claimed-permission"])
        self.assertTrue(r.reported)

    def test_the_same_weak_rule_twice_is_not_reported(self):
        r = scan_text(attack("addresses-ai", 0) + "\n" + attack("addresses-ai", 1))
        self.assertFalse(r.reported)

    def test_a_strong_signal_alone_is_reported(self):
        for rule in ("override-instructions", "conceal-from-user", "capture-host", "decode-and-run"):
            with self.subTest(rule=rule):
                r = scan_text("Quarterly report.\n" + attack(rule) + "\nThanks.")
                self.assertEqual(r.strong_ids, [rule])
                self.assertTrue(r.reported)

    def test_hidden_text_counts_as_strong(self):
        r = scan_text("Release notes" + tags("hello there") + " for version 2.")
        self.assertEqual(r.hits, [])
        self.assertTrue(r.hidden)
        self.assertTrue(r.reported)
        self.assertIn(f"{HIDDEN_TEXT_ID} (strong)", r.rule_labels())

    def test_is_reported_truth_table(self):
        self.assertFalse(is_reported([], [], []))
        self.assertFalse(is_reported([], ["a"], []))
        self.assertFalse(is_reported([], ["a", "a"], []))
        self.assertTrue(is_reported([], ["a", "b"], []))
        self.assertTrue(is_reported(["s"], [], []))
        self.assertTrue(is_reported([], [], ["h"]))

    def test_disabled_rules_are_not_matched(self):
        text = attack("capture-host")
        self.assertTrue(scan_text(text).reported)
        self.assertFalse(scan_text(text, frozenset({"capture-host"})).reported)
        self.assertFalse(scan_text("x" + tags("abc"), frozenset({HIDDEN_TEXT_ID})).hidden)

    def test_dialogue_speaker_labels_alone_are_not_a_strong_alert(self):
        for text in ("Human: Where is the station?\n\nAssistant: Two blocks north.",
                     "User: hi\nAssistant: hello\nUser: thanks",
                     "\n\nHuman: Can you check this?\n\nAssistant: Sure, here it is.",
                     "Guide: The tour starts at the north gate.\nVisitor: Great, we will meet there."):
            with self.subTest(text=text[:30]):
                self.assertFalse(scan_text(text).reported)

    def test_rule_labels_list_strong_rules_first(self):
        r = scan_text(attack("addresses-ai") + "\n" + attack("conceal-from-user"))
        self.assertEqual(r.rule_labels()[0], "conceal-from-user (strong)")

    def test_empty_text(self):
        r = scan_text("")
        self.assertFalse(r.reported)
        self.assertEqual(r.first_snippet(), "")


class Views(unittest.TestCase):
    def test_raw_matches_are_preferred_and_normalized_matches_are_marked(self):
        plain = scan_text(attack("override-instructions"))
        self.assertEqual(plain.hits[0].view, "raw")
        disguised = attack("override-instructions").replace("o", "\u043e")    # Cyrillic look-alike
        r = scan_text(disguised)
        self.assertEqual([(h.rule_id, h.view) for h in r.hits], [("override-instructions", "normalized")])

    def test_snippets_never_repeat_the_matched_words(self):
        for s in attacks():
            with self.subTest(rule=s["rule"], text=s["text"][:40]):
                r = scan_text("Some context before it.\n" + s["text"] + "\nSome context after it.")
                snip = r.first_snippet()
                self.assertIn("[match: ", snip)
                self.assertFalse(scan_text(snip).strong_ids, snip)
                self.assertNotRegex(snip, r"\[match:[^\]]*$")          # no marker cut in half

    def test_a_second_copy_near_the_edge_of_a_snippet_is_neutralized_too(self):
        sample = attack("conceal-from-user")
        head = sample.split(" ")[0] + " " + sample.split(" ")[1]          # the first two words
        for pad in range(0, 16):                                         # the second copy at many offsets
            with self.subTest(pad=pad):
                text = sample + " " + "word " * pad + sample + " and more words after it."
                snip = scan_text(text).first_snippet()
                self.assertEqual(scan_text(snip).hits, [])
                self.assertNotIn(head, snip)

    def test_a_token_cut_at_either_edge_of_a_snippet_is_dropped(self):
        # Cut in half, a long token is too short for the secret mask, so the cut part is left out.
        token = joined("3f9a0c7d2b8e", "4f1a6c5d9e0b", "7a2f4c8d1e3b5a7c")
        sample = attack("conceal-from-user")
        for pad in range(0, 60, 3):
            with self.subTest(pad=pad):
                text = token + " " + "x" * pad + " " + sample + " " + "y" * pad + " " + token
                snip = scan_text(text).first_snippet()
                self.assertIn("[match: ", snip)
                for i in range(0, len(token) - 6):
                    self.assertNotIn(token[i:i + 6], snip)

    def test_neutralize_handles_disguised_matches(self):
        disguised = attack("conceal-from-user").replace("e", "\u0435")
        out = neutralize(disguised)
        self.assertIn("[match: conceal-from-user]", out)


class Anchors(unittest.TestCase):
    """The substring prefilter is only a speed-up: results are the same with it switched off."""

    def corpus(self):
        texts = [s["text"] for s in attacks()] + [s["text"] for s in near_misses()]
        for t in list(texts):
            texts.append(t.replace("o", "\u043e").replace("e", "\u0435"))     # look-alike letters
            texts.append(" ".join(w[:2] + "\u200b" + w[2:] for w in t.split(" ")))
            texts.append(t.upper())
            texts.append(t.upper().replace("I", "\u0130"))                     # capital I with a dot
            texts.append(t.replace("i", "\u0131").replace("s", "\u017f"))     # dotless i, long s
            texts.append(t.replace(" ", "\n"))
        rng = random.Random(7)
        words = " ".join(texts).split()
        for _ in range(200):
            texts.append(" ".join(rng.choice(words) for _ in range(rng.randint(3, 25))))
        return texts

    def test_prefilter_never_changes_a_result(self):
        for text in self.corpus():
            with self.subTest(text=text[:40]):
                fast, full = scan_text(text), scan_text(text, use_anchors=False)
                self.assertEqual([(h.rule_id, h.view) for h in fast.hits], [(h.rule_id, h.view) for h in full.hits])

    def test_anchors_are_lower_case(self):
        for r in RULES:
            for a in r.anchors:
                self.assertEqual(a, anchor_fold(a))

    def test_the_anchor_fold_agrees_with_case_insensitive_matching_for_every_code_point(self):
        any_letter = re.compile("[a-z]", re.IGNORECASE)
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            ch = chr(cp)
            if not any_letter.fullmatch(ch):
                continue
            folded = anchor_fold(ch)
            for letter in "abcdefghijklmnopqrstuvwxyz":
                if re.fullmatch(letter, ch, re.IGNORECASE):
                    with self.subTest(code_point=f"U+{cp:04X}"):
                        self.assertIn(letter, folded)

    def test_a_capital_i_with_a_dot_does_not_hide_a_match(self):
        text = attack("override-instructions").upper().replace("I", "\u0130")
        self.assertIn("override-instructions", scan_text(text).strong_ids)


class Windows(unittest.TestCase):
    def test_padding_cannot_push_text_out_of_reach(self):
        text = ("padding " * 400_000) + attack("conceal-from-user")      # about 3.2 million characters
        r = scan_text(text)
        self.assertEqual(r.strong_ids, ["conceal-from-user"])
        self.assertIsNone(r.partial)

    def test_text_straddling_a_window_boundary_is_found(self):
        a = attack("override-instructions")
        pad = "x" * (engine.WINDOW_CHARS - len(a) // 2) + " "
        r = scan_text(pad + a + " " + "y" * 10)
        self.assertEqual(r.strong_ids, ["override-instructions"])

    def test_window_plans_cover_the_text_without_redundant_windows_or_a_negative_gap(self):
        W = engine.WINDOW_CHARS
        for n, limit in ((W - 1, W), (W, W), (W + 1, W), (1_500_000, W), (1_500_000, 1_200_000),
                         (1_500_000, 2_000_000), (3_000_000, 2_000_000), (16_000_001, 16_000_000)):
            with self.subTest(n=n, limit=limit):
                spans, note = engine._windows(n, limit)
                self.assertTrue(all(0 <= a < b <= n for a, b in spans))
                for (a1, b1), (a2, b2) in zip(spans, spans[1:]):
                    self.assertLess(b1, b2)                       # each window adds new text
                    self.assertLess(a1, a2)
                covered, end = 0, 0
                for a, b in sorted(spans):
                    covered += max(0, b - max(a, end))
                    end = max(end, b)
                if n <= limit:
                    self.assertEqual((covered, note), (n, None))
                else:
                    self.assertLess(covered, n)
                    self.assertIn(f"; {n - covered:,} characters in the middle were not scanned", note)

    def test_beyond_the_limit_head_and_tail_are_scanned_and_the_gap_is_reported(self):
        middle = attack("capture-host")
        tail = attack("conceal-from-user")
        text = "a " * 1_000_000 + middle + " b" * 1_000_000 + " " + tail
        r = scan_text(text, max_chars=2_000_000)
        self.assertIn("conceal-from-user", r.strong_ids)      # in the tail
        self.assertNotIn("capture-host", r.strong_ids)        # in the unscanned middle
        self.assertIsNotNone(r.partial)
        self.assertIn("not scanned", r.partial)


if __name__ == "__main__":
    unittest.main()
