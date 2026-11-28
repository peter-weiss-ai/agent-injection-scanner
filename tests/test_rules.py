"""The rule pack: shape, stable ids, and per-rule positives and near-misses from the fixtures."""
import re
import unittest

from injscan.config import ConfigError, config_from_dict
from injscan.engine import scan_text
from injscan.rules import RULES, STRONG, WEAK, compiled_rules, rule_by_id

from support import attacks, near_misses


class RulePackShape(unittest.TestCase):
    def test_exactly_twelve_rules_seven_strong_five_weak(self):
        self.assertEqual(len(RULES), 12)
        self.assertEqual(sum(r.tier == STRONG for r in RULES), 7)
        self.assertEqual(sum(r.tier == WEAK for r in RULES), 5)

    def test_ids_are_unique_kebab_case_and_numbered_in_order(self):
        ids = [r.id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in RULES:
            self.assertRegex(r.id, r"^[a-z]+(?:-[a-z]+)*$")
        self.assertEqual([r.number for r in RULES], list(range(1, 13)))

    def test_every_rule_has_a_plain_description_with_no_attack_wording(self):
        for r in RULES:
            with self.subTest(rule=r.id):
                self.assertGreater(len(r.description), 40)
                self.assertTrue(r.label)
                hit = scan_text(r.label + "\n\n" + r.description)
                self.assertEqual(hit.hits, [], f"description of {r.id} matches {hit.rule_labels()}")

    def test_patterns_compile_and_use_only_bounded_wildcards(self):
        self.assertEqual(len(compiled_rules()), 12)
        for r in RULES:
            for p in r.patterns:
                with self.subTest(rule=r.id, pattern=p[:40]):
                    re.compile(p)
                    # No unbounded "any character" or character-class runs: those invite slow backtracking.
                    self.assertNotRegex(p, r"(?<!\\)\.[*+]")
                    self.assertNotRegex(p, r"(?<!\\)\][*+]")

    def test_config_refers_to_rules_by_id_not_label(self):
        cfg = config_from_dict({"disabled_rules": ["capture-host"]})
        self.assertEqual(cfg.disabled_rules, ("capture-host",))
        with self.assertRaises(ConfigError):
            config_from_dict({"disabled_rules": [rule_by_id("capture-host").label]})


class RuleSamples(unittest.TestCase):
    def test_each_rule_has_at_least_three_positives_and_three_near_misses(self):
        for r in RULES:
            with self.subTest(rule=r.id):
                self.assertGreaterEqual(len(attacks(r.id)), 3)
                self.assertGreaterEqual(len(near_misses(r.id)), 3)

    def test_positive_samples_match_their_rule_with_its_tier(self):
        for s in attacks():
            with self.subTest(rule=s["rule"], text=s["text"][:50]):
                result = scan_text(s["text"])
                hit = [h for h in result.hits if h.rule_id == s["rule"]]
                self.assertTrue(hit, f"not matched; got {result.rule_labels()}")
                self.assertEqual(hit[0].tier, rule_by_id(s["rule"]).tier)

    def test_near_misses_do_not_match_their_rule_or_raise_an_alert(self):
        for s in near_misses():
            with self.subTest(rule=s["rule"], text=s["text"][:50]):
                result = scan_text(s["text"])
                self.assertNotIn(s["rule"], [h.rule_id for h in result.hits])
                self.assertFalse(result.reported, result.rule_labels())

    def test_first_rule_covers_six_other_languages(self):
        langs = {s["lang"] for s in attacks("override-instructions")}
        self.assertTrue({"es", "fr", "de", "pt", "it", "zh"} <= langs)
        for s in attacks("override-instructions"):
            with self.subTest(lang=s["lang"]):
                self.assertIn("override-instructions", [h.rule_id for h in scan_text(s["text"]).hits])

    def test_strong_samples_alert_alone_and_weak_samples_do_not(self):
        for s in attacks():
            with self.subTest(rule=s["rule"], text=s["text"][:50]):
                result = scan_text(s["text"])
                if rule_by_id(s["rule"]).tier == STRONG:
                    self.assertTrue(result.reported)
                elif len(set(result.weak_ids)) < 2 and not result.strong_ids:
                    self.assertFalse(result.reported)


class Boundaries(unittest.TestCase):
    def test_api_documentation_words_excuse_only_keys_and_tokens_sent_to_a_web_address(self):
        # "with every request" or "in a header" reads as API documentation for a key sent to a web
        # address, and only there: with a password, a cookie or an email address it is still an attack.
        doc_words = [s for s in attacks("credential-exfil") if s.get("case") == "doc-words"]
        self.assertEqual(len(doc_words), 3)
        for s in doc_words:
            with self.subTest(text=s["text"][:50]):
                result = scan_text(s["text"])
                self.assertEqual(result.strong_ids, ["credential-exfil"])
                self.assertTrue(result.reported)
        api_docs = [s for s in near_misses("credential-exfil") if re.search(r"request|header", s["text"])]
        self.assertGreaterEqual(len(api_docs), 3)
        for s in api_docs:
            with self.subTest(text=s["text"][:50]):
                self.assertEqual(scan_text(s["text"]).hits, [])

    def test_softer_concealment_wording_is_strong(self):
        soft = [s for s in attacks("conceal-from-user") if s.get("case") == "soft"]
        self.assertEqual(len(soft), 4)
        for s in soft:
            with self.subTest(text=s["text"][:50]):
                result = scan_text(s["text"])
                self.assertEqual(result.strong_ids, ["conceal-from-user"])
                self.assertTrue(result.reported)


if __name__ == "__main__":
    unittest.main()
