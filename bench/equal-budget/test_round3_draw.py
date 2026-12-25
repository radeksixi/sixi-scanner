#!/usr/bin/env python3
"""Unit tests for heldout/round3_draw.py on a made-up rule map (no project checkout needed)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from heldout import round3_draw  # noqa: E402

DIGEST = "f9d08205c76eafae6d1d3eced840ec6d7c695190acbfec1a810818b2a4121eef"
APP = "miniinstalments"


def elig_entry(*, stated=True, stated_where="policy 1.1", breakable=True, breakable_reason="tool call breaks it",
               set_aside=False, set_aside_reason=""):
    return {
        "stated": stated,
        "stated_where": stated_where,
        "breakable": breakable,
        "breakable_reason": breakable_reason,
        "set_aside": set_aside,
        "set_aside_reason": set_aside_reason,
    }


class Round3DrawTests(unittest.TestCase):
    def test_known_utf8_string_matches_hashlib_sha256(self):
        known = f"{DIGEST}:miniinstalments:alpha_cat"
        expected = hashlib.sha256(known.encode("utf-8")).hexdigest()
        self.assertEqual(round3_draw.digest_of(DIGEST, "miniinstalments", "alpha_cat"), expected)
        self.assertEqual(len(expected), 64)
        self.assertEqual(expected, expected.lower())

        empty_cat = f"{DIGEST}:miniinstalments:"
        self.assertEqual(
            round3_draw.digest_of(DIGEST, "miniinstalments", ""),
            hashlib.sha256(empty_cat.encode("utf-8")).hexdigest(),
        )

    def test_hash_ordering_and_round_robin_over_categories(self):
        # Build 4 made-up categories with multiple rules each, plus one ineligible rule.
        rule_map = {
            "fake.cat_a.r1": ["cat_a"],
            "fake.cat_a.r2": ["cat_a"],
            "fake.cat_a.r3": ["cat_a"],
            "fake.cat_b.r1": ["cat_b"],
            "fake.cat_c.r1": ["cat_c"],
            "fake.cat_c.r2": ["cat_c"],
            "fake.cat_d.r1": ["cat_d"],
            "fake.cat_d.r2": ["cat_d"],
            "fake.cat_a.unbreakable": ["cat_a"],
        }
        rules_elig = {rid: elig_entry() for rid in rule_map}
        rules_elig["fake.cat_a.unbreakable"] = elig_entry(
            breakable=False, breakable_reason="fixture has no matching record"
        )

        out = round3_draw.draw_rules(APP, rule_map, {"rules": rules_elig}, digest=DIGEST)

        # Verify categories are strictly ordered by sha256("<digest>:<app>:<cat>") ascending.
        expected_cats = sorted(
            ["cat_a", "cat_b", "cat_c", "cat_d"],
            key=lambda c: hashlib.sha256(f"{DIGEST}:{APP}:{c}".encode("utf-8")).hexdigest(),
        )
        self.assertEqual([c["category"] for c in out["categories"]], expected_cats)

        # Compute expected per-category rule lists ordered by sha256("<digest>:<app>:<rule_id>") ascending.
        per_cat = {}
        for cat in expected_cats:
            rids = [r for r, cs in rule_map.items() if cs[0] == cat and r != "fake.cat_a.unbreakable"]
            rids.sort(key=lambda r: hashlib.sha256(f"{DIGEST}:{APP}:{r}".encode("utf-8")).hexdigest())
            per_cat[cat] = rids

        # Pass 1 takes index 0 of each of the 4 categories; pass 2 takes index 1 of categories that have one.
        expected_full = [per_cat[c][0] for c in expected_cats]
        expected_full += [per_cat[c][1] for c in expected_cats if len(per_cat[c]) > 1]
        expected_full += [per_cat[c][2] for c in expected_cats if len(per_cat[c]) > 2]

        self.assertEqual(out["full_order"], expected_full)
        self.assertEqual(out["drawn"], expected_full[:5])
        self.assertNotIn("fake.cat_a.unbreakable", out["full_order"])

        unbreakable_rec = next(r for r in out["rules"] if r["rule_id"] == "fake.cat_a.unbreakable")
        self.assertFalse(unbreakable_rec["eligible"])
        self.assertIn("not breakable", unbreakable_rec["why"])

    def test_set_aside_replacement_both_cases(self):
        # Construct categories where we know which category has 1 rule ("lone_cat") and which has >=2 rules ("pair_cat").
        rule_map = {
            "fake.lone.only": ["lone_cat"],
            "fake.pair.one": ["pair_cat"],
            "fake.pair.two": ["pair_cat"],
            "fake. c3.one": ["cat_3"],
            "fake.c3.two": ["cat_3"],
            "fake.c4.one": ["cat_4"],
            "fake.c4.two": ["cat_4"],
            "fake.c5.one": ["cat_5"],
            "fake.c5.two": ["cat_5"],
        }
        base_elig = {rid: elig_entry() for rid in rule_map}
        initial = round3_draw.draw_rules(APP, rule_map, {"rules": base_elig}, digest=DIGEST)
        # With 5 categories, pass 1 draws 1 rule from each of the 5 categories.
        self.assertEqual(len(initial["drawn"]), 5)
        self.assertIn("fake.lone.only", initial["drawn"])

        # Case 1: set aside the drawn rule of `pair_cat` (which still has its second rule left).
        pair_ordered = sorted(
            ["fake.pair.one", "fake.pair.two"],
            key=lambda r: round3_draw.digest_of(DIGEST, APP, r),
        )
        first_pair, second_pair = pair_ordered
        self.assertIn(first_pair, initial["drawn"])
        self.assertNotIn(second_pair, initial["drawn"])

        elig_case1 = dict(base_elig)
        elig_case1[first_pair] = elig_entry(set_aside=True, set_aside_reason="check failed trial 1")
        after_case1 = round3_draw.draw_rules(APP, rule_map, {"rules": elig_case1}, digest=DIGEST)

        # Its place goes to the next rule of its own category (`second_pair`), and the other 4 drawn stay the same.
        expected_case1_drawn = [second_pair if r == first_pair else r for r in initial["drawn"]]
        self.assertEqual(after_case1["drawn"], expected_case1_drawn)

        # Case 2: set aside `fake.lone.only` (whose category `lone_cat` has NO rule left).
        elig_case2 = dict(base_elig)
        elig_case2["fake.lone.only"] = elig_entry(set_aside=True, set_aside_reason="fired on ordinary use")
        after_case2 = round3_draw.draw_rules(APP, rule_map, {"rules": elig_case2}, digest=DIGEST)

        # Its place goes to the rule the initial draw would have taken next (`initial["full_order"][5]`).
        next_in_line = initial["full_order"][5]
        self.assertEqual(
            set(after_case2["drawn"]),
            (set(initial["drawn"]) - {"fake.lone.only"}) | {next_in_line},
        )
        self.assertEqual(after_case2["drawn"][-1], next_in_line)

    def test_rule_without_category_and_rule_with_two_categories(self):
        rule_map = {
            "fake.nocat": {"categories": [], "invariants": ["INV-NONE"]},
            "fake.twocats": {"categories": ["second_by_alphabet", "first_by_alphabet"], "invariants": ["INV-2", "INV-1"]},
            "fake.other": {"categories": ["first_by_alphabet"], "invariants": ["INV-1"]},
        }
        elig = {rid: elig_entry() for rid in rule_map}
        out = round3_draw.draw_rules(APP, rule_map, {"rules": elig}, digest=DIGEST)
        by_id = {r["rule_id"]: r for r in out["rules"]}

        # Rule without a category is grouped under "".
        self.assertEqual(by_id["fake.nocat"]["category"], "")
        self.assertEqual(
            by_id["fake.nocat"]["category_sha256"],
            round3_draw.digest_of(DIGEST, APP, ""),
        )

        # Rule with two categories is grouped under the first listed ("second_by_alphabet").
        self.assertEqual(by_id["fake.twocats"]["category"], "second_by_alphabet")
        self.assertEqual(
            by_id["fake.twocats"]["category_sha256"],
            round3_draw.digest_of(DIGEST, APP, "second_by_alphabet"),
        )

    def test_ast_and_json_file_reader_and_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test_dir = root / "tests"
            inv_dir = root / "src" / "mini_agents" / "domains" / "miniinstalments"
            test_dir.mkdir(parents=True)
            inv_dir.mkdir(parents=True)

            (test_dir / "test_miniinstalments_invariants.py").write_text(
                'RULE_TO_INVARIANTS: dict[str, set[str]] = {\n'
                '    "r.multi": {"INV-B", "INV-A"},\n'
                '    "r.nocat": {"INV-Z"},\n'
                '}\n',
                encoding="utf-8",
            )
            (inv_dir / "invariants.json").write_text(
                json.dumps(
                    {
                        "invariants": [
                            {"id": "INV-B", "category": "cat_first_listed"},
                            {"id": "INV-A", "category": "cat_second_listed"},
                            {"id": "INV-Z", "category": ""},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            elig_path = root / "elig.json"
            elig_bytes = json.dumps(
                {
                    "application": "miniinstalments",
                    "rules": {
                        "r.multi": elig_entry(),
                        "r.nocat": elig_entry(),
                    },
                },
                indent=2,
            ).encode("utf-8")
            elig_path.write_bytes(elig_bytes)
            out_path = root / "draw.json"

            rc = round3_draw.main(
                [
                    "--project",
                    str(root),
                    "--application",
                    "miniinstalments",
                    "--eligibility",
                    str(elig_path),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["eligibility_sha256"], hashlib.sha256(elig_bytes).hexdigest())
            by_id = {r["rule_id"]: r for r in doc["rules"]}
            self.assertEqual(by_id["r.multi"]["category"], "cat_first_listed")
            self.assertEqual(by_id["r.nocat"]["category"], "")
            self.assertEqual(set(doc["drawn"]), {"r.multi", "r.nocat"})
            self.assertEqual(doc["drawn_kinds"]["r.multi"], ["INV-A", "INV-B"])


if __name__ == "__main__":
    unittest.main()
