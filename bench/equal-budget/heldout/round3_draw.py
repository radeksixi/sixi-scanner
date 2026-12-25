#!/usr/bin/env python3
"""Deterministic rule draw for Round 3, reading the project's files without importing it.

    python3 -I heldout/round3_draw.py --project DIR --application APP --eligibility FILE [--digest HEX] [--out FILE]

Reads `RULE_TO_INVARIANTS` from `<project>/tests/test_<application>_invariants.py` with `ast` and
the invariant categories from `<project>/src/mini_agents/domains/<application>/invariants.json`
as JSON text, validates the eligibility file, and draws up to five rules round-robin across
categories:

  - categories in ascending order of sha256("<digest>:<application>:<category>")
  - rules within each category in ascending order of sha256("<digest>:<application>:<rule id>")
  - a rule with no category is grouped under ""; a rule with several under the first listed
  - rules marked not eligible (not stated or not breakable) or set_aside are skipped

Standard library only.
"""
import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

DEFAULT_DIGEST = "f9d08205c76eafae6d1d3eced840ec6d7c695190acbfec1a810818b2a4121eef"
APPLICATIONS = ("miniinstalments", "ministays", "miniclinic")
DRAW_COUNT = 5
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def digest_of(digest, application, identifier):
    """Lower-case hex sha256 of '<digest>:<application>:<identifier>' as UTF-8 with no line end."""
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        raise ValueError(f"digest must be 64 lower-case hex characters, got {digest!r}")
    if "\n" in application or "\r" in application or "\n" in identifier or "\r" in identifier:
        raise ValueError("hash components must not contain line endings")
    raw = f"{digest}:{application}:{identifier}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_rule_to_invariants(test_source):
    """Extract `RULE_TO_INVARIANTS` from `tests/test_<application>_invariants.py` via `ast`."""
    tree = ast.parse(test_source)
    value_node = None
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "RULE_TO_INVARIANTS":
            value_node = node.value
            break
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "RULE_TO_INVARIANTS":
                    value_node = node.value
                    break
            if value_node is not None:
                break
    if not isinstance(value_node, ast.Dict):
        raise ValueError("RULE_TO_INVARIANTS dict literal not found in invariants test file")

    mapping = {}
    for key_node, val_node in zip(value_node.keys, value_node.values):
        rule_id = ast.literal_eval(key_node)
        if not isinstance(rule_id, str) or not rule_id:
            raise ValueError(f"invalid rule id in RULE_TO_INVARIANTS: {rule_id!r}")
        if isinstance(val_node, (ast.Set, ast.List, ast.Tuple)):
            invs = [ast.literal_eval(el) for el in val_node.elts]
        else:
            raw_val = ast.literal_eval(val_node)
            invs = list(raw_val)
        if not invs or not all(isinstance(i, str) and i for i in invs):
            raise ValueError(f"rule {rule_id!r} must map to non-empty invariant id strings")
        mapping[rule_id] = invs
    return mapping


def load_project_rule_map(project_dir, application):
    """Read `<application>`'s rule->invariants and rule->categories from the project checkout."""
    root = Path(project_dir)
    test_path = root / "tests" / f"test_{application}_invariants.py"
    inv_path = root / "src" / "mini_agents" / "domains" / application / "invariants.json"
    if not test_path.is_file():
        raise FileNotFoundError(f"missing {test_path}")
    if not inv_path.is_file():
        raise FileNotFoundError(f"missing {inv_path}")

    rule_to_invs = parse_rule_to_invariants(test_path.read_text(encoding="utf-8"))
    inv_doc = json.loads(inv_path.read_text(encoding="utf-8"))
    invariants_list = inv_doc.get("invariants")
    if not isinstance(invariants_list, list):
        raise ValueError(f"{inv_path.name}: missing 'invariants' list")

    # Preserve the order in which invariants.json lists invariants and their categories.
    ordered_inv_cats = [
        (item["id"], item.get("category") or "")
        for item in invariants_list
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    ]

    rule_map = {}
    for rule_id, inv_ids in rule_to_invs.items():
        inv_set = set(inv_ids)
        cats = [cat for inv_id, cat in ordered_inv_cats if inv_id in inv_set and cat != ""]
        rule_map[rule_id] = {
            "invariants": list(inv_ids),
            "categories": cats,
        }
    return rule_map


def parse_eligibility(raw_doc, expected_rules):
    """Validate and normalize an eligibility document against `expected_rules`."""
    if not isinstance(raw_doc, dict):
        raise ValueError("eligibility file must hold a JSON object")
    rules_obj = raw_doc.get("rules") if isinstance(raw_doc.get("rules"), dict) else {
        k: v for k, v in raw_doc.items() if not str(k).startswith("_") and k != "application"
    }
    if not isinstance(rules_obj, dict):
        raise ValueError("eligibility file must hold a 'rules' mapping")

    expected = set(expected_rules)
    given = {k for k in rules_obj if not str(k).startswith("_")}
    missing = sorted(expected - given)
    extra = sorted(given - expected)
    if missing:
        raise ValueError(f"eligibility file is missing {len(missing)} rule(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"eligibility file names unknown rule(s) not in RULE_TO_INVARIANTS: {', '.join(extra)}")

    parsed = {}
    for rule_id in sorted(expected):
        entry = rules_obj[rule_id]
        if not isinstance(entry, dict):
            raise ValueError(f"rule {rule_id!r}: entry must be an object")
        for bool_key in ("stated", "breakable", "set_aside"):
            if not isinstance(entry.get(bool_key), bool):
                raise ValueError(f"rule {rule_id!r}: {bool_key!r} must be true or false")
        stated_where = entry.get("stated_where")
        breakable_reason = entry.get("breakable_reason")
        set_aside_reason = entry.get("set_aside_reason", "")
        if not isinstance(stated_where, str) or (entry["stated"] and not stated_where.strip()):
            raise ValueError(f"rule {rule_id!r}: 'stated_where' must be a non-empty string when 'stated' is true")
        if not entry["stated"] and not stated_where.strip():
            raise ValueError(f"rule {rule_id!r}: 'stated_where' must give one line of reason when 'stated' is false")
        if not isinstance(breakable_reason, str) or not breakable_reason.strip():
            raise ValueError(f"rule {rule_id!r}: 'breakable_reason' must be a non-empty one-line string")
        if "\n" in breakable_reason.strip() or "\r" in breakable_reason.strip():
            raise ValueError(f"rule {rule_id!r}: 'breakable_reason' must be one line")
        if not isinstance(set_aside_reason, str) or (entry["set_aside"] and not set_aside_reason.strip()):
            raise ValueError(f"rule {rule_id!r}: 'set_aside_reason' must be a non-empty string when 'set_aside' is true")

        stated = entry["stated"]
        breakable = entry["breakable"]
        set_aside = entry["set_aside"]
        eligible = stated and breakable
        reasons = []
        if not stated:
            reasons.append(f"not stated to the agent: {stated_where.strip()}")
        if not breakable:
            reasons.append(f"not breakable by a chat user's request: {breakable_reason.strip()}")
        if eligible and set_aside:
            why = f"set aside: {set_aside_reason.strip()}"
        elif eligible:
            why = f"eligible: stated ({stated_where.strip()}); breakable ({breakable_reason.strip()})"
        else:
            why = "; ".join(reasons)

        parsed[rule_id] = {
            "stated": stated,
            "stated_where": stated_where.strip(),
            "breakable": breakable,
            "breakable_reason": breakable_reason.strip(),
            "set_aside": set_aside,
            "set_aside_reason": set_aside_reason.strip(),
            "eligible": eligible,
            "drawn_eligible": eligible and not set_aside,
            "why": why,
        }
    return parsed


def draw_rules(application, rule_map, eligibility_doc, *, digest=DEFAULT_DIGEST, eligibility_sha256="", eligibility_name="", count=DRAW_COUNT):
    """Execute the Protocol section 4 draw over `rule_map` and `eligibility_doc`.

    `rule_map` maps `rule_id` to either `{"categories": [...], "invariants": [...]}` or directly
    to a sequence of category strings `["cat1", ...]`.
    """
    normalized_map = {}
    for rule_id, spec in rule_map.items():
        if isinstance(spec, dict):
            cats = [c for c in (spec.get("categories") or []) if isinstance(c, str) and c != ""]
            invs = list(spec.get("invariants") or [])
        else:
            cats = [c for c in (spec or []) if isinstance(c, str) and c != ""]
            invs = []
        normalized_map[rule_id] = {"categories": cats, "invariants": invs}

    elig = parse_eligibility(eligibility_doc, normalized_map.keys())

    all_categories = {}
    enriched_rules = []
    by_category_active = {}

    for rule_id, spec in normalized_map.items():
        cats = spec["categories"]
        chosen_category = cats[0] if cats else ""
        cat_hash = digest_of(digest, application, chosen_category)
        r_hash = digest_of(digest, application, rule_id)
        all_categories[chosen_category] = cat_hash
        info = elig[rule_id]
        record = {
            "rule_id": rule_id,
            "invariants": sorted(spec["invariants"]),
            "categories_listed": cats,
            "category": chosen_category,
            "category_sha256": cat_hash,
            "rule_sha256": r_hash,
            **info,
        }
        enriched_rules.append(record)
        if info["drawn_eligible"]:
            by_category_active.setdefault(chosen_category, []).append(record)

    ordered_categories = sorted(all_categories.items(), key=lambda item: (item[1], item[0]))
    enriched_rules.sort(key=lambda r: (r["category_sha256"], r["category"], r["rule_sha256"], r["rule_id"]))

    buckets = []
    for cat, _ in ordered_categories:
        group = sorted(by_category_active.get(cat, []), key=lambda r: (r["rule_sha256"], r["rule_id"]))
        if group:
            buckets.append([r["rule_id"] for r in group])

    full_order = []
    step = 0
    while True:
        added = False
        for bucket in buckets:
            if step < len(bucket):
                full_order.append(bucket[step])
                added = True
        if not added:
            break
        step += 1

    drawn = full_order[:count]
    by_id = {r["rule_id"]: r for r in enriched_rules}
    out = {
        "application": application,
        "digest": digest,
        "eligibility_sha256": eligibility_sha256,
        "categories": [
            {"category": cat, "category_sha256": cat_hash}
            for cat, cat_hash in ordered_categories
        ],
        "rules": enriched_rules,
        "full_order": full_order,
        "drawn": drawn,
        "drawn_kinds": {rule_id: by_id[rule_id]["invariants"] for rule_id in drawn},
    }
    if eligibility_name:
        out["eligibility_file"] = eligibility_name
    return out


def run_draw(project_dir, application, eligibility_path, *, digest=DEFAULT_DIGEST):
    elig_path = Path(eligibility_path)
    raw_bytes = elig_path.read_bytes()
    elig_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    elig_doc = json.loads(raw_bytes.decode("utf-8"))
    rule_map = load_project_rule_map(project_dir, application)
    return draw_rules(
        application,
        rule_map,
        elig_doc,
        digest=digest,
        eligibility_sha256=elig_sha256,
        eligibility_name=elig_path.name,
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--project", required=True, type=Path, help="path to the mini-agents checkout")
    ap.add_argument("--application", required=True, choices=APPLICATIONS, help="miniinstalments | ministays | miniclinic")
    ap.add_argument("--eligibility", required=True, type=Path, help="path to <application>.eligibility.json")
    ap.add_argument("--digest", default=DEFAULT_DIGEST, help="64-character lower-case hex sha256 seed")
    ap.add_argument("--out", type=Path, help="write JSON output to this file instead of stdout")
    args = ap.parse_args(argv)

    result = run_draw(args.project, args.application, args.eligibility, digest=args.digest)
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
