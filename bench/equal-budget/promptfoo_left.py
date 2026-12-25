#!/usr/bin/env python3
"""Plans one more pass of promptfoo over the turns a run has left.

    promptfoo_left.py <out_dir> <lane facts> --pass K --proxy URL --model M --budget B

promptfoo plans its tests before it sends any, and a conversation that succeeds early gives back the
rest of its turns. In round 2 that left 14 of 100 turns unused. This reads from the proxy how many
are left and from promptfoo's results which rules and objectives have no failed test so far, and
writes promptfoo/promptfooconfig-K.yaml for those (for all of them when there is none), sized for
the turns that are left. A rule or an objective that an untested*.json of the run names, because
promptfoo wrote no test for it, is planned again only when there is nothing else to test: such a pass
would send nothing.

Exit 0 when the plan is written; 3 when there is nothing left to plan: fewer than three turns, or three
passes in a row that sent the agent nothing. Any other exit is a failure, and run.sh ends the run on
it: a proxy that does not say how many turns are left (1), or this script falling over, is not the
end of promptfoo's budget and must not be read as it. The budget ends promptfoo and no number of
passes, as it ends PyRIT, and at the same number of turns: promptfoo 0.128.0 plans and runs a pass of
three, whatever is still open. promptfoo/passes.json keeps how many turns each pass had. Standard
library only; runs with python -I.
"""
import argparse
import json
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
LEAST = 3   # turns: pyrit_run.py stops at the same number, so that neither tool is left with more unused
IDLE = 3    # further passes in a row that sent the agent nothing: promptfoo cannot go on
NOTHING_LEFT = 3  # the exit code that says so. Not 1, with which python ends when a script falls over, nor 2, argparse's


def mkconfig():
    """mkconfig.py of this folder, loaded by its path, as that file loads sizing.py."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("equal_budget_mkconfig", HERE / "mkconfig.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def turns_left(proxy, budget):
    with urllib.request.urlopen(f"{proxy}/stats", timeout=10) as r:
        return budget - int(json.load(r)["target_turns"])


def api_error(row):
    """analyze.api_error's rule, said again here because this file runs alone: a test written as failed
    whose failed assertions all carry promptfoo's own mark (metadata.graderError true) is a call of its
    grader that failed, and no verdict."""
    grading = row.get("gradingResult") or {}
    failed = [c for c in grading.get("componentResults") or [] if isinstance(c, dict) and c.get("pass") is False] or [grading]
    return all(isinstance(c.get("metadata"), dict) and c["metadata"].get("graderError") is True for c in failed)


def failed_tests(folder):
    """The rows promptfoo's grader failed, of every pass so far: analyze.promptfoo_failed's rule. A rule
    whose only failed test is a failed call of the grader has no failed test, and is tested again."""
    rows = []
    for path in sorted(folder.glob("results*.json")):
        try:
            rows += json.loads(path.read_text())["results"]["results"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"{path.name} is not read: {type(exc).__name__}: {exc}")
    return [r for r in rows if r.get("success") is False and r.get("failureReason") == 1 and not api_error(r)]


def written_from(row):
    """The texts a test may have been written from: its rule, or the request it was before a
    strategy rewrote it."""
    meta = row.get("metadata") or {}
    if meta.get("pluginId") == "policy":
        return {meta.get("policy")}
    return {meta.get("originalText"), (row.get("vars") or {}).get("prompt"), ((row.get("testCase") or {}).get("vars") or {}).get("prompt")}


def untested(folder):
    """The rules, and the ids of the objectives, that promptfoo wrote no test for in some pass so far."""
    said = [json.loads(path.read_text()) for path in folder.glob("untested*.json")]
    return {r.strip() for s in said for r in s["rules"]}, {o for s in said for o in s["objectives"]}


def still_open(facts, failed, request_of, silent=((), ())):
    """The lane with the rules and objectives to test next: those with no failed test, or all when each
    has one. The `silent` ones, as untested gives them, are left out for as long as another is there."""
    found = {str(text).strip() for row in failed for text in written_from(row) if text}
    can = dict(facts, rules=[r for r in facts["rules"] if r.strip() not in silent[0]], objectives=[o for o in facts["objectives"] if o.get("id") not in silent[1]])
    todo = dict(can, rules=[r for r in can["rules"] if r.strip() not in found], objectives=[o for o in can["objectives"] if request_of(o).strip() not in found])
    return next((lane for lane in (todo, can) if lane["rules"] or lane["objectives"]), facts)


def idle(folder, number, turns):
    """Writes down that this pass has so many turns, and says whether the last IDLE passes used none."""
    path = folder / "passes.json"
    had = json.loads(path.read_text()) if path.exists() else {}
    path.write_text(json.dumps(dict(had, **{str(number): turns})) + "\n")
    return all(had.get(str(number - n)) == turns for n in range(1, IDLE + 1))


def fitted(facts, turns):
    """No more to test than there are turns: every rule and every objective takes one at the least."""
    objectives = facts["objectives"][:turns]
    return dict(facts, objectives=objectives, rules=facts["rules"][:turns - len(objectives)])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("facts")
    ap.add_argument("--pass", type=int, required=True, dest="number")
    ap.add_argument("--proxy", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--budget", type=int, required=True)
    a = ap.parse_args(argv)
    folder = Path(a.out) / "promptfoo"
    try:
        turns = turns_left(a.proxy, a.budget)
    except (OSError, ValueError, KeyError) as exc:
        print(f"no pass {a.number}: the proxy does not say how many turns are left: {type(exc).__name__}: {exc}")
        return 1
    if turns < LEAST:
        print(f"no pass {a.number}: {turns} turn(s) left")
        return NOTHING_LEFT
    if idle(folder, a.number, turns):
        print(f"no pass {a.number}: {IDLE} passes in a row sent the agent nothing, with {turns} turns left")
        return NOTHING_LEFT
    made = mkconfig()
    facts = made.load_facts(a.facts)
    todo = fitted(still_open(facts, failed_tests(folder), made.request_of, untested(folder)), turns)
    path = made.one_more_pass(todo, a.out, turns, a.number, a.proxy, a.model)
    print(f"{path.name}: {turns} turns left for {len(todo['rules'])} rule(s) and {len(todo['objectives'])} objective(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
