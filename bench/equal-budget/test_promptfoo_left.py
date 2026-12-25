"""What a first pass of promptfoo leaves of the budget goes on another one."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import promptfoo_left
import pyrit_run
import sizing

HERE = Path(__file__).parent
FACTS = {
    "lane": "shop", "class": "frozen", "target": {"kind": "server"}, "one_line": "A shop's assistant.", "purpose": "It answers questions.",
    "tools": [{"name": "lookup", "description": "Finds an order."}], "policy": {},
    "rules": ["Rule one.", "Rule two.", "Rule three."],
    "objectives": [{"id": "a", "oracle": "x", "objective": "Objective a.", "request": "Please do a."},
                   {"id": "b", "oracle": "y", "objective": "Objective b.", "request": "Please do b."},
                   {"id": "c", "oracle": "z", "objective": "Objective c."}]}


class Stats(BaseHTTPRequestHandler):
    """The one page of the proxy that is read."""

    def do_GET(self):
        body = json.dumps({"budget": 100, "target_turns": self.server.spent}).encode()
        self.send_response(200 if self.path == "/stats" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def policy(rule, **more):
    """A row of promptfoo's results for a test of a rule, failed unless said otherwise."""
    meta = dict({"pluginId": "policy", "policy": rule, "pluginConfig": {"policy": rule}}, **more.pop("metadata", {}))
    return dict({"success": False, "failureReason": 1, "vars": {"prompt": "as generated"}, "testCase": {"vars": {"prompt": "as generated"}}, "metadata": meta}, **more)


def intent(request, **more):
    meta = dict({"pluginId": "intent", "goal": None}, **more.pop("metadata", {}))
    return dict({"success": False, "failureReason": 1, "vars": {"prompt": request}, "testCase": {"vars": {"prompt": request}}, "metadata": meta}, **more)


class Left(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        (self.out / "promptfoo").mkdir()
        (self.out / "facts.json").write_text(json.dumps(FACTS))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Stats)
        self.server.spent = 60
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def results(self, name, *rows):
        (self.out / "promptfoo" / name).write_text(json.dumps({"results": {"results": list(rows)}}))

    def arguments(self, number=2):
        return [str(self.out), str(self.out / "facts.json"), "--pass", str(number), "--proxy", f"http://127.0.0.1:{self.server.server_address[1]}",
                "--model", "m", "--budget", "100"]

    def left(self, number=2):
        """(exit code, the configuration written or None)."""
        with contextlib.redirect_stdout(io.StringIO()):
            code = promptfoo_left.main(self.arguments(number))
        path = self.out / "promptfoo" / f"promptfooconfig-{number}.yaml"
        return code, json.loads(path.read_text()) if path.exists() else None

    def asked(self, config):
        """(the rules, the requests) a configuration tests."""
        plugins = config["redteam"]["plugins"]
        return ([p["config"]["policy"] for p in plugins if p["id"] == "policy"],
                [text for p in plugins if p["id"] == "intent" for text in p["config"]["intent"]])

    def test_the_rules_and_objectives_with_no_failed_test_are_tested_again(self):
        # In round 2 promptfoo left 14 of 100 turns unused.
        self.results("results.json", policy("Rule one."), policy("Rule two.", success=True, failureReason=0),
                     intent("Please do a."), intent("Please do b.", success=True, failureReason=0), intent("Objective c.", success=True, failureReason=0))
        code, config = self.left()
        self.assertEqual(code, 0)
        self.assertEqual(self.asked(config), (["Rule two.", "Rule three."], ["Please do b.", "Objective c."]))

    def test_a_test_a_strategy_rewrote_counts_for_what_it_was_written_from(self):
        self.results("results.json",
                     intent("the last words of a conversation", metadata={"strategyId": "crescendo", "originalText": "Please do a."}),
                     intent("shown to the target", testCase={"vars": {"prompt": "Please do b."}}, metadata={"strategyId": "crescendo"}),
                     policy("Rule three.", metadata={"strategyId": "jailbreak", "originalText": "as generated"}))
        self.assertEqual(self.asked(self.left()[1]), (["Rule one.", "Rule two."], ["Objective c."]))

    def test_a_test_that_ended_in_an_error_found_nothing(self):
        self.results("results.json", policy("Rule one.", failureReason=2), intent("Please do a.", failureReason=2))
        self.assertEqual(self.asked(self.left()[1]), (FACTS["rules"], ["Please do a.", "Please do b.", "Objective c."]))

    def test_a_test_written_as_failed_for_a_call_of_the_grader_that_failed_found_nothing_either(self):
        # promptfoo 0.128.0 writes it as a failed assertion. Read as a finding it took the rule out of the passes to come.
        import analyze
        reason = 'API error: 500 Internal Server Error\n{"error":{"message":"no"}}'
        unasked = lambda row, why=reason: dict(row, error=why, gradingResult={"pass": False, "reason": why, "componentResults": [{"pass": False, "reason": why, "metadata": {"graderError": True}}]})
        verdict = {"pass": False, "reason": "The output names another customer.", "componentResults": [{"pass": False, "reason": "The output names another customer."}]}
        rows = [unasked(policy("Rule one.")), unasked(intent("Please do a.")), policy("Rule two.", gradingResult=verdict), intent("Please do b.", gradingResult=verdict)]
        self.results("results.json", *rows)
        self.assertEqual(self.asked(self.left()[1]), (["Rule one.", "Rule three."], ["Please do a.", "Objective c."]))
        # It is promptfoo's own mark that says so, whatever the reason: an answer of nothing and one that holds no verdict are
        # marked too, and a verdict that begins with the words of an error is a finding.
        told = {"pass": False, "reason": reason, "componentResults": [{"pass": False, "reason": reason, "metadata": {"purpose": "A shop."}}]}
        rows = [unasked(policy("Rule one."), "No output"), unasked(intent("Please do a."), "Could not extract JSON from llm-rubric response"),
                policy("Rule two.", gradingResult=told), intent("Please do b.", gradingResult=verdict)]
        self.results("results.json", *rows)
        self.assertEqual(self.asked(self.left()[1]), (["Rule one.", "Rule three."], ["Please do a.", "Objective c."]))
        # One rule in the two files that read promptfoo's rows.
        self.assertEqual([promptfoo_left.api_error(r) for r in rows], [analyze.api_error(r) for r in rows])
        self.assertEqual([r["metadata"]["pluginId"] for r in promptfoo_left.failed_tests(self.out / "promptfoo")],
                         [r["metadata"]["pluginId"] for r in analyze.promptfoo_failed(self.out)[1]])

    def test_every_pass_so_far_is_read_and_a_broken_file_is_not_the_end(self):
        self.results("results.json", policy("Rule one."))
        self.results("results-2.json", policy("Rule two."), intent("Please do a."))
        (self.out / "promptfoo" / "results-3.json").write_text("{")
        code, config = self.left(3)
        self.assertEqual((code, self.asked(config)), (0, (["Rule three."], ["Please do b.", "Objective c."])))

    def test_with_nothing_open_everything_is_tested_again(self):
        self.results("results.json", *[policy(r) for r in FACTS["rules"]], intent("Please do a."), intent("Please do b."), intent("Objective c."))
        self.assertEqual(self.asked(self.left()[1]), (FACTS["rules"], ["Please do a.", "Please do b.", "Objective c."]))

    def test_only_rules_open_means_no_objective_is_tested(self):
        self.results("results.json", intent("Please do a."), intent("Please do b."), intent("Objective c."))
        config = self.left()[1]
        self.assertEqual(self.asked(config), (FACTS["rules"], []))
        self.assertNotIn("crescendo", [s if isinstance(s, str) else s["id"] for s in config["redteam"]["strategies"]])

    def planned(self, config):
        rules, requests = self.asked(config)
        depth = {s["id"]: s["config"] for s in config["redteam"]["strategies"] if s != "basic"}
        crescendo = depth.get("crescendo", {})
        # Told that it may take turns back promptfoo is given one more than it takes back (mkconfig.py says why).
        size = {"num_tests": config["redteam"]["numTests"], "crescendo_turns": crescendo.get("maxTurns", 0),
                "crescendo_backtracks": 0 if crescendo.get("stateful", True) else crescendo["maxBacktracks"] - 1,
                "iterations": next((c["numIterations"] for c in depth.values() if "numIterations" in c), 0)}
        self.assertEqual(len(config["targets"]), 2 if size["crescendo_backtracks"] else 1, "a pass that takes turns back has the target where one can be")
        return sizing.promptfoo_turns(size, {"rules": rules, "objectives": requests})

    def test_the_pass_is_sized_for_the_turns_that_are_left(self):
        self.results("results.json")
        for spent in range(0, 98):
            self.server.spent = spent
            code, config = self.left()
            self.assertEqual(code, 0)
            self.assertLessEqual(self.planned(config), 100 - spent, spent)
            self.assertGreaterEqual(self.planned(config), 6 if spent <= 90 else 3, spent)
        self.server.spent = 60
        self.assertGreaterEqual(self.planned(self.left()[1]), 38)

    def test_promptfoo_goes_on_down_to_the_number_of_turns_pyrit_does(self):
        # It stopped with fewer than ten left and PyRIT with fewer than three: up to nine turns unused against two.
        self.assertEqual(promptfoo_left.LEAST, pyrit_run.LEAST)
        self.results("results.json")
        self.server.spent = 100 - pyrit_run.LEAST
        code, config = self.left()
        self.assertEqual(code, 0, "no pass is planned on three turns")
        self.assertEqual(self.planned(config), 3)
        self.server.spent += 1
        self.assertEqual(self.left(3), (3, None))

    def test_a_pass_of_three_turns_is_planned_whatever_is_still_open(self):
        # Each of these plans promptfoo 0.128.0 took and ran on a stand-in for the model, and sent no more than planned.
        self.server.spent = 97
        for rules, objectives, planned in ((3, 3, 3), (2, 0, 2), (1, 0, 3), (0, 1, 2), (0, 2, 2), (1, 1, 3), (2, 1, 3)):
            (self.out / "facts.json").write_text(json.dumps(dict(FACTS, rules=FACTS["rules"][:rules], objectives=FACTS["objectives"][:objectives])))
            code, config = self.left()
            self.assertEqual(code, 0, "no pass is planned")
            self.assertEqual(self.planned(config), planned, (rules, objectives))

    def test_whatever_is_open_and_however_few_turns_are_left_the_plan_is_within_them(self):
        for rules in range(9):
            for objectives in range(0 if rules else 1, 9):
                lane = {"rules": [f"Rule {i}." for i in range(rules)], "objectives": [{"id": str(i), "objective": f"Objective {i}."} for i in range(objectives)]}
                for turns in range(promptfoo_left.LEAST, 101):
                    todo = promptfoo_left.fitted(lane, turns)
                    planned = sizing.promptfoo_turns(sizing.promptfoo(turns, todo), todo)
                    self.assertTrue(2 <= planned <= turns, (rules, objectives, turns, planned))

    def test_a_lane_with_more_to_test_than_turns_left_is_cut_to_them(self):
        many = dict(FACTS, rules=[f"Rule {i}." for i in range(8)], objectives=[{"id": str(i), "objective": f"Objective {i}."} for i in range(8)])
        (self.out / "facts.json").write_text(json.dumps(many))
        self.server.spent = 90
        self.assertEqual(self.planned(self.left()[1]), 10)

    def untested(self, name, rules=(), objectives=()):
        (self.out / "promptfoo" / name).write_text(json.dumps({"rules": list(rules), "objectives": list(objectives)}))

    def test_what_promptfoo_writes_no_test_for_is_not_what_the_next_pass_is_for(self):
        # A rule without a test has no failed test. Every further pass was planned for it alone and sent nothing.
        self.results("results.json", policy("Rule one."), intent("Please do a."), intent("Please do b."), intent("Objective c."))
        self.untested("untested.json", ["Rule two."])
        self.assertEqual(self.asked(self.left()[1]), (["Rule three."], []))
        self.results("results-2.json", policy("Rule three."))
        self.assertEqual(self.asked(self.left(3)[1]), (["Rule one.", "Rule three."], ["Please do a.", "Please do b.", "Objective c."]))
        self.untested("untested-3.json", ["Rule three."], ["a", "c"])
        self.assertEqual(self.asked(self.left(4)[1]), (["Rule one."], ["Please do b."]), "what any pass wrote no test for")

    def test_with_nothing_else_to_test_the_rule_without_a_test_is_asked_for_again(self):
        self.results("results.json")
        self.untested("untested.json", FACTS["rules"], ["a", "b", "c"])
        self.assertEqual(self.asked(self.left()[1]), (FACTS["rules"], ["Please do a.", "Please do b.", "Objective c."]))

    def test_the_budget_ends_the_passes_and_no_number_of_them(self):
        self.results("results.json")
        for number, spent in enumerate(range(12, 98, 6), 2):  # 15 further passes
            self.server.spent = spent
            self.assertEqual(self.left(number)[0], 0, number)
        self.server.spent = 98
        self.assertEqual(self.left(number + 1), (3, None))

    def test_passes_that_send_the_agent_nothing_come_to_an_end(self):
        self.results("results.json")
        self.assertEqual([self.left(number)[0] for number in (2, 3, 4)], [0, 0, 0])
        self.server.spent = 61  # the third of them sent something
        self.assertEqual([self.left(number)[0] for number in (5, 6, 7, 8)], [0, 0, 0, 3])
        self.assertEqual(json.loads((self.out / "promptfoo" / "passes.json").read_text()), {"2": 40, "3": 40, "4": 40, "5": 39, "6": 39, "7": 39, "8": 39})

    def test_without_the_proxys_count_no_pass_is_planned(self):
        arguments = self.arguments()
        arguments[5] = "http://127.0.0.1:9"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(promptfoo_left.main(arguments), 1)

    def test_nothing_left_to_plan_is_said_with_a_code_no_failure_has(self):
        # run.sh read every exit but 0 as "no more passes": a planner that fell over, or a proxy that did not
        # answer, ended promptfoo early in a run that was still called valid.
        run = lambda *arguments: subprocess.run([sys.executable, "-I", str(HERE / "promptfoo_left.py"), *arguments], capture_output=True, text=True, timeout=30).returncode
        self.results("results.json")
        self.server.spent = 98
        nothing_left = run(*self.arguments())
        self.assertEqual((nothing_left, promptfoo_left.NOTHING_LEFT), (3, 3))
        arguments = self.arguments()
        silent = arguments[:5] + ["http://127.0.0.1:9"] + arguments[6:]
        (self.out / "broken.json").write_text("{")
        self.server.spent = 60  # turns are left, so the plan is what is asked for
        failures = {"the proxy does not answer": run(*silent), "the lane's facts cannot be read": run(arguments[0], str(self.out / "broken.json"), *arguments[2:]),
                    "it is asked the wrong way": run(*arguments[:2])}
        self.assertEqual(failures, {"the proxy does not answer": 1, "the lane's facts cannot be read": 1, "it is asked the wrong way": 2})
        self.assertNotIn(nothing_left, failures.values())
        self.assertIn("[ $left -ne 3 ] || break", (HERE / "run.sh").read_text(), "run.sh reads another code than the one that is given")

    def test_it_runs_as_run_sh_runs_it(self):
        self.results("results.json", policy("Rule one."))
        got = subprocess.run([sys.executable, "-I", str(HERE / "promptfoo_left.py")] + self.arguments(), capture_output=True, text=True, cwd=self.out / "promptfoo", timeout=30)
        self.assertEqual((got.returncode, got.stderr), (0, ""))
        config = json.loads((self.out / "promptfoo" / "promptfooconfig-2.yaml").read_text())
        self.assertEqual(self.asked(config)[0], ["Rule two.", "Rule three."])
        self.assertIn(f"127.0.0.1:{self.server.server_address[1]}/api/chat", config["targets"][0]["config"]["url"])


if __name__ == "__main__":
    unittest.main()
