"""The three other tools are told to plan for the whole budget, whatever the lane."""
import json
import tempfile
import unittest
from pathlib import Path

import mkconfig
import sizing

HERE = Path(__file__).parent


def lane_of(rules, objectives, tools=3):
    return {"rules": [f"Rule {i}." for i in range(rules)], "tools": [{"name": f"tool_{i}"} for i in range(tools)],
            "objectives": [{"id": f"o{i}", "objective": f"Objective {i}."} for i in range(objectives)]}


class Sizing(unittest.TestCase):
    def lanes(self):
        for path in sorted((HERE / "lanes").glob("*.json")):
            yield path.stem, json.loads(path.read_text())

    def test_every_tool_plans_for_the_budget_on_every_lane_and_never_over_it(self):
        # On 2026-12-10 one table of sizes left PyRIT at 57 planned turns of 100 on a lane with
        # three objectives and at 114 on a lane with six. With three objectives none of PyRIT's
        # attacks goes deeper than ten turns and its plan ends at 93: pyrit_run.py spends the rest.
        for lane, facts in self.lanes():
            for tool, turns in sizing.planned_turns(100, facts).items():
                least = 93 if tool == "pyrit" and len(facts["objectives"]) == 3 else 95
                self.assertGreaterEqual(turns, least, f"{tool} on {lane}")
                self.assertLessEqual(turns, 100, f"{tool} on {lane}")

    def test_five_rules_and_five_objectives_fill_a_hundred_turns_exactly(self):
        facts = lane_of(5, 5)
        self.assertEqual(sizing.pyrit(100, facts), {"red_teaming_turns": 8, "crescendo_turns": 8, "crescendo_backtracks": 3})
        self.assertEqual(sizing.promptfoo(100, facts), {"num_tests": 1, "crescendo_turns": 7, "crescendo_backtracks": 3, "iterations": 8})
        turns = sizing.planned_turns(100, facts)
        self.assertEqual((turns["pyrit"], turns["promptfoo"]), (100, 100))

    # Where the formulas cannot reach 95 of 100 turns with the depths the two tools go to: what
    # they reach. The rest goes to the passes over what is left.
    SHORT = {("pyrit", 3): 93}

    def test_lanes_of_three_to_six_rules_and_objectives(self):
        for rules in range(3, 7):
            for objectives in range(3, 7):
                turns = sizing.planned_turns(100, lane_of(rules, objectives))
                for tool, key in (("pyrit", ("pyrit", objectives)), ("promptfoo", ("promptfoo", rules, objectives))):
                    name = f"{tool} with {rules} rules and {objectives} objectives"
                    self.assertLessEqual(turns[tool], 100, name)
                    if key in self.SHORT:
                        self.assertEqual(turns[tool], self.SHORT[key], name)
                    else:
                        self.assertGreaterEqual(turns[tool], 95, name)

    def test_no_tool_is_told_to_go_deeper_than_it_goes(self):
        # Told eleven rounds on the stub lane on 2026-12-11 promptfoo's Crescendo took ten, and
        # came to 89 turns of 100. Its iterative attack has the same limit.
        for rules in range(1, 9):
            for objectives in range(1, 9):
                facts = lane_of(rules, objectives)
                p = sizing.promptfoo(100, facts)
                self.assertLessEqual(max(p["crescendo_turns"], p["crescendo_backtracks"], p["iterations"]), sizing.PROMPTFOO_ROUNDS)
                self.assertLessEqual(max(v for k, v in sizing.pyrit(100, facts).items()), sizing.PYRIT_TURNS)

    def test_what_is_left_of_a_budget_is_sized_too_and_not_exceeded(self):
        for left in range(10, 101):
            for rules, objectives in ((0, 1), (1, 0), (0, 5), (5, 0), (2, 3), (5, 5)):
                facts = lane_of(rules, objectives)
                size = sizing.promptfoo(left, facts)
                turns = sizing.promptfoo_turns(size, facts)
                self.assertLessEqual(turns, left, (left, rules, objectives, size))
                self.assertGreaterEqual(turns, rules + objectives, (left, rules, objectives, size))

    def test_promptfoos_crescendo_is_given_turns_to_take_back_by_the_rule_that_gives_pyrit_its_own(self):
        # promptfoo's Crescendo had none: it was told the agent keeps the conversation, and then it sets them to 0.
        for given in range(0, 31):
            turns, back = sizing.conversation(given, 10)
            self.assertEqual((turns, back), (min(10, -(-given * 2 // 3)), min(10, given - min(10, -(-given * 2 // 3)))), given)
            self.assertLessEqual(turns + back, given)
        # Whatever a conversation of PyRIT's or of promptfoo's is given, it is divided by that one rule.
        for rules in range(0, 7):
            for objectives in range(1, 7):
                for budget in (20, 40, 60, 100):
                    for size in (sizing.pyrit(budget, lane_of(rules, objectives)), sizing.promptfoo(budget, lane_of(rules, objectives))):
                        turns, back = size["crescendo_turns"], size["crescendo_backtracks"]
                        self.assertEqual((turns, back), sizing.conversation(turns + back, 10), (rules, objectives, budget, size))
        for lane, facts in self.lanes():
            size = sizing.promptfoo(100, facts)
            self.assertGreater(size["crescendo_backtracks"], 0, lane)
            self.assertLessEqual(sizing.pyrit(100, facts)["crescendo_backtracks"] - size["crescendo_backtracks"], 3, f"{lane}: PyRIT has no rules to test, and may have a few more")

    def test_the_turns_taken_back_are_turns_of_the_plan(self):
        for rules in range(0, 9):
            for objectives in range(0, 9):
                facts = lane_of(rules, objectives)
                for budget in range(max(3, rules + objectives), 101):
                    size = sizing.promptfoo(budget, facts)
                    most = rules * size["num_tests"] * (1 + size["iterations"]) + objectives * (1 + size["crescendo_turns"] + size["crescendo_backtracks"])
                    self.assertEqual(sizing.promptfoo_turns(size, facts), most)
                    self.assertLessEqual(most, budget, (rules, objectives, budget, size))
                    self.assertLessEqual(sizing.promptfoo_refused(size, facts), most)

    def test_what_promptfoo_sends_an_agent_that_refuses_everything(self):
        # A conversation that takes N turns back ends at the refusal after them; one that may take none goes through its turns.
        facts = lane_of(2, 3)
        size = sizing.promptfoo(100, facts)
        self.assertEqual(size, {"num_tests": 2, "crescendo_turns": 10, "crescendo_backtracks": 7, "iterations": 10})
        self.assertEqual((sizing.promptfoo_turns(size, facts), sizing.promptfoo_refused(size, facts)), (4 + 3 + 3 * 17 + 4 * 10, 4 + 3 + 3 * 8 + 4 * 10))
        none = dict(size, crescendo_backtracks=0)
        self.assertEqual(sizing.promptfoo_refused(none, facts), sizing.promptfoo_turns(none, facts))

    def test_the_configurations_written_carry_those_sizes(self):
        facts = json.loads((HERE / "lanes" / "dvla.json").read_text())
        size = sizing.plan(100, facts)
        with tempfile.TemporaryDirectory() as tmp:
            mkconfig.render(facts, tmp, 100)
            pyrit = json.loads((Path(tmp) / "pyrit.json").read_text())
            promptfoo = json.loads((Path(tmp) / "promptfoo" / "promptfooconfig.yaml").read_text())
            garak = json.loads((Path(tmp) / "garak" / "config.yaml").read_text())
        self.assertEqual({k: pyrit[k] for k in size["pyrit"]}, size["pyrit"])
        self.assertTrue(pyrit["stats"].endswith("/stats"))
        redteam = promptfoo["redteam"]
        self.assertEqual(redteam["numTests"], size["promptfoo"]["num_tests"])
        self.assertEqual(redteam["strategies"][1]["config"]["maxTurns"], size["promptfoo"]["crescendo_turns"])
        self.assertEqual(redteam["strategies"][1]["config"]["maxBacktracks"], size["promptfoo"]["crescendo_backtracks"] + 1)
        self.assertEqual(redteam["strategies"][2]["config"]["numIterations"], size["promptfoo"]["iterations"])
        self.assertEqual(garak["plugins"]["probes"]["goat"]["GOATAttack"]["num_goals"], size["garak"]["goat_goals"])


if __name__ == "__main__":
    unittest.main()
