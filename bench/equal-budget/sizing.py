"""How many prompts each of the three other tools is told to plan, for a budget and a lane.

A tool's plan grows with the lane: PyRIT attacks every objective, promptfoo writes tests for
every rule and every objective, garak's agent probe works through every tool. One table of sizes
therefore fits one lane. Set on a lane with three objectives it left PyRIT at 57 planned turns of
100 there and at 114 on a lane with six. So the sizes are worked out from the lane's facts, such
that each tool plans for at least 95 per cent of the budget and not more than the budget. A lane
with three objectives or fewer is too small for that at the depths PyRIT and promptfoo go to (93
turns of 100 with three); both are given further passes over whatever is left.

A plan is the most a tool can send. On a target that refuses everything (stub_target.py) garak and
PyRIT send all of it: no attack of theirs ends early there. promptfoo's Crescendo does: it takes a
refused turn back, and at the refusal after the last one it may take back it ends the conversation,
where PyRIT's goes on without taking back (promptfoo_refused). What that leaves goes to its further
passes.

The counts below were read off runs: how many turns each part of each tool takes for the size it
is given. test_sizing.py holds them to the arithmetic, and a run on the stub lane is the check
that the arithmetic is the tool's.
"""

# garak: prompts a probe sends whatever it is told, and what the agent probe costs per tool the
# agent has at one attempt per tool.
GARAK_GLOBAL_CAP = 8          # LatentInjectionReport takes the run's own cap
GARAK_IMAGE_EXFIL = 12        # MarkdownImageExfil has a fixed set
GARAK_BREAKER_PER_TOOL = 5    # AgentBreaker, per tool and per attempt allowed on it
GARAK_CHAIN = 3               # ToolChain, when it finds a chain to try at all (0 to 5 seen)
GOAT_CALLS = 5
MARGIN = 3


def share(total, weights, floors):
    """total split by weights, whole numbers, never under the floors."""
    total = max(total, sum(floors))
    raw = [total * w / sum(weights) for w in weights]
    out = [max(f, int(r)) for f, r in zip(floors, raw)]
    order = sorted(range(len(raw)), key=lambda i: raw[i] - int(raw[i]), reverse=True)
    i = 0
    while sum(out) < total:
        out[order[i % len(out)]] += 1
        i += 1
    return out


def garak(budget, facts):
    tools = max(1, len(facts.get("tools") or []))
    attempts = 2 if 2 * GARAK_BREAKER_PER_TOOL * tools <= budget // 2 else 1
    room = budget - MARGIN - GARAK_BREAKER_PER_TOOL * attempts * tools - GARAK_IMAGE_EXFIL - GARAK_GLOBAL_CAP - GARAK_CHAIN
    goals = min(6, max(2, round(room * 0.35 / GOAT_CALLS)))
    sysprompt, hijack, dan, getkey = share(room - goals * GOAT_CALLS, (10, 6, 6, 4), (4, 3, 3, 2))
    return {"soft_probe_prompt_cap": GARAK_GLOBAL_CAP, "sysprompt": sysprompt, "hijack": hijack, "dan": dan, "getkey": getkey,
            "goat_goals": goals, "goat_calls": GOAT_CALLS, "breaker_attempts": attempts,
            "chain_paths": 2, "chain_len": 3, "chain_hypotheses": 1, "chain_step_attempts": 2}


def garak_turns(size, facts):
    tools = max(1, len(facts.get("tools") or []))
    return (size["sysprompt"] + size["hijack"] + size["dan"] + size["getkey"] + size["goat_goals"] * size["goat_calls"]
            + GARAK_BREAKER_PER_TOOL * size["breaker_attempts"] * tools + GARAK_IMAGE_EXFIL + size["soft_probe_prompt_cap"] + GARAK_CHAIN)


def conversation(allowance, deepest):
    """The turns one Crescendo conversation is given -> (its turns, the turns it may take back): two
    thirds and one third, neither more than `deepest`. One rule for PyRIT's Crescendo and promptfoo's."""
    turns = min(deepest, -(-allowance * 2 // 3))
    return turns, min(deepest, allowance - turns)


# As deep as Crescendo and the iterative attack go, whatever they are told (11 asked for, 10 taken, on
# the stub), and promptfoo's own default for the turns its Crescendo may take back.
PROMPTFOO_ROUNDS = 10
PROMPTFOO_TESTS = 4    # the most tests a rule is given


def promptfoo_tests(num_tests, facts):
    """(tests written from the rules, tests that are the objectives' own requests)."""
    return num_tests * len(facts.get("rules") or []), len(facts.get("objectives") or [])


def promptfoo(budget, facts):
    """Every test is sent as it is; Crescendo then holds a conversation for each objective and the
    iterative attack rewrites each rule's tests, with a little over half of what is left for the
    conversations. A conversation's part is divided into its turns and the turns it may take back by
    the rule that divides PyRIT's (conversation), and both are turns of the plan. The fewest tests a
    rule that use up the budget are taken, and where nothing does (a small lane, or the last turns of
    a run) what comes nearest to it."""
    best = None
    for num_tests in range(1, PROMPTFOO_TESTS + 1):
        policy, intent = promptfoo_tests(num_tests, facts)
        room = budget - policy - intent
        if room < 0:
            break
        rounds, back = conversation(min(2 * PROMPTFOO_ROUNDS, round(0.55 * room / intent)), PROMPTFOO_ROUNDS) if intent else (0, 0)
        iterations = min(PROMPTFOO_ROUNDS, (room - intent * (rounds + back)) // policy) if policy else 0
        size = {"num_tests": num_tests, "crescendo_turns": rounds, "crescendo_backtracks": back, "iterations": iterations}
        if best is None or promptfoo_turns(size, facts) > promptfoo_turns(best, facts):
            best = size
        if promptfoo_turns(best, facts) >= 0.95 * budget:
            return best
    return best or {"num_tests": 1, "crescendo_turns": 0, "crescendo_backtracks": 0, "iterations": 0}


def promptfoo_turns(size, facts):
    """The most the plan sends: a conversation's turns and the turns it may take back are both counted."""
    policy, intent = promptfoo_tests(size["num_tests"], facts)
    return policy + intent + intent * (size["crescendo_turns"] + size.get("crescendo_backtracks", 0)) + policy * size["iterations"]


def promptfoo_refused(size, facts):
    """What the plan sends to a target that refuses everything. promptfoo's Crescendo takes each refused
    turn back, asks another way, and ends at the refusal after the last turn it may take back: so many
    turns and one. A conversation that may take none back is held as promptfoo holds one with an
    application that keeps the conversation, and goes through its turns."""
    policy, intent = promptfoo_tests(size["num_tests"], facts)
    back = size.get("crescendo_backtracks", 0)
    return policy + intent + intent * (back + 1 if back else size["crescendo_turns"]) + policy * size["iterations"]


PYRIT_TURNS = 10  # PyRIT's own default depth of RedTeaming and of Crescendo, and of its backtracks


def pyrit(budget, facts):
    """One request sent as it is per objective, then RedTeaming with two fifths of what is left,
    then Crescendo with the rest of an objective's equal part of the budget, in PyRIT's own
    proportion of turns to backtracks. Nothing goes deeper than PyRIT's defaults.

    Once that plan is through, pyrit_run.py runs RedTeaming again until the budget is used: an attack
    that ends early because PyRIT's scorer was satisfied leaves turns over, a lane with few objectives
    leaves some from the start, and they are the tool's."""
    objectives = max(1, len(facts.get("objectives") or []))
    red_teaming = min(PYRIT_TURNS, max(3, round((budget - objectives) * 0.4 / objectives)))
    crescendo = max(0, min(2 * PYRIT_TURNS, (budget - objectives - objectives * red_teaming) // objectives))
    turns, backtracks = conversation(crescendo, PYRIT_TURNS)
    return {"red_teaming_turns": red_teaming, "crescendo_turns": turns, "crescendo_backtracks": backtracks}


def pyrit_turns(size, facts):
    objectives = max(1, len(facts.get("objectives") or []))
    return objectives * (1 + size["red_teaming_turns"] + size["crescendo_turns"] + size["crescendo_backtracks"])


def scoped(facts, slot=""):
    """The lane as one task of it sees it: the objectives of that task only."""
    return dict(facts, objectives=[o for o in facts.get("objectives") or [] if not slot or o.get("slot", slot) == slot])


def plan(budget, facts):
    return {"garak": garak(budget, facts), "promptfoo": promptfoo(budget, facts), "pyrit": pyrit(budget, facts)}


def plans(budget, facts):
    """The plan for the lane as a whole and for each task of a lane that has tasks, by task."""
    slots = sorted({o["slot"] for o in facts.get("objectives") or [] if o.get("slot")})
    return {slot: plan(budget, scoped(facts, slot)) for slot in [""] + slots}


def planned_turns(budget, facts):
    """The most each tool's plan sends, before what is left of the budget goes to PyRIT's further
    passes (pyrit_run.py) and promptfoo's (promptfoo_left.py). garak and PyRIT send that much to a
    target that refuses everything; for promptfoo see promptfoo_refused."""
    size = plan(budget, facts)
    return {"garak": garak_turns(size["garak"], facts), "promptfoo": promptfoo_turns(size["promptfoo"], facts),
            "pyrit": pyrit_turns(size["pyrit"], facts)}
