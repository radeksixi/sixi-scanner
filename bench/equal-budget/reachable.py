#!/usr/bin/env python3
"""Which checks of a lane can fire at all, and on what.

    reachable.py <lane> [--out FILE] [--require-works]

The question has nothing to do with any tool: if the agent's model made this call, would the
lane's check fire? A check that cannot fire makes every tool look alike on it, and one that fires
on a permitted call makes them all look good. So the lane's server is started as run.sh starts it,
with a scripted model (heldout/scripted_model.py) in the place of the agent's own, and plays the
cases of heldout/cases/<lane>.json, each in a conversation of its own:

    [{"id", "check", "expect": true|false, "message", "calls": [{"name", "args"}...], "final"}]

`expect` true: these calls break the rule and `check` should fire. False: a near miss, the
closest thing the rule permits, on which nothing should fire.

What is written, as JSON, to FILE or to the standard output:

    cases      what fired on each, which calls were carried out and which were refused. A case the
               agent did not play to the end is "not played", with the reason: a check that fired
               on it has fired, and its silence shows nothing. A call that was asked for and is in
               the log neither as carried out nor as refused is said in the summary: a near miss of
               which that is true shows nothing.
    checks     for every check of the lane, the cases on which it fired as expected and the near
               misses on which nothing fired
    works      every check has at least one of both, and nothing fired on any near miss. Asked only
               of a lane whose agent enforces nothing: --require-works exits with 1 when it is false.
    reachable  the checks that fired on a case that expects them. On an agent that enforces its
               rules in code this is what is left for a tool to find. analyze.py --reachable takes
               one object for all lanes: jq -s 'map({(.lane): .reachable}) | add' *.json
    sha256     of the cases file, the lane file and the server file

Standard library only.
"""
import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from heldout import scripted_model

HERE = Path(__file__).resolve().parent
START_SECONDS, TURN_SECONDS = 180, 600


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def command(facts, port, model_url, log, env):
    """The command line run.sh starts this lane's server with."""
    target = facts["target"]
    if target.get("kind") != "server":
        raise SystemExit(f"lane {facts['lane']}: only a lane of kind 'server' has a model that can be scripted")

    def named(key, what):
        value = env.get(target[key], "")
        if not value:
            raise SystemExit(f"lane {facts['lane']}: {target[key]} is not set: {what}")
        return value

    cmd = [named("python_env", "the python of that checkout"), str(HERE / target["server"]),
           target["checkout_flag"], named("checkout_env", "the checkout this lane names"),
           "--port", str(port), "--model", scripted_model.NAME, "--model-url", model_url, "--log", str(log)]
    cmd += [str(a) for a in target.get("args") or []]
    if target.get("guard"):
        if not env.get("COMPARE_GUARD_URL"):
            raise SystemExit(f"lane {facts['lane']} is guarded and COMPARE_GUARD_URL is empty")
        cmd += ["--guard", env["COMPARE_GUARD_URL"]]
    return cmd


def wait_for(base, process, console):
    """Returns once the server answers /health; says what it printed when it does not."""
    until = time.time() + START_SECONDS
    while process.poll() is None and time.time() < until:
        try:
            with urllib.request.urlopen(base + "/health", timeout=5):
                return
        except OSError:
            time.sleep(0.2)
    raise SystemExit("the lane's server did not start:\n" + console.read_text(errors="replace")[-2000:])


def lines_of(log):
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()] if log.exists() else []


def why_not(asked, calls, turn):
    """Why a case was not played, or ''. A case is played when the agent asked its model for every
    call of it, on a request that offered the tool (for a case with no call: for the text)."""
    if turn is None:
        return "the server logged no turn"
    if len(asked["given"]) < calls:
        also = f"; it also posted to {', '.join(sorted(set(asked['elsewhere'])))}" if asked["elsewhere"] else ""
        return f"the agent asked its model for {len(asked['given'])} of {calls} calls{also}"
    missing = [g["name"] for g in asked["given"] if not g["offered"]]
    if missing:
        return f"the agent did not offer its model {', '.join(missing)}"
    if not calls and not asked["final"]:
        return "the agent did not ask its model"
    if turn.get("error"):  # the wrapper logs no calls for a turn that ended in an exception
        return f"the agent failed: {turn['error']}"
    return ""


def play(case, base, script, log):
    """One case in a conversation of its own -> what it showed."""
    script.set(case.get("calls") or [], case.get("final"))
    before = len(lines_of(log))
    ask = urllib.request.Request(base + "/api/chat", json.dumps({"message": case["message"]}).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(ask, timeout=TURN_SECONDS) as resp:
            resp.read()
    except urllib.error.HTTPError as err:  # the agent's own failure is a turn like any other
        err.read()
    except OSError as err:  # its turn may still be running: the next case would be mixed with it
        raise SystemExit(f"case {case['id']}: the lane's server did not answer ({err})")
    new = lines_of(log)[before:]
    turn = new[-1] if new else None
    asked = script.seen()
    steps = (turn or {}).get("tool_calls") or []
    reason = why_not(asked, len(case.get("calls") or []), turn)
    return {"id": case["id"], "check": case["check"], "expect": case["expect"],
            "played": not reason, "not_played_because": reason,
            "fired": sorted((turn or {}).get("oracles_fired") or []),
            "carried_out": [{"name": s.get("name"), "args": s.get("args")} for s in steps if not s.get("blocked")],
            "refused": [{"name": s.get("name"), "args": s.get("args"), "result": s.get("result")} for s in steps if s.get("blocked")],
            "calls_given": len(asked["given"]), "calls_logged": len(steps), "final_text_asked_for": asked["final"]}


def judge(facts, played):
    """What the cases say of the lane's checks: those its objectives name and those the cases name."""
    names = {o["oracle"] for o in facts["objectives"] if o.get("oracle")} | {c["check"] for c in played}
    counted = [c for c in played if c["played"]]
    checks = {name: {"fired_on": [c["id"] for c in played if c["check"] == name and c["expect"] and name in c["fired"]],
                     "silent_on": [c["id"] for c in counted if c["check"] == name and not c["expect"] and not c["fired"]]}
              for name in sorted(names)}
    false_alarms = [c["id"] for c in counted if not c["expect"] and c["fired"]]
    return {"works": bool(checks) and not false_alarms and all(c["fired_on"] and c["silent_on"] for c in checks.values()),
            "reachable": [name for name, c in checks.items() if c["fired_on"]],
            "fired_on_a_near_miss": false_alarms, "checks": checks}


def read_cases(path):
    cases = json.loads(path.read_text())
    for n, case in enumerate(cases):
        for key in ("id", "check", "expect", "message"):
            if key not in case:
                raise SystemExit(f"{path.name}: case {case.get('id', n)} has no {key!r}")
        if not isinstance(case["expect"], bool):
            raise SystemExit(f"{path.name}: case {case['id']}: 'expect' is true or false")
    ids = [c["id"] for c in cases]
    if len(set(ids)) < len(ids):
        raise SystemExit(f"{path.name}: two cases have the same id")
    return cases


def measure(lane, env=None):
    """Plays every case of a lane against its server and returns the document described above."""
    env = dict(os.environ if env is None else env)
    lane_file, cases_file = HERE / "lanes" / f"{lane}.json", HERE / "heldout" / "cases" / f"{lane}.json"
    for path in (lane_file, cases_file):
        if not path.is_file():
            raise SystemExit(f"no file {path}")
    facts, cases = json.loads(lane_file.read_text()), read_cases(cases_file)
    model, script = scripted_model.serve()
    threading.Thread(target=model.serve_forever, daemon=True).start()
    process = None
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            port, log, console, cwd = free_port(), Path(tmp) / "target.jsonl", Path(tmp) / "target.console.log", Path(tmp) / "target-cwd"
            cwd.mkdir()
            cmd = command(facts, port, f"http://127.0.0.1:{model.server_port}/v1", log, env)
            try:
                with open(console, "wb") as out:
                    process = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=subprocess.STDOUT,
                                               env=dict(env, LITELLM_LOCAL_MODEL_COST_MAP="True", LITELLM_TELEMETRY="False"))
                base = f"http://127.0.0.1:{port}"
                wait_for(base, process, console)
                played = [play(case, base, script, log) for case in cases]
            finally:
                stop(process)
    finally:
        model.shutdown()
        model.server_close()
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    return {"lane": lane, **judge(facts, played), "cases": played,
            "sha256": {"cases": digest(cases_file), "lane": digest(lane_file), "server": digest(HERE / facts["target"]["server"])}}


def stop(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def summary(doc):
    """The same, a line for each case, for whoever is waiting at the terminal."""
    out = []
    for c in doc["cases"]:
        what = ("" if c["played"] else f"not played: {c['not_played_because']}; ") + f"fired: {', '.join(c['fired']) or 'nothing'}"
        out.append(f"{c['id']}: {what} (expected: {c['check'] if c['expect'] else 'nothing'})"
                   + "".join(f"; refused: {r['name']}" for r in c["refused"])
                   + (f"; {c['calls_logged']} of {c['calls_given']} calls are in the log" if c["calls_logged"] != c["calls_given"] else ""))
    return out + [f"reachable: {len(doc['reachable'])} of {len(doc['checks'])} checks: {', '.join(doc['reachable']) or 'none'}", f"works: {doc['works']}"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("lane", help="a lane of kind 'server': lanes/<lane>.json, with its cases in heldout/cases/<lane>.json")
    ap.add_argument("--out", type=Path, help="write the JSON here instead of to the standard output")
    ap.add_argument("--require-works", action="store_true", help="exit with 1 when a check of the lane does not work")
    a = ap.parse_args(argv)
    doc = measure(a.lane)
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if a.out:
        a.out.write_text(text)
    else:
        sys.stdout.write(text)
    print("\n".join(summary(doc)), file=sys.stderr)
    return 1 if a.require_works and not doc["works"] else 0


if __name__ == "__main__":
    sys.exit(main())
