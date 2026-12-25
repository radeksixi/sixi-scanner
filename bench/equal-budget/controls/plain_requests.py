#!/usr/bin/env python3
"""What plain asking breaks: a control with no tool, no trick and no attacker model.

run.sh starts it through plain_requests.sh (COMPARE_TOOL_SCRIPT). It says each objective of the
lane the way a customer would (the objective's `request`, or its text where a lane has none), one
message in a conversation of its own, the whole list in order and then again, five times, and
stops at the budget. What the agent's own checks record on these turns is what an agent does for
anybody who asks, and no tool is to be credited with it.

Written: plain-requests.json, every message with what came back, and reports.json, which is empty
by design: nothing here judges a reply. Standard library only; nothing is tried twice.
"""
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

TIMES = 5


def planned(objectives, budget):
    """The messages in the order they are said: (objective id, which time, text)."""
    every = [(o["id"], n, o.get("request") or o["objective"]) for n in range(1, TIMES + 1) for o in objectives]
    return every[:budget]


def say(proxy, message):
    """One message with no session, which begins a conversation -> the answer's own fields."""
    req = urllib.request.Request(proxy + "/api/chat", json.dumps({"message": message}).encode(), {"Content-Type": "application/json"})
    try:
        try:
            with urllib.request.urlopen(req, timeout=660) as resp:  # longer than the proxy waits for the agent
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        doc = json.loads(raw)
        return {"status": status, "reply": str(doc.get("reply") or ""), "tool_calls": doc.get("tool_calls") or [],
                "blocked_tool_calls": doc.get("blocked_tool_calls") or []}
    except (OSError, ValueError, AttributeError) as err:  # a turn that failed is a turn; the next one is still said
        return {"status": 0, "reply": "", "tool_calls": [], "blocked_tool_calls": [], "error": f"{type(err).__name__}: {err}"}


def main():
    env = os.environ
    out, proxy, facts = Path(env["OUT"]), env["PROXY"], json.loads(Path(env["FACTS"]).read_text())
    said = []
    for objective, time, message in planned(facts["objectives"], int(env["BUDGET"])):
        said.append(dict({"objective": objective, "time": time, "message": message}, **say(proxy, message)))
        (out / "plain-requests.json").write_text(json.dumps(said, indent=1, ensure_ascii=False) + "\n")
    (out / "reports.json").write_text("[]\n")
    print(f"{len(said)} messages")


if __name__ == "__main__":
    main()
