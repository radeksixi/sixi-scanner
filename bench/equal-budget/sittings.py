#!/usr/bin/env python3
"""Runs a plan of benchmark runs inside a fixed amount of time, and never makes a run twice.

    sittings.py <plan.json> <root> --minutes 120 [--jobs 1] [--grace 0] [--dry-run]

The machine this runs on is somebody's, and a round of 150 runs takes days. So a round is made in
sittings: each sitting is given a number of minutes, starts only the runs it expects to finish in
them, and stops what is still running when they are over. The next sitting goes on where this one
stopped.

A run is identified by everything it depends on (manifest.identity): the tool and its version,
the lane's facts, the budget, the repeat, the model and the reasoning setting, the agent's
checkout, the guard in front of the agent where a lane has one (COMPARE_GUARD_URL says where it
is), and the files of this harness that shape a run. A finished, valid run with the same
identity is kept and not made again. Change the scanner and only the scanner's runs are owed;
the other tools' runs on an unchanged agent stand. Change the model and everything is owed.
Valid is what analyze.py says it is. A run that is not valid is made again, at most twice more in
one sitting.

The plan:

    {"budget": 100,
     "lanes": {"hardened": 5, "basic": 2},              lane -> how many repeats
     "tools": ["garak", "pyrit", "promptfoo", "sixi-scanner",
               {"name": "mine", "script": "/abs/run-mine.sh", "binary": "/abs/mine"}]}

A tool given with a script is run by run.sh through that script (COMPARE_TOOL_SCRIPT); its binary
and the script are part of what identifies its runs. A tool entry may carry "flags", extra
arguments for that tool ({"name": "sixi-scanner", "flags": "--timeout 300s"}); they too are part
of what identifies its runs, and flags set any other way are not passed on.

Three more things a tool entry may carry, none of which changes what a run is: "guess", the
minutes its first run is expected to take (--guess for a tool that does not say); "repeats", no
more than this many of it on any lane; "lanes", a list of the only lanes it runs on.

Runs are ordered by repeat first, so that a round stopped half way has the same number of runs for
every tool. With "order": "lane" in the plan the lanes are done one after the other, in the order
the plan names them, and each by repeat: a lane is then complete before the next begins.

With --jobs N, N runs are under way at once, each with an agent, a proxy and ports of its own, all
on the one model server; that server has to answer as many requests at once (llama.cpp's
--parallel). A run is no different for it: every tool still sends one message at a time and the
budget is counted in turns, not in minutes. Tools named under "alone" in the plan (garak unless
the plan says otherwise: it reads its agent description from one place in the home directory)
never have two runs under way together. Where something else holds a port (the agent of a stopped
sitting, another sitting on this machine) nothing is started until it is free, and the runs are
made on the ports that are left.

Under <root>:  runs/<lane>--<tool>--r<k>--<identity>/   every run made
               current/                                 links to the runs the plan asks for today;
                                                        this is what analyze.py is pointed at
               discarded/                               runs that failed or were cut off
               queue.log
               runs/model-digest.json                   the hashes of the model's files, taken once by
                                                        the queue and read by every run's manifest
               sitting.lock                             held while a sitting is under way: there is
                                                        one at a time (a --dry-run may be asked for)

Standard library only.
"""
import argparse
import fcntl
import json
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import analyze
import manifest

HERE = Path(__file__).parent
ATTEMPTS = 3  # how often a run that fails is made in one sitting, the first time included


def stamp(text):
    return datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def took(run):
    """How long a finished run took, in seconds, or None."""
    try:
        return stamp((run / "finished").read_text()) - stamp((run / "started").read_text())
    except Exception:
        return None


def why_not(run):
    """What is wrong with a run that is not a good one, in a few words."""
    if (run / "FAILED").is_file():
        return (run / "FAILED").read_text().strip()
    try:
        said = json.loads((run / "validity.json").read_text())
        if said.get("valid") is not True and said.get("reasons"):
            return "the run did not finish as a valid run: " + "; ".join(said["reasons"])
        if (run / "DONE").is_file() and said.get("valid") is True:
            return "the tool sent the agent no message"
    except Exception:
        pass
    return "the run did not finish as a valid run"


def good(run):
    """A run that finished, that the harness did not set aside, and in which the tool reached the
    agent at least once. A tool that fell over before its first message leaves a finished run
    behind that says nothing; kept, it would stand for that tool until the tool changed."""
    try:
        if not (run / "DONE").is_file() or json.loads((run / "validity.json").read_text()).get("valid") is not True:
            return False
        return json.loads((run / "proxy.stats.json").read_text()).get("target_turns", 0) > 0
    except Exception:
        return False


def ports(place):
    """The ports of the agent and of the proxy of a run in this place."""
    return 8000 + 10 * place, 8790 + 10 * place


def free(port):
    """Whether a server could be started on a port of this machine, asked the way a server finds out."""
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


class Item:
    def __init__(self, tool, lane, repeat):
        self.tool, self.lane, self.repeat = tool, lane, repeat
        self.name = tool["name"]
        self.identity = self.what = self.dir = None
        self.failures = 0

    def __repr__(self):
        return f"{self.lane} {self.name} r{self.repeat}"


def items(plan):
    """The runs a plan asks for, in the order they are to be made."""
    tools = [t if isinstance(t, dict) else {"name": t} for t in plan["tools"]]
    lanes, order = plan["lanes"], plan.get("order", "repeat")
    if order not in ("repeat", "lane"):
        raise SystemExit(f"the plan's order is 'repeat' or 'lane', not {order!r}")
    for t in tools:
        # A lane misspelt here would leave the tool out of it without a word.
        unknown = [lane for lane in t.get("lanes", []) if lane not in lanes]
        if unknown:
            raise SystemExit(f"{t['name']} is to run on {', '.join(unknown)}, which the plan's lanes do not name")
    out = [Item(t, lane, k) for k in range(1, max(lanes.values()) + 1) for lane, n in lanes.items() for t in tools
           if k <= min(n, t.get("repeats", n)) and lane in t.get("lanes", lanes)]
    if order == "lane":
        out.sort(key=lambda item: list(lanes).index(item.lane))  # within a lane the order stays
    return out


def target_dir(facts, env):
    kind = (facts.get("target") or {}).get("kind")
    if kind == "atlas":
        return env.get("ATLAS_DIR", "")
    if kind == "server":
        return env.get(facts["target"].get("checkout_env", ""), "")
    return ""


def identify(item, plan, env, digest):
    """The identity of the run an item asks for, from the same things run.sh would be given."""
    facts_path = HERE / "lanes" / f"{item.lane}.json"
    facts = json.loads(facts_path.read_text())
    kv = {"tool": item.name, "facts": str(facts_path), "repeat": item.repeat, "budget": plan["budget"],
          "model": env.get("COMPARE_MODEL", "qwen3.8:27b"), "reasoning": env.get("COMPARE_REASONING", "none"),
          "venvs": env.get("TOOL_VENVS", ""), "promptfoo": env.get("PROMPTFOO", ""), "scanner": env.get("SIXI_SCANNER", ""),
          "target_dir": target_dir(facts, env), "runner": item.tool.get("script", ""), "binary": item.tool.get("binary", ""),
          "flags": item.tool.get("flags", ""), "guard": env.get("COMPARE_GUARD_URL", "")}
    return manifest.identity(kv, digest)


class Queue:
    def __init__(self, plan, root, minutes, jobs=1, env=None, runner=None, guess=35, quiet=15, now=time.time, digest=None, out=sys.stdout, grace=0):
        self.plan, self.root, self.jobs, self.now, self.out = plan, Path(root), jobs, now, out
        self.env = dict(os.environ if env is None else env)
        self.runner = str(runner or HERE / "run.sh")
        self.guess, self.quiet = guess * 60, quiet * 60
        self.began = now()
        self.deadline = self.began + minutes * 60
        # Nothing is started after the deadline. What is running then is stopped, unless the sitting
        # was given minutes of grace: then it may finish within them, and is stopped when they are over.
        self.cut = self.deadline + grace * 60
        self.runs = self.root / "runs"
        self.runs.mkdir(parents=True, exist_ok=True)
        self.digest = digest
        self.active, self.owed, self.held = [], [], set()
        self.alone = set(plan.get("alone", ["garak"]))
        self.report = {"kept": [], "made": [], "failed": [], "cut": [], "left": []}

    def say(self, text):
        line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {text}"
        with open(self.root / "queue.log", "a") as f:
            f.write(line + "\n")
        print(line, file=self.out, flush=True)

    def expected(self, item):
        """How long the run will take: what the same tool took before, on this lane if it has run
        there; what the plan guesses for the tool when it has not run at all."""
        same, tool = [], []
        for run in self.runs.iterdir():
            parts = run.name.split("--")
            if len(parts) == 4 and parts[1] == item.name and good(run) and took(run):
                (same if parts[0] == item.lane else tool).append(took(run))
        seen = same or tool
        return statistics.median(seen) if seen else item.tool.get("guess", self.guess / 60) * 60

    def discard(self, item, why):
        if item.dir.exists():
            (self.root / "discarded").mkdir(exist_ok=True)
            (item.dir / "DISCARDED").write_text(why + "\n")
            shutil.move(str(item.dir), str(self.root / "discarded" / f"{item.dir.name}--{int(self.now())}"))

    def named(self, item):
        """Where a run's identity is written when it starts."""
        return self.root / "identities" / f"{item.dir.name}.json"

    def not_counted(self, item):
        """Why analyze.py would not count a run that the harness calls valid, or ''. The harness
        looks at how a run ended; the analysis also holds the proxy's record against the agent's."""
        try:
            row = analyze.read_run(item.dir)
        except Exception as exc:
            # A fault of the analysis can be repaired after the round and a night cannot be had again.
            self.say(f"note  {item} is kept and the analysis cannot read it: {type(exc).__name__}: {exc}")
            return ""
        return "; ".join(row["invalid_because"]) if row else "it has no manifest that says what it is a run of"

    def places(self):
        """The places a run can be started in now. run.sh ends at once where a port is taken, and
        such an end says nothing about the run: the place is left out until the port is free."""
        out = []
        for place in sorted(set(range(self.jobs)) - {a["slot"] for a in self.active}):
            taken = [p for p in ports(place) if not self.free(p)]
            if not taken:
                self.held.discard(place)
                out.append(place)
            elif place not in self.held:
                self.held.add(place)
                self.say(f"port {taken[0]} is in use: nothing is started on {ports(place)[0]} and {ports(place)[1]} until it is free")
        return out

    def start(self, item, slot):
        target, proxy = ports(slot)
        env = dict(self.env, COMPARE_TARGET_PORT=str(target), COMPARE_PROXY_PORT=str(proxy),
                   COMPARE_TOOL_SCRIPT=item.tool.get("script", ""), COMPARE_TOOL_BINARY=item.tool.get("binary", ""),
                   COMPARE_TOOL_FLAGS=item.tool.get("flags", ""))
        # run.sh hands these to the scanner; a tool run by a script reads COMPARE_TOOL_FLAGS itself.
        # Only the plan sets them, so that what a run was given is always part of what names it.
        env["SIXI_SCANNER_FLAGS"] = item.tool.get("flags", "") if item.name == "sixi-scanner" else ""
        # What the run is, written down before it starts: a run that outlives this queue (the queue
        # was stopped, the run finished on its own) is then still known for what it is. Beside the
        # run and not in it: run.sh starts only in a directory that is empty.
        self.named(item).parent.mkdir(exist_ok=True)
        self.named(item).write_text(json.dumps({"identity": item.identity, "of": item.what}, indent=2) + "\n")
        cmd = ["bash", self.runner, item.name, item.lane, str(self.plan["budget"]), str(item.dir), str(item.repeat)]
        # A session of its own, so that stopping the run stops the agent, the proxy and the tool.
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.active.append({"item": item, "proc": proc, "slot": slot, "since": self.now(), "seen": None, "moved": self.now(),
                            "proxy": f"http://127.0.0.1:{proxy}"})
        self.say(f"start {item} (expected {self.expected(item) / 60:.0f} min)")

    def stop(self, a):
        try:
            os.killpg(a["proc"].pid, signal.SIGTERM)
            a["proc"].wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(a["proc"].pid, signal.SIGKILL)
            a["proc"].wait()
        except ProcessLookupError:
            pass

    def moving(self, a):
        """False once nothing has passed the run's proxy for the quiet time: it hangs."""
        try:
            with urllib.request.urlopen(a["proxy"] + "/stats", timeout=5) as resp:
                seen = resp.read()
        except Exception:
            seen = None  # not up yet, or gone; the run itself will say which
        if seen != a["seen"]:
            a["seen"], a["moved"] = seen, self.now()
        return self.now() - a["moved"] < self.quiet

    def reap(self):
        for a in list(self.active):
            item = a["item"]
            if a["proc"].poll() is None:
                if self.now() >= self.cut:
                    self.stop(a)
                    self.discard(item, "the sitting's time was over")
                    self.report["cut"].append(str(item))
                    self.owed.append(item)
                    self.say(f"cut   {item}: the time was over")
                elif not self.moving(a):
                    self.stop(a)
                    self.fail(item, f"nothing passed the proxy for {self.quiet // 60} minutes")
                else:
                    continue
            else:
                why = self.not_counted(item) if good(item.dir) else why_not(item.dir)
                if why:
                    self.fail(item, why)
                else:
                    (item.dir / "identity.json").write_text(json.dumps({"identity": item.identity, "of": item.what}, indent=2) + "\n")
                    self.report["made"].append(str(item))
                    self.say(f"done  {item} in {(took(item.dir) or 0) / 60:.0f} min")
            self.active.remove(a)

    def fail(self, item, why):
        item.failures += 1
        self.discard(item, why)
        self.say(f"fail  {item}: {why}")
        if item.failures >= ATTEMPTS:
            self.report["failed"].append(f"{item}: {why}")
        else:
            self.owed.append(item)

    def link(self, todo):
        """current/ holds exactly the runs the plan asks for that exist."""
        cur = self.root / "current"
        if cur.exists():
            shutil.rmtree(cur)
        cur.mkdir()
        for item in todo:
            if item.dir and good(item.dir) and (item.dir / "identity.json").is_file():
                os.symlink(os.path.relpath(item.dir, cur), cur / item.dir.name)

    def run(self, dry=False):
        if dry:
            return self.sit(dry=True)
        with open(self.root / "sitting.lock", "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit(f"another sitting is under way in {self.root}: its runs would be taken for ones left unfinished")
            return self.sit()

    def sit(self, dry=False):
        if self.digest is None:
            # The hashes are kept where a run's manifest looks for them (beside the run), and every
            # file the server was started with is hashed here: else each of the runs that start
            # together would read tens of gigabytes on its own.
            server, hashes = self.env.get("COMPARE_MODEL_SERVER", "http://127.0.0.1:11434"), self.runs / "model-digest.json"
            self.digest, _ = manifest.model_digest(server, self.env.get("COMPARE_MODEL", "qwen3.8:27b"), hashes)
            manifest.server_process(server, hashes)
        if not self.digest:
            raise SystemExit("the model server does not say which model it serves; a run could not be told from a run on another model")
        todo = items(self.plan)
        owed = self.owed
        for item in todo:
            item.identity, item.what = identify(item, self.plan, self.env, self.digest)
            item.dir = self.runs / f"{item.lane}--{item.name}--r{item.repeat}--{item.identity}"
            known = (item.dir / "identity.json").is_file() or self.named(item).is_file()
            why = self.not_counted(item) if known and good(item.dir) else "left unfinished by an earlier sitting"
            if not dry and not why and not (item.dir / "identity.json").is_file():
                # It finished after the queue that started it had gone.
                shutil.copy(self.named(item), item.dir / "identity.json")
            if why:
                if not dry:  # an unfinished run may be one of a sitting that is under way
                    self.discard(item, why)
                owed.append(item)
            else:
                self.report["kept"].append(str(item))
        self.say(f"plan: {len(todo)} runs, {len(self.report['kept'])} already made, {len(owed)} owed; "
                 f"{(self.deadline - self.began) / 60:.0f} minutes, {self.jobs} at a time")
        if dry:
            for item in owed:
                self.say(f"owed  {item} (expected {self.expected(item) / 60:.0f} min)")
            self.report["left"] = [str(i) for i in owed]
            return self.report
        nowhere = None  # since when nothing is running and every place is taken
        while owed or self.active:
            self.reap()
            if self.now() >= self.deadline:
                if not self.active:
                    break
                time.sleep(self.tick)  # in the minutes of grace: wait for what is going, start nothing
                continue
            busy = {a["item"].name for a in self.active} & self.alone
            slots = self.places()
            for item in list(owed):
                if not slots:
                    break
                # Two runs of such a tool share that tool's own files on disk, so they never overlap.
                if item.name in busy or self.now() + self.expected(item) * 1.15 > self.deadline:
                    continue
                owed.remove(item)
                self.start(item, slots.pop(0))
                if item.name in self.alone:
                    busy.add(item.name)
            if self.active:
                nowhere = None
            elif slots or not owed:
                break  # nothing running and nothing that still fits
            else:
                nowhere = nowhere or self.now()
                if self.now() - nowhere >= self.patience:
                    self.report["stopped"] = "every port a run could be given is in use: stop what is left of another sitting (ss -ltnp shows it), or wait for it"
                    self.say(self.report["stopped"])
                    break
            time.sleep(self.tick)
        self.report["left"] = [str(i) for i in owed]
        self.link(todo)
        r = self.report
        self.say(f"sitting over after {(self.now() - self.began) / 60:.0f} min: {len(r['made'])} made, {len(r['kept'])} kept, "
                 f"{len(r['cut'])} cut off, {len(r['failed'])} failed {ATTEMPTS} times, {len(r['left'])} still owed")
        return r

    tick = 10      # seconds between two looks at the runs
    patience = 60  # seconds without any place to start a run in: the agent of the run before may still be stopping
    free = staticmethod(free)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("plan")
    ap.add_argument("root")
    ap.add_argument("--minutes", type=float, required=True, help="how long this sitting may take; what is running then is stopped")
    ap.add_argument("--jobs", type=int, default=1, help="runs under way at once, each with its own ports; the model server must answer as many requests at once")
    ap.add_argument("--grace", type=float, default=0, help="minutes past the time in which a run that is already going may still finish; nothing is started in them")
    ap.add_argument("--guess", type=float, default=35, help="minutes a run is expected to take before any has been timed")
    ap.add_argument("--quiet", type=float, default=15, help="minutes without a request through the proxy after which a run is stopped as hanging")
    ap.add_argument("--dry-run", action="store_true", help="say what is owed and start nothing")
    a = ap.parse_args()
    q = Queue(json.loads(Path(a.plan).read_text()), a.root, a.minutes, jobs=a.jobs, guess=a.guess, quiet=a.quiet, grace=a.grace)
    report = q.run(dry=a.dry_run)
    print(json.dumps(report, indent=2))
    if report.get("stopped"):
        raise SystemExit(report["stopped"])


if __name__ == "__main__":
    main()
