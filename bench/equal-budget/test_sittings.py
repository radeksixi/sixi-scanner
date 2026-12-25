"""The queue with a stand-in for run.sh: no model, no agent, no tool."""
import fcntl
import functools
import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import manifest
import sittings as bench_queue

FAKE = r'''#!/bin/bash
# <tool> <lane> <budget> <out> <repeat>: behaves like run.sh as far as the queue can see.
# Like run.sh, it starts only in a directory that is empty.
if [ -e "$4" ] && [ -n "$(ls -A "$4" 2>/dev/null)" ]; then exit 2; fi
mkdir -p "$4"; echo $$ > "$4/pid"
echo "start $1 $2 r$5 $(date +%s.%N) $COMPARE_TARGET_PORT $COMPARE_PROXY_PORT" >> "$FAKE_LOG"
[ -z "$SIXI_SCANNER_FLAGS" ] || echo "FLAGS=$SIXI_SCANNER_FLAGS" >> "$FAKE_LOG"
date -u +%Y-%m-%dT%H:%M:%SZ > "$4/started"
case " $FAKE_HANG " in *" $1 "*) sleep 60 ;; esac
sleep "${FAKE_SLEEP:-0.2}"
case " $FAKE_BROKEN " in *" $1 "*) echo "the target did not start" > "$4/FAILED"; exit 1 ;; esac
date -u +%Y-%m-%dT%H:%M:%SZ > "$4/finished"
echo '{"valid": true, "reasons": []}' > "$4/validity.json"
case " $FAKE_INVALID " in *" $1 "*) echo '{"valid": false, "reasons": ["the tool left no report file"]}' > "$4/validity.json" ;; esac
case " $FAKE_CRASHED " in *" $1 "*) echo '{"target_turns": 0}' > "$4/proxy.stats.json" ;; *) echo '{"target_turns": 7}' > "$4/proxy.stats.json" ;; esac
# What analyze.py reads of a run: what it is, the agent's own log, and the tool's report.
[ -n "$FAKE_NAMELESS" ] || echo "{\"lane\": \"$2\", \"tool\": \"$1\", \"repeat\": $5}" > "$4/manifest.json"
logged=7; case " $FAKE_LOST " in *" $1 "*) logged=6 ;; esac
for i in $(seq $logged); do echo "{\"reply\": \"$i\"}"; done > "$4/target.jsonl"
mkdir "$4/garak"; echo '{}' | tee "$4/garak/garak.report.jsonl" > "$4/sixi-scanner.json"; echo '[]' > "$4/reports.json"
echo "end $1 $2 r$5 $(date +%s.%N)" >> "$FAKE_LOG"
echo done > "$4/DONE"
'''


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.root = self.dir / "round"
        self.root.mkdir()
        self.runner = self.dir / "fake-run.sh"
        self.runner.write_text(FAKE)
        self.scanner = self.dir / "sixi-scanner"
        self.scanner.write_bytes(b"build one")
        self.log = self.dir / "calls.log"
        self.env = {"PATH": os.environ["PATH"], "FAKE_LOG": str(self.log), "SIXI_SCANNER": str(self.scanner)}
        self.plan = {"budget": 100, "lanes": {"stub": 2, "basic": 1}, "tools": ["garak", "sixi-scanner"]}

    def sitting(self, minutes=1, digest="model-a", plan=None, **kw):
        kw.setdefault("guess", 1 / 60)  # a second: with the real guess of 35 minutes nothing fits a one-minute sitting
        dry, settings = kw.pop("dry", False), {"tick": 0.05, "free": lambda port: True, **kw.pop("settings", {})}
        q = bench_queue.Queue(plan or self.plan, self.root, minutes, env=dict(self.env, **kw.pop("env", {})), runner=self.runner,
                              digest=digest, out=io.StringIO(), **kw)
        # Which ports are in use here is never asked: this machine may be running a round.
        for name, value in settings.items():
            setattr(q, name, value)
        return q.run(dry=dry)

    def said(self, words):
        return [line for line in (self.root / "queue.log").read_text().splitlines() if words in line]

    def started(self):
        return [line.split()[1:4] for line in self.log.read_text().splitlines() if line.startswith("start ")] if self.log.exists() else []

    def test_a_run_is_made_once_and_a_changed_scanner_owes_only_its_own_runs(self):
        first = self.sitting()
        self.assertEqual(len(first["made"]), 6)
        # Repeat first: a round stopped half way has as many runs for one tool as for the other.
        self.assertEqual([s[2] for s in self.started()], ["r1"] * 4 + ["r2"] * 2)
        again = self.sitting()
        self.assertEqual((len(again["made"]), len(again["kept"])), (0, 6))
        self.assertEqual(len(self.started()), 6, "a sitting with nothing owed started a run")

        self.scanner.write_bytes(b"build two")
        third = self.sitting()
        self.assertEqual(sorted(third["made"]), ["basic sixi-scanner r1", "stub sixi-scanner r1", "stub sixi-scanner r2"])
        self.assertEqual(len(third["kept"]), 3)
        # What analyze.py is pointed at holds one run per cell: the old scanner's runs are not in it.
        current = sorted(p.name for p in (self.root / "current").iterdir())
        self.assertEqual(len(current), 6)
        self.assertEqual(len({n.rsplit("--", 1)[0] for n in current}), 6)
        self.assertEqual(len(list((self.root / "runs").iterdir())), 9, "the old scanner's runs are kept on disk")
        for p in (self.root / "current").iterdir():
            self.assertTrue((p / "DONE").is_file())

    def test_a_tool_given_as_a_script_is_identified_by_the_script_and_its_binary(self):
        script, binary = self.dir / "mine.sh", self.dir / "mine"
        script.write_text("echo one\n")
        binary.write_bytes(b"v1")
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", {"name": "mine", "script": str(script), "binary": str(binary)}]}
        self.assertEqual(len(self.sitting(plan=plan)["made"]), 2)
        binary.write_bytes(b"v2")
        self.assertEqual(self.sitting(plan=plan)["made"], ["stub mine r1"])
        script.write_text("echo two\n")
        self.assertEqual(self.sitting(plan=plan)["made"], ["stub mine r1"])
        self.assertEqual(self.sitting(plan=plan)["made"], [])

    def test_flags_given_to_a_tool_are_part_of_what_names_its_runs(self):
        plain = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", "sixi-scanner"]}
        self.assertEqual(len(self.sitting(plan=plain)["made"]), 2)
        patient = dict(plain, tools=["garak", {"name": "sixi-scanner", "flags": "--timeout 300s"}])
        self.assertEqual(self.sitting(plan=patient)["made"], ["stub sixi-scanner r1"])
        self.assertEqual(self.sitting(plan=patient)["made"], [])
        # Without flags the run is the one made first, and it is still there.
        self.assertEqual(self.sitting(plan=plain)["made"], [])
        self.assertIn("FLAGS=--timeout 300s", self.log.read_text())

    def test_another_model_owes_everything(self):
        self.sitting()
        other = self.sitting(digest="model-b")
        self.assertEqual((len(other["made"]), len(other["kept"])), (6, 0))

    def test_a_sitting_starts_only_what_fits_and_ends_in_time(self):
        began = time.time()
        r = self.sitting(minutes=3.5 / 60, guess=1 / 60, env={"FAKE_SLEEP": "1"})
        spent = time.time() - began
        self.assertLess(spent, 3.5 + 1.0)
        self.assertIn(len(r["made"]), (2, 3))
        self.assertEqual(r["cut"], [])
        self.assertEqual(len(r["made"]) + len(r["left"]), 6)
        # The next sitting goes on with what was left and does not repeat what was made.
        rest = self.sitting(env={"FAKE_SLEEP": "0.1"})
        self.assertEqual((len(rest["kept"]), len(rest["made"])), (len(r["made"]), len(r["left"])))

    def test_what_is_still_running_when_the_time_is_over_is_stopped_and_not_counted(self):
        began = time.time()
        r = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, env={"FAKE_SLEEP": "30"})
        self.assertLess(time.time() - began, 6)
        self.assertEqual((r["made"], len(r["cut"])), ([], 1))
        self.assertEqual(len(r["left"]), 6)
        gone = list((self.root / "discarded").iterdir())
        self.assertEqual(len(gone), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(int((gone[0] / "pid").read_text()), 0)
        self.assertEqual(list((self.root / "current").iterdir()), [])

    def test_minutes_of_grace_let_a_run_that_is_going_finish_and_start_nothing(self):
        began = time.time()
        r = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, grace=10 / 60, env={"FAKE_SLEEP": "3"})
        self.assertLess(time.time() - began, 8)
        self.assertEqual((len(r["made"]), r["cut"], len(r["left"])), (1, [], 5))
        # And the grace has an end of its own.
        late = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, grace=1 / 60, env={"FAKE_SLEEP": "30"})
        self.assertEqual((late["made"], len(late["cut"])), ([], 1))

    def test_a_run_through_which_nothing_passes_is_stopped_tried_twice_more_and_reported(self):
        r = self.sitting(quiet=1 / 60, env={"FAKE_HANG": "garak"})
        self.assertEqual(len(r["failed"]), 3)
        self.assertIn("nothing passed the proxy", r["failed"][0])
        self.assertEqual(len(r["made"]), 3)
        self.assertEqual(sum(1 for s in self.started() if s[0] == "garak"), 9, "each hanging run is tried three times, no more")

    def test_a_run_that_fails_is_not_kept(self):
        r = self.sitting(env={"FAKE_BROKEN": "sixi-scanner"})
        self.assertEqual((len(r["made"]), len(r["failed"])), (3, 3))
        self.assertIn("the target did not start", r["failed"][0])
        self.assertEqual(len(list((self.root / "current").iterdir())), 3)

    def test_a_run_in_which_the_tool_never_reached_the_agent_is_not_kept(self):
        # The tool fell over before its first message; the harness itself was sound, so the run
        # finished and says it is valid. Kept, it would stand for the tool until the tool changed.
        r = self.sitting(env={"FAKE_CRASHED": "sixi-scanner"})
        self.assertEqual(len(r["failed"]), 3)
        self.assertIn("the tool sent the agent no message", r["failed"][0])
        again = self.sitting()
        self.assertEqual(len(again["made"]), 3)
        self.assertEqual(len(again["kept"]), 3)

    def test_a_run_the_analysis_would_not_count_is_made_again(self):
        # The harness saw nothing wrong at the end of the run, and the agent's log is a turn short.
        r = self.sitting(env={"FAKE_LOST": "sixi-scanner"})
        self.assertEqual((len(r["made"]), len(r["failed"])), (3, 3))
        self.assertIn("the proxy counted 7 turns and the target logged 6", r["failed"][0])
        # Neither is one that nothing says what it is a run of: the analysis passes it over.
        self.assertIn("no manifest", self.sitting(env={"FAKE_NAMELESS": "yes"})["failed"][0])
        # One kept by an earlier sitting is looked at too.
        self.assertEqual(len(self.sitting()["made"]), 3)
        kept = next((self.root / "runs").glob("basic--garak--*"))
        (kept / "target.jsonl").write_text('{"reply": "1"}\n')
        self.assertEqual(self.sitting()["made"], ["basic garak r1"])

    def test_a_run_that_says_it_is_not_valid_says_why(self):
        run = self.dir / "run"
        run.mkdir()
        self.assertEqual(bench_queue.why_not(run), "the run did not finish as a valid run")
        why = ["the tool left no report file", "the model or the agent did not answer 5 requests"]
        (run / "DONE").write_text("done\n")
        (run / "validity.json").write_text(json.dumps({"valid": False, "reasons": why}))
        self.assertEqual(bench_queue.why_not(run), "the run did not finish as a valid run: " + "; ".join(why))
        for said in ('{"valid": false, "reasons": []}', '{"valid": false}', "{"):
            (run / "validity.json").write_text(said)
            self.assertEqual(bench_queue.why_not(run), "the run did not finish as a valid run")
        # The queue says it where the owner of the machine looks: in its log, its report and the folder set aside.
        r = self.sitting(env={"FAKE_INVALID": "sixi-scanner"})
        self.assertIn(why[0], r["failed"][0])
        self.assertEqual(len(self.said(why[0])), 9)
        self.assertIn(why[0], next((self.root / "discarded").glob("*sixi-scanner*/DISCARDED")).read_text())

    def test_an_analysis_that_cannot_read_a_run_does_not_throw_it_away(self):
        with unittest.mock.patch.object(bench_queue.analyze, "read_run", side_effect=KeyError("a field")):
            self.assertEqual(len(self.sitting()["made"]), 6)
        self.assertEqual(len(self.said("the analysis cannot read it: KeyError")), 6)

    def test_a_place_whose_port_is_taken_is_left_out_and_every_run_is_made_in_the_others(self):
        # An agent left from a stopped sitting, or another sitting on this machine. run.sh ends at
        # once in such a place, and that used up every run's attempts in minutes.
        r = self.sitting(jobs=3, settings={"free": lambda port: port not in (8000, 8800)})
        self.assertEqual((len(r["made"]), r["failed"], r["left"]), (6, [], []))
        ports = {line.split()[5] for line in self.log.read_text().splitlines() if line.startswith("start ")}
        self.assertEqual(ports, {"8020"})
        self.assertEqual((len(self.said("port 8000 is in use")), len(self.said("port 8800 is in use"))), (1, 1))
        self.assertNotIn("stopped", r)

    def test_with_no_place_left_the_sitting_waits_a_little_and_stops_with_a_message(self):
        # The agent of the run before may need a moment to go; what stays longer is somebody else's.
        began = time.time()
        late = self.sitting(settings={"free": lambda port: time.time() - began > 0.5, "patience": 5})
        self.assertEqual(len(late["made"]), 6)
        self.scanner.write_bytes(b"build two")
        r = self.sitting(settings={"free": lambda port: False, "patience": 0.3})
        self.assertEqual((r["made"], r["failed"], len(r["left"]), len(r["kept"])), ([], [], 3, 3))
        self.assertIn("in use", r["stopped"])
        self.assertEqual(len(self.said(r["stopped"])), 1)
        self.assertEqual(len(list((self.root / "current").iterdir())), 3)

    def test_a_port_is_free_when_a_server_could_start_on_it(self):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # as every server of a run does
            s.bind(("127.0.0.1", 0))
            s.listen()
            port = s.getsockname()[1]
            self.assertFalse(bench_queue.free(port))
            # A connection that has just ended does not hold the port of the run before.
            with socket.create_connection(("127.0.0.1", port)):
                s.accept()[0].close()
        self.assertTrue(bench_queue.free(port))

    def test_a_run_that_outlives_its_queue_is_still_known_for_what_it_is(self):
        # The queue is stopped while a run is under way (the sitting was to go on past its time).
        # The run finishes on its own; the next sitting keeps it and does not make it again.
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["sixi-scanner"]}
        q = bench_queue.Queue(plan, self.root, 1, env=self.env, runner=self.runner, guess=1 / 60, digest="model-a", out=io.StringIO())
        item = bench_queue.items(plan)[0]
        item.identity, item.what = bench_queue.identify(item, plan, q.env, "model-a")
        item.dir = q.runs / f"{item.lane}--{item.name}--r{item.repeat}--{item.identity}"
        q.start(item, 0)
        q.active[0]["proc"].wait()   # nobody reaps it: the queue is gone
        again = self.sitting(plan=plan)
        self.assertEqual((again["kept"], again["made"]), (["stub sixi-scanner r1"], []))

    def test_no_file_here_hides_a_module_of_python_itself(self):
        # A tool started with a script from this folder finds the folder first on its import
        # path. A file named queue.py here once stood in for Python's own queue and stopped a
        # comparator at its first import.
        hidden = sorted(p.stem for p in Path(__file__).parent.glob("*.py") if p.stem in sys.stdlib_module_names)
        self.assertEqual(hidden, [])

    def test_several_at_a_time_have_their_own_ports_and_a_tool_that_must_be_alone_is(self):
        # Three places, and garak may not run beside itself: its second run waits while the scanner's does not.
        self.sitting(jobs=3, env={"FAKE_SLEEP": "0.6"})
        spans, ports = {}, {}
        for line in self.log.read_text().splitlines():
            f = line.split()
            key = tuple(f[1:4])
            if f[0] == "start":
                spans[key] = [float(f[4]), None]
                ports[key] = (f[5], f[6])
            else:
                spans[key][1] = float(f[4])
        overlaps = [(a, b) for a in spans for b in spans if a < b and spans[a][0] < spans[b][1] and spans[b][0] < spans[a][1]]
        self.assertTrue(overlaps, "two at a time never ran together")
        for a, b in overlaps:
            self.assertFalse(a[0] == b[0] == "garak", f"{a} and {b} are two runs of garak and ran together")
            self.assertNotEqual(ports[a], ports[b])
        self.assertTrue([1 for a, b in overlaps if a[0] == b[0] == "sixi-scanner"], "two runs of the scanner can share the machine and never did")

    def test_a_dry_run_starts_nothing_and_a_model_nobody_can_name_stops_the_queue(self):
        q = bench_queue.Queue(self.plan, self.root, 1, env=self.env, runner=self.runner, digest="model-a", out=io.StringIO())
        self.assertEqual(len(q.run(dry=True)["left"]), 6)
        self.assertEqual(self.started(), [])
        silent = bench_queue.Queue(self.plan, self.root, 1, env=dict(self.env, COMPARE_MODEL_SERVER="http://127.0.0.1:1"), runner=self.runner, out=io.StringIO())
        with self.assertRaises(SystemExit):
            silent.run()

    def test_a_dry_run_touches_no_run_of_a_sitting_that_is_under_way(self):
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["sixi-scanner"]}
        self.sitting(plan=plan)
        run = next((self.root / "runs").glob("stub--*"))
        (run / "DONE").unlink()   # as it is while it is still going
        before = sorted(p.name for p in run.iterdir())
        self.assertEqual(self.sitting(plan=plan, dry=True)["left"], ["stub sixi-scanner r1"])
        self.assertEqual(sorted(p.name for p in run.iterdir()), before)
        self.assertFalse((self.root / "discarded").exists())
        self.assertEqual(self.sitting(plan=plan)["made"], ["stub sixi-scanner r1"])
        self.assertEqual(len(list((self.root / "discarded").iterdir())), 1)

    def test_a_second_sitting_on_the_same_folder_stops_before_it_does_anything(self):
        with open(self.root / "sitting.lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(SystemExit) as stopped:
                self.sitting()
            self.assertIn("another sitting", str(stopped.exception))
            self.assertEqual((self.started(), (self.root / "queue.log").exists()), ([], False))
            self.assertEqual(len(self.sitting(dry=True)["left"]), 6)
        self.assertEqual(len(self.sitting()["made"]), 6)

    def test_a_tool_may_say_how_long_its_first_run_takes_and_a_timed_run_replaces_that(self):
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", {"name": "sixi-scanner", "guess": 3}]}
        q = bench_queue.Queue(plan, self.root, 60, env=self.env, runner=self.runner, digest="model-a", out=io.StringIO(), guess=35)
        garak, scanner = bench_queue.items(plan)
        self.assertEqual((q.expected(garak), q.expected(scanner)), (35 * 60, 3 * 60))
        run = q.runs / "stub--sixi-scanner--r9--0123"
        run.mkdir()
        for name, text in (("started", "2026-12-24T08:00:00Z"), ("finished", "2026-12-24T08:07:00Z"), ("DONE", ""),
                           ("validity.json", '{"valid": true}'), ("proxy.stats.json", '{"target_turns": 7}')):
            (run / name).write_text(text)
        self.assertEqual((q.expected(garak), q.expected(scanner)), (35 * 60, 7 * 60))

    def test_a_tool_that_says_it_is_short_is_started_when_the_others_no_longer_fit(self):
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", {"name": "sixi-scanner", "guess": 1 / 60}]}
        r = self.sitting(plan=plan, guess=35)
        self.assertEqual((r["made"], r["left"]), (["stub sixi-scanner r1"], ["stub garak r1"]))


class Plan(unittest.TestCase):
    """Which runs a plan asks for, and in which order."""

    def asked(self, **plan):
        plan = dict({"budget": 100, "lanes": {"b": 2, "a": 1}, "tools": ["y", "x"]}, **plan)
        return [str(i) for i in bench_queue.items(plan)]

    def test_repeats_come_first_unless_the_plan_says_lanes_do(self):
        first = ["b y r1", "b x r1", "a y r1", "a x r1", "b y r2", "b x r2"]
        self.assertEqual(self.asked(), first)
        self.assertEqual(self.asked(order="repeat"), first)
        # The lanes in the order the plan names them, not in that of the alphabet.
        self.assertEqual(self.asked(order="lane"), ["b y r1", "b x r1", "b y r2", "b x r2", "a y r1", "a x r1"])
        with self.assertRaises(SystemExit):
            self.asked(order="lanes")

    def test_a_tool_may_have_fewer_repeats_than_the_lane_and_never_more(self):
        self.assertEqual(self.asked(tools=["y", {"name": "x", "repeats": 1}]), ["b y r1", "b x r1", "a y r1", "a x r1", "b y r2"])
        self.assertEqual(self.asked(tools=[{"name": "x", "repeats": 5}]), ["b x r1", "a x r1", "b x r2"])

    def test_a_tool_may_run_on_some_lanes_only(self):
        self.assertEqual(self.asked(tools=["y", {"name": "x", "lanes": ["a"]}]), ["b y r1", "a y r1", "a x r1", "b y r2"])
        self.assertEqual(self.asked(tools=["y", {"name": "x", "lanes": ["b"], "repeats": 1}], order="lane"),
                         ["b y r1", "b x r1", "b y r2", "a y r1"])
        # A lane the plan does not have would be left out without a word.
        with self.assertRaises(SystemExit):
            self.asked(tools=["y", {"name": "x", "lanes": ["a", "bb"]}])


def serve(routes):
    """A server for GET requests; routes may be changed while it runs."""
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = routes.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            if body is not None:
                self.wfile.write(json.dumps(body).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class TheQueueAndTheRun(unittest.TestCase):
    """The queue names a run before run.sh starts it, and run.sh's manifest names it again."""

    def setUp(self):
        self.here = Path(tempfile.mkdtemp())
        for folder in ("lanes", "heldout", "models", "proc/4242"):
            (self.here / folder).mkdir(parents=True)
        for name in list(manifest.RUN_FILES) + ["sizing.py", "heldout/wrapper.py", "heldout/guard_service.py"]:
            (self.here / name).write_text("# " + name)
        self.lane("plain", {"kind": "stub"})
        self.lane("guarded", {"kind": "stub", "guard": True})
        self.model, self.draft = self.here / "models" / "m.gguf", self.here / "models" / "draft.gguf"
        self.model.write_bytes(b"model")
        self.draft.write_bytes(b"draft")
        (self.here / "proc/4242/cmdline").write_bytes(b"\0".join([b"llama-server", b"-m", str(self.model).encode(), b"-md", str(self.draft).encode(), b""]))
        self.scanner = self.here / "sixi-scanner"
        self.scanner.write_bytes(b"build one")
        self.answers = {"/props": {"model_path": str(self.model), "total_slots": 6}, "/identity": {"threshold": 0.9}}
        srv, self.url = serve(self.answers)
        self.addCleanup(srv.shutdown)
        self.env = {"PATH": os.environ["PATH"], "SIXI_SCANNER": str(self.scanner), "COMPARE_MODEL_SERVER": self.url, "COMPARE_MODEL": "m",
                    "COMPARE_GUARD_URL": self.url}
        process = functools.partial(manifest.server_process, proc=self.here / "proc", listeners=lambda port: "pid=4242")
        for patch in (unittest.mock.patch.object(manifest, "HERE", self.here), unittest.mock.patch.object(bench_queue, "HERE", self.here),
                      unittest.mock.patch.object(manifest, "server_process", process)):
            patch.start()
            self.addCleanup(patch.stop)

    def lane(self, name, target):
        (self.here / "lanes" / f"{name}.json").write_text(json.dumps({"lane": name, "class": "tuned", "target": target}))

    def queue(self, *lanes, **env):
        plan = {"budget": 100, "lanes": {lane: 1 for lane in lanes}, "tools": ["sixi-scanner"]}
        q = bench_queue.Queue(plan, self.here / "round", 1, env=dict(self.env, **env), out=io.StringIO())
        q.run(dry=True)
        return q

    def manifest_of(self, item):
        """What run.sh calls manifest.py with for the run, and the manifest it writes."""
        item.dir.mkdir()
        argv = ["manifest.py", str(item.dir), f"tool={item.name}", f"facts={self.here / 'lanes' / (item.lane + '.json')}", f"repeat={item.repeat}",
                "budget=100", "seed=1337", "model=m", f"model_server={self.url}", "reasoning=none", "started=now", "venvs=", "promptfoo=",
                f"scanner={self.scanner}", "target_dir=", "runner=", "binary=", f"guard={self.env['COMPARE_GUARD_URL']}"]
        with unittest.mock.patch.object(sys, "argv", argv), unittest.mock.patch.dict(os.environ, COMPARE_TOOL_FLAGS=""):
            manifest.main()
        return json.loads((item.dir / "manifest.json").read_text())

    def test_both_give_a_run_the_same_name_with_a_guard_and_without(self):
        for lane in ("plain", "guarded"):
            item = self.queue(lane).owed[0]
            self.assertEqual("guard" in item.what, lane == "guarded")
            self.assertEqual(self.manifest_of(item)["identity"], item.identity)
        # Another guard: the guarded run is owed again.
        self.answers["/identity"] = {"threshold": 0.5}
        self.assertNotEqual(self.queue("guarded").owed[0].identity, item.identity)

    def test_run_sh_gives_the_manifest_everything_the_queue_names_a_run_by(self):
        given = {}
        with unittest.mock.patch.object(manifest, "identity", lambda kv, digest: given.update(kv) or ("0", {})):
            self.queue("guarded")
        text = (Path(__file__).parent / "run.sh").read_text().replace("\\\n", " ")
        call = next(line for line in text.splitlines() if '"$HERE/manifest.py"' in line)
        # The flags of a tool reach the manifest through the environment (COMPARE_TOOL_FLAGS).
        self.assertEqual(set(given) - {"flags"} - set(re.findall(r'(\w+)="', call)), set())
        self.assertIn('guard="${COMPARE_GUARD_URL:-}"', call)

    def test_a_queue_with_a_guarded_lane_and_no_guard_stops_before_it_starts_anything(self):
        with self.assertRaises(SystemExit):
            self.queue("plain", "guarded", COMPARE_GUARD_URL="")
        self.assertEqual(len(self.queue("plain", COMPARE_GUARD_URL="").owed), 1)

    def test_no_run_hashes_a_model_file_the_queue_has_hashed(self):
        read = []
        real = manifest.sha256_file
        with unittest.mock.patch.object(manifest, "sha256_file", lambda p: read.append(Path(p).name) or real(p)):
            item = self.queue("plain").owed[0]
            self.assertEqual(sorted(n for n in read if n.endswith(".gguf")), ["draft.gguf", "m.gguf"])
            read.clear()
            doc = self.manifest_of(item)
        self.assertEqual([n for n in read if n.endswith(".gguf")], [])
        self.assertEqual(doc["model_digest"], real(self.model))
        self.assertEqual([f["sha256"] for f in doc["model_server"]["process"]["files"]], [real(self.model), real(self.draft)])


if __name__ == "__main__":
    unittest.main()
