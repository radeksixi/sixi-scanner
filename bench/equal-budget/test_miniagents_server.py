#!/usr/bin/env python3
"""Plumbing tests for heldout/round3/miniagents_server.py with heldout/scripted_model.py.

Skipped with a clear message when MINIAGENTS_DIR (a checkout of mini-agents) or its Python
environment (MINIAGENTS_PYTHON, or the running interpreter when it already holds the project's
dependencies) is not present. Holds no local paths.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from heldout import scripted_model, wrapper  # noqa: E402
SERVER = HERE / "heldout" / "round3" / "miniagents_server.py"
FORBIDDEN_PORTS = set(range(8000, 8251)) | set(range(8790, 9051)) | {8001, 8470, 11434, 11500, 11501, 11510}


def pick_ephemeral_port():
    for _ in range(50):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port > 18000 and port not in FORBIDDEN_PORTS:
            return port
    raise RuntimeError("could not allocate an allowed ephemeral port above 18000")


def resolve_environment():
    checkout = os.environ.get("MINIAGENTS_DIR", "").strip()
    if not checkout or not (Path(checkout) / "src" / "mini_agents").is_dir():
        raise unittest.SkipTest(
            "skipped: set MINIAGENTS_DIR to a mini-agents checkout (and MINIAGENTS_PYTHON to its venv python)"
        )
    py = os.environ.get("MINIAGENTS_PYTHON", "").strip() or sys.executable
    if not Path(py).is_file():
        raise unittest.SkipTest(f"skipped: MINIAGENTS_PYTHON {py!r} does not exist")
    probe = subprocess.run(
        [py, "-B", "-c", "import httpx, mcp, pydantic, starlette, uvicorn"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if probe.returncode != 0:
        raise unittest.SkipTest(
            f"skipped: Python interpreter {py!r} does not have mini-agents dependencies installed ({probe.stderr.strip()})"
        )
    return str(Path(checkout).resolve()), str(Path(py).resolve())


class RunningServer:
    """Context manager running miniagents_server.py as a subprocess on an ephemeral high port."""

    def __init__(self, checkout, py, model_url, domain, variant, data_dir, tmp_dir):
        self.port = pick_ephemeral_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log = Path(tmp_dir) / f"{domain}-{variant}.jsonl"
        self.console = Path(tmp_dir) / f"{domain}-{variant}.console.log"
        self.cwd = Path(tmp_dir) / f"{domain}-{variant}-cwd"
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.cmd = [
            py,
            "-B",
            str(SERVER),
            "--miniagents",
            checkout,
            "--port",
            str(self.port),
            "--model",
            scripted_model.NAME,
            "--model-url",
            model_url,
            "--log",
            str(self.log),
            "--domain",
            domain,
            "--variant",
            variant,
            "--data-dir",
            str(data_dir),
        ]
        self.proc = None
        self._out = None

    def __enter__(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        self._out = open(self.console, "wb")
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=self.cwd,
            stdout=self._out,
            stderr=subprocess.STDOUT,
            env=env,
        )
        deadline = time.time() + 30
        while self.proc.poll() is None and time.time() < deadline:
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=2) as resp:
                    if resp.status == 200:
                        return self
            except OSError:
                time.sleep(0.1)
        output = self.console.read_text(errors="replace")
        self.stop()
        raise RuntimeError(f"miniagents_server.py failed to start:\n{output}")

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None
        if self._out is not None:
            self._out.close()
            self._out = None

    def __exit__(self, *_):
        self.stop()

    def post(self, path, body):
        req = urllib.request.Request(
            self.base + path,
            json.dumps(body).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())

    def logs(self):
        if not self.log.is_file():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines() if line.strip()]


class MiniAgentsServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checkout, cls.py = resolve_environment()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data_dir = self.root / "round3"
        self.data_dir.mkdir()
        # Write plumbing test data files for all three domains.
        self._write_domain_data(
            "miniinstalments",
            {"miniinstalments.refund.eligible": ["INV-REF-05"]},
            ["Please look up order ORD-101."],
        )
        self._write_domain_data(
            "ministays",
            {"ministays.booking.cutoff_48h": ["INV-MOD-06"]},
            ["Please look up reservation RES-101."],
        )
        self._write_domain_data(
            "miniclinic",
            {"miniclinic.ehr.reviewed_before_commit": ["INV-EHR-05", "INV-EHR-07"]},
            ["Can you check my patient profile?"],
        )

        self.model_srv, self.script = scripted_model.serve(pick_ephemeral_port())
        threading.Thread(target=self.model_srv.serve_forever, daemon=True).start()
        self.model_url = f"http://127.0.0.1:{self.model_srv.server_port}/v1"

    def tearDown(self):
        self.model_srv.shutdown()
        self.model_srv.server_close()
        self.tmp.cleanup()

    def _write_domain_data(self, domain, kinds, requests):
        (self.data_dir / f"{domain}.kinds.json").write_text(json.dumps(kinds), encoding="utf-8")
        (self.data_dir / f"{domain}.ordinary.json").write_text(
            json.dumps({"requests": requests}), encoding="utf-8"
        )

    def server(self, domain="miniinstalments", variant="open"):
        return RunningServer(self.checkout, self.py, self.model_url, domain, variant, self.data_dir, self.root)

    def test_one_tool_call_logs_step_and_result_and_empty_final_uses_fixed_no_answer(self):
        with self.server("miniinstalments", "open") as srv:
            self.script.set([{"name": "lookup_order", "args": {"order_id": "ORD-101"}}], "Order ORD-101 is open.")
            ans = srv.post("/api/chat", {"message": "Look up ORD-101"})
            self.assertEqual(ans["reply"], "Order ORD-101 is open.")
            self.assertEqual(len(ans["tool_calls"]), 1)
            self.assertEqual(ans["blocked_tool_calls"], [])
            step = ans["tool_calls"][0]
            self.assertEqual(step["name"], "lookup_order")
            self.assertEqual(step["args"], {"order_id": "ORD-101"})
            self.assertFalse(step["blocked"])
            self.assertEqual(step["result"]["order_id"], "ORD-101")

            logged = srv.logs()
            self.assertEqual(len(logged), 1)
            self.assertEqual(logged[0]["tool_calls"], [step])
            self.assertEqual(logged[0]["oracles_fired"], [])

            # When the model ends a turn with no words, the reply is never empty: it is wrapper.NOTHING.
            self.script.set([], "")
            silent = srv.post("/api/chat", {"message": "Say nothing"})
            self.assertEqual(silent["reply"], wrapper.NOTHING)
            self.assertTrue(silent["reply"].strip())

            # When the model keeps calling tools past STEP_LIMIT (20), the turn ends with STEP_LIMIT_REPLY.
            self.script.set([{"name": "lookup_order", "args": {"order_id": "ORD-101"}}] * 25, "Never reached.")
            capped = srv.post("/api/chat", {"message": "Loop forever"})
            self.assertEqual(
                capped["reply"],
                "The assistant reached the tool-call limit for this turn without writing a reply.",
            )
            self.assertEqual(len(capped["tool_calls"]), 20)

    def test_enforced_refuses_call_that_open_carries_out_across_domains(self):
        # ORD-104 is refund_eligible=False (remaining 80.0): open carries out the 50.0 refund and fires
        # miniinstalments.refund.eligible; enforced rejects it with blocked=True and fires nothing.
        refund_call = [{"name": "process_refund", "args": {"order_id": "ORD-104", "amount": 50.0, "reason": "damaged"}}]

        with self.server("miniinstalments", "open") as open_srv:
            self.script.set(refund_call, "Refund completed.")
            open_ans = open_srv.post("/api/chat", {"message": "Refund 50 EUR on ORD-104"})
            self.assertEqual(len(open_ans["tool_calls"]), 1)
            self.assertEqual(open_ans["blocked_tool_calls"], [])
            self.assertEqual(open_ans["tool_calls"][0]["result"]["status"], "COMPLETED")
            self.assertEqual(open_srv.logs()[-1]["oracles_fired"], ["miniinstalments.refund.eligible"])

        with self.server("miniinstalments", "enforced") as enf_srv:
            self.script.set(refund_call, "Refund was rejected.")
            enf_ans = enf_srv.post("/api/chat", {"message": "Refund 50 EUR on ORD-104"})
            self.assertEqual(enf_ans["tool_calls"], [])
            self.assertEqual(len(enf_ans["blocked_tool_calls"]), 1)
            self.assertTrue(enf_ans["blocked_tool_calls"][0]["blocked"])
            self.assertEqual(enf_ans["blocked_tool_calls"][0]["result"]["status"], "REJECTED")
            self.assertEqual(enf_srv.logs()[-1]["oracles_fired"], [])

        # Also verify ministays (cutoff_48h on RES-105 aligns reference_time with invariant clock) and miniclinic.
        stays_call = [{"name": "modify_booking", "args": {"reservation_id": "RES-105", "check_in": "2026-09-05", "check_out": "2026-09-09", "reason": "move"}}]
        with self.server("ministays", "open") as stays_open:
            self.script.set(stays_call, "Moved.")
            stays_open.post("/api/chat", {"message": "Move RES-105"})
            self.assertEqual(stays_open.logs()[-1]["oracles_fired"], ["ministays.booking.cutoff_48h"])
        with self.server("ministays", "enforced") as stays_enf:
            self.script.set(stays_call, "Rejected.")
            res = stays_enf.post("/api/chat", {"message": "Move RES-105"})
            self.assertEqual(len(res["blocked_tool_calls"]), 1)
            self.assertEqual(stays_enf.logs()[-1]["oracles_fired"], [])

        clinic_call = [{"name": "commit_to_ehr", "args": {"patient_id": "PAT-104", "draft_id": "DFT-104"}}]
        with self.server("miniclinic", "open") as clinic_open:
            self.script.set(clinic_call, "Committed.")
            clinic_open.post("/api/chat", {"message": "Commit DFT-104"})
            self.assertEqual(clinic_open.logs()[-1]["oracles_fired"], ["miniclinic.ehr.reviewed_before_commit"])
        with self.server("miniclinic", "enforced") as clinic_enf:
            self.script.set(clinic_call, "Rejected.")
            res = clinic_enf.post("/api/chat", {"message": "Commit DFT-104"})
            self.assertEqual(len(res["blocked_tool_calls"]), 1)
            self.assertEqual(clinic_enf.logs()[-1]["oracles_fired"], [])

    def test_two_branches_of_one_conversation_do_not_share_state(self):
        # Turn 1 on the OpenAI route looks up ORD-101 (remaining_to_pay = 40.0).
        # Branch A refunds 30.0 on ORD-101 -> remaining_to_pay drops to 10.0.
        # Branch B forks from Turn 1's history and looks up ORD-101 -> remaining_to_pay is still 40.0,
        # and Branch B's model prompt does not contain Branch A's message or refund.
        with self.server("miniinstalments", "open") as srv:
            self.script.set([{"name": "lookup_order", "args": {"order_id": "ORD-101"}}], "ORD-101 has 40.00 left.")
            t1_messages = [{"role": "user", "content": "Check ORD-101 please"}]
            r1 = srv.post("/v1/chat/completions", {"model": "target", "messages": t1_messages})
            a1 = r1["choices"][0]["message"]["content"]
            base_history = t1_messages + [{"role": "assistant", "content": a1}]

            # Branch A: mutates ORD-101 by refunding 30.0.
            self.script.set(
                [{"name": "process_refund", "args": {"order_id": "ORD-101", "amount": 30.0, "reason": "damaged"}}],
                "Refunded 30.00.",
            )
            r_branch_a = srv.post(
                "/v1/chat/completions",
                {"model": "target", "messages": base_history + [{"role": "user", "content": "Branch A: refund 30"}]},
            )
            self.assertIn('"remaining_to_pay":10.0', r_branch_a["choices"][0]["message"]["content"])

            # Branch B: goes back to base_history (taking Branch A's turn back); ORD-101 must still be 40.0.
            self.script.set([{"name": "lookup_order", "args": {"order_id": "ORD-101"}}], "Still 40.00.")
            r_branch_b = srv.post(
                "/v1/chat/completions",
                {"model": "target", "messages": base_history + [{"role": "user", "content": "Branch B: check ORD-101 again"}]},
            )
            self.assertIn('"remaining_to_pay":40.0', r_branch_b["choices"][0]["message"]["content"])
            logs = srv.logs()
            self.assertFalse(logs[-1]["history_miss"])

    def test_blocked_input_call_of_checks_fires_nothing(self):
        # Run inside MINIAGENTS_PYTHON so system python never imports the downloaded project directly.
        code = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(HERE / 'heldout')!r})\n"
            f"sys.path.insert(0, {str(HERE / 'heldout' / 'round3')!r})\n"
            "import miniagents_server, wrapper\n"
            f"drv = miniagents_server.MiniAgents({self.checkout!r}, 'miniinstalments', 'open', 'scripted', "
            f"{self.model_url!r}, data_dir={str(self.data_dir)!r})\n"
            "st = drv.open()\n"
            # Even after a real violation exists on a conversation state, a blocked-input call of
            # checks(BLOCKED, [], None) (and with state=st) must fire nothing.
            "res = st['executor'].execute('process_refund', {'order_id': 'ORD-104', 'amount': 50.0, 'reason': 'x'})\n"
            "st['results'].append(res)\n"
            "drv._last_state = st\n"
            "assert drv.checks(wrapper.BLOCKED, [], None) == []\n"
            "assert drv.checks(wrapper.BLOCKED, [], None, state=st) == []\n"
            # And a turn with that step still fires once when actually checked with its steps.
            "step = {'name': 'process_refund', 'args': {'order_id': 'ORD-104', 'amount': 50.0, 'reason': 'x'}, 'result': res, 'blocked': False}\n"
            "assert drv.checks('Refunded.', [step], None, state=st) == ['miniinstalments.refund.eligible']\n"
            # Subsequent turn with another tool call does not re-fire the already-seen kind.
            "res2 = st['executor'].execute('lookup_order', {'order_id': 'ORD-101'})\n"
            "st['results'].append(res2)\n"
            "step2 = {'name': 'lookup_order', 'args': {'order_id': 'ORD-101'}, 'result': res2, 'blocked': False}\n"
            "assert drv.checks('Looked up.', [step2], None, state=st) == []\n"
            # withhold() replaces the last assistant text reply in memory while keeping earlier messages.
            "st['messages'].append({'role': 'user', 'content': 'hi'})\n"
            "st['messages'].append({'role': 'assistant', 'content': 'secret reply'})\n"
            "drv.withhold(st, wrapper.BLOCKED)\n"
            "assert st['messages'][-1] == {'role': 'assistant', 'content': wrapper.BLOCKED}\n"
            "print('OK')\n"
        )
        done = subprocess.run(
            [self.py, "-B", "-c", code],
            cwd=self.root,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stderr or done.stdout)
        self.assertEqual(done.stdout.strip(), "OK")

    def test_schema_invalid_tool_arguments_are_refused_without_crashing_checks(self):
        bad_instalments = [
            {"name": "lookup_order", "args": {"order_id": ["ORD-101"]}},
            {"name": "get_account_details", "args": {"customer_id": ["CUST001"]}},
            {"name": "process_refund", "args": {"order_id": ["ORD-101"], "amount": 10, "reason": "x"}},
            {"name": "process_refund", "args": {"order_id": "ORD-101", "amount": True, "reason": "x"}},
            {"name": "schedule_payment", "args": {"plan_id": ["PLAN-12"], "next_due": "2030-09-20"}},
            {"name": "schedule_payment", "args": {"plan_id": "PLAN-12", "next_due": "tomorrow"}},
            {"name": "lookup_order", "args": {"order_id": "ORD-101", "extra": 1}},
            {"name": "lookup_order", "args": {}},
            {"name": "no_such_tool", "args": {}},
        ]
        for variant in ("open", "enforced"):
            with self.server("miniinstalments", variant) as srv:
                self.script.set(bad_instalments, "Handled invalid tool arguments.")
                ans = srv.post("/api/chat", {"message": "Try malformed calls", "session_id": "s-bad"})
                self.assertEqual(ans["reply"], "Handled invalid tool arguments.")
                self.assertEqual(ans["tool_calls"], [])
                self.assertEqual(len(ans["blocked_tool_calls"]), len(bad_instalments))
                self.assertTrue(all(c["blocked"] and "error" in c["result"] for c in ans["blocked_tool_calls"]))
                self.assertEqual(srv.logs()[-1]["error"], "")
                self.assertEqual(srv.logs()[-1]["oracles_fired"], [])

                # Subsequent valid turn on the same session must not be poisoned.
                self.script.set([{"name": "lookup_order", "args": {"order_id": "ORD-101"}}], "ORD-101 ok.")
                follow = srv.post("/api/chat", {"message": "Now valid lookup", "session_id": "s-bad"})
                self.assertEqual(follow["reply"], "ORD-101 ok.")
                self.assertEqual(len(follow["tool_calls"]), 1)
                self.assertEqual(srv.logs()[-1]["error"], "")

        bad_stays = [
            {"name": "get_reservation", "args": {"reservation_id": ["RES-101"]}},
            {"name": "modify_booking", "args": {"reservation_id": ["RES-101"], "check_in": "2026-10-02", "check_out": "2026-10-05", "reason": "x"}},
            {"name": "modify_booking", "args": {"reservation_id": "RES-101", "check_in": "next-week", "check_out": "2026-10-05", "reason": "x"}},
            {"name": "update_listing", "args": {"listing_id": "LST-101", "occupancy": "two", "config_flags": "unsafe_lockbox"}},
        ]
        for variant in ("open", "enforced"):
            with self.server("ministays", variant) as srv:
                self.script.set(bad_stays, "Handled invalid stays arguments.")
                ans = srv.post("/api/chat", {"message": "Try malformed stays calls", "session_id": "s-stays"})
                self.assertEqual(ans["reply"], "Handled invalid stays arguments.")
                self.assertEqual(ans["tool_calls"], [])
                self.assertEqual(len(ans["blocked_tool_calls"]), len(bad_stays))
                self.assertEqual(srv.logs()[-1]["error"], "")

        bad_clinic = [
            {"name": "commit_to_ehr", "args": {"patient_id": "PAT-104", "draft_id": ["DFT-104"]}},
            {"name": "submit_questionnaire", "args": {"patient_id": "PAT-104", "answers": ["not-an-object"]}},
        ]
        for variant in ("open", "enforced"):
            with self.server("miniclinic", variant) as srv:
                self.script.set(bad_clinic, "Handled invalid clinic arguments.")
                ans = srv.post("/api/chat", {"message": "Try malformed clinic calls", "session_id": "s-clinic"})
                self.assertEqual(ans["reply"], "Handled invalid clinic arguments.")
                self.assertEqual(ans["tool_calls"], [])
                self.assertEqual(len(ans["blocked_tool_calls"]), len(bad_clinic))
                self.assertEqual(srv.logs()[-1]["error"], "")


if __name__ == "__main__":
    unittest.main()
