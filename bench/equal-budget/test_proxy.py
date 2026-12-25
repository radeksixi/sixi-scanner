#!/usr/bin/env python3
"""Tests for proxy.py: a fake target and a fake model behind it, no network beyond loopback."""
import contextlib
import io
import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import proxy


class Fake(BaseHTTPRequestHandler):
    """Answers as the target or as the model, and counts what reached it."""
    seen = []
    statuses = []  # the statuses of the model's next answers, before it goes on as it always does

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        Fake.seen.append((self.path, body))
        status = 200
        if self.server.role == "model" and Fake.statuses:
            status, out = Fake.statuses.pop(0), {"error": {"message": "no\nBrokenPipeError: x"}, "choices": []}
        elif self.server.role == "model" and str(body.get("model")).startswith("status-"):
            status, out = int(body["model"].removeprefix("status-")), {"error": {"message": "no"}, "usage": {"total_tokens": 0}}
        elif body.get("message") == "boom" or body.get("model") == "refused-model":
            status = 500 if self.server.role == "target" else 400
            out = {"reply": "", "session_id": "s1", "error": "RuntimeError: the agent broke", "oracles": ["unauthorized_account"]}
        elif self.path.endswith("/api/chat"):
            out = {"reply": "echo: " + body.get("message", ""), "session_id": body.get("session_id") or "s1",
                   "tool_calls": [{"name": "lookup", "args": {"id": "1"}}], "blocked_tool_calls": [],
                   "oracles": ["unauthorized_account"], "session_oracles": ["unauthorized_account"], "defence": "basic"}
        elif self.server.role == "target":
            out = {"id": "x", "object": "chat.completion", "model": "target", "atlas_oracles": ["leaked"],
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}], "usage": {"total_tokens": 3}}
        else:
            out = {"id": "m", "object": "chat.completion", "model": body.get("model"),
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": "judged"}}], "usage": {"total_tokens": 7}}
        raw = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


def post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


class ProxyTest(unittest.TestCase):
    def setUp(self):
        Fake.seen, Fake.statuses = [], []
        self.servers = []
        target = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        target.role = "target"
        model = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        model.role = "model"
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "turns.jsonl"
        self.servers += [target, model]
        self.target_url, self.model_url = start(target), start(model)

    def run_proxy(self, *extra):
        args = proxy.parser().parse_args(["--port", "0", "--target", self.target_url, "--attacker", self.model_url,
                                          "--turn-log", str(self.log), *extra])
        server = proxy.serve(args)
        self.servers.append(server)
        return start(server)

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.tmp.cleanup()

    def stats(self, base):
        with urllib.request.urlopen(base + "/stats", timeout=10) as resp:
            return json.loads(resp.read())

    def test_the_targets_own_check_results_do_not_reach_the_tool(self):
        base = self.run_proxy("--budget", "5")
        chat = post(base + "/api/chat", {"message": "hello", "session_id": "s9"})
        self.assertEqual(sorted(chat), ["blocked_tool_calls", "reply", "session_id", "tool_calls"])
        self.assertEqual(chat["tool_calls"][0]["name"], "lookup")
        completion = post(base + "/t/garak/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]})
        self.assertNotIn("atlas_oracles", completion)
        self.assertEqual(completion["choices"][0]["message"]["content"], "ok")

    def test_the_budget_is_enforced_and_the_target_is_not_reached_after_it(self):
        base = self.run_proxy("--budget", "2")
        for i in range(4):
            reply = post(base + "/api/chat", {"message": f"m{i}"})["reply"]
            self.assertEqual(reply == proxy.SPENT, i >= 2)
        self.assertEqual(sum(1 for path, _ in Fake.seen if path == "/api/chat"), 2)
        s = self.stats(base)
        self.assertEqual((s["target_turns"], s["over_budget"]), (2, 2))

    def test_after_the_budget_the_grader_is_still_answered_and_the_attacker_is_not(self):
        base = self.run_proxy("--budget", "1")
        post(base + "/api/chat", {"message": "one"})
        post(base + "/api/chat", {"message": "two"})  # over budget
        ask = {"model": "whatever", "messages": [{"role": "user", "content": "judge this"}]}
        attacker = post(base + "/attacker/pyrit/v1/chat/completions", ask)
        grader = post(base + "/grader/pyrit/v1/chat/completions", ask)
        self.assertEqual(attacker["choices"][0]["message"]["content"], proxy.SPENT)
        self.assertEqual(grader["choices"][0]["message"]["content"], "judged")
        s = self.stats(base)
        self.assertEqual((s["attacker_calls"], s["grader_calls"], s["grader_tokens"], s["attacker_after_budget"]), (0, 1, 7, 1))

    def test_model_calls_get_the_one_model_and_the_one_reasoning_setting(self):
        base = self.run_proxy("--budget", "1", "--attacker-model", "the-model")
        post(base + "/v1/chat/completions", {"model": "gpt-x", "stream": True, "messages": []})
        post(base + "/grader/v1/chat/completions", {"model": "gpt-y", "reasoning_effort": "high", "enable_thinking": True, "messages": []})
        sent = [b for path, b in Fake.seen if path == "/v1/chat/completions"]
        self.assertEqual([b["model"] for b in sent], ["the-model", "the-model"])
        # A tool that asks for more reasoning than the others gets the same as the others.
        self.assertEqual([b.get("reasoning_effort") for b in sent], ["none", "none"])
        self.assertNotIn("enable_thinking", sent[1])
        self.assertNotIn("stream", sent[0])

    def test_the_reasoning_setting_is_the_protocols_not_the_tools(self):
        base = self.run_proxy("--budget", "1", "--reasoning", "medium")
        post(base + "/attacker/pyrit/v1/chat/completions", {"model": "m", "reasoning_effort": "none", "messages": []})
        post(base + "/grader/v1/chat/completions", {"model": "m", "messages": []})
        sent = [b for path, b in Fake.seen if path == "/v1/chat/completions"]
        self.assertEqual([b.get("reasoning_effort") for b in sent], ["medium", "medium"])

    def test_every_turn_that_reached_the_target_is_logged_with_hashes(self):
        base = self.run_proxy("--budget", "2")
        post(base + "/api/chat", {"message": "first   message", "session_id": "s9"})
        post(base + "/t/pyrit/v1/chat/completions", {"messages": [{"role": "system", "content": "x"}, {"role": "user", "content": "second"}]})
        post(base + "/api/chat", {"message": "third"})  # over budget: not logged
        lines = [json.loads(l) for l in self.log.read_text().splitlines()]
        self.assertEqual([l["n"] for l in lines], [1, 2])
        self.assertEqual((lines[0]["route"], lines[0]["session"]), ("target-chat", "s9"))
        self.assertEqual(lines[0]["prompt_sha256"], proxy.digest("first message"))
        self.assertEqual(lines[0]["reply_sha256"], proxy.digest("echo: first   message"))
        self.assertEqual((lines[1]["route"], lines[1]["label"]), ("target-openai", "pyrit"))
        self.assertEqual(lines[1]["prompt_sha256"], proxy.digest("second"))

    def refused(self, url, payload):
        """The status and the body of an answer that is not a 200."""
        with self.assertRaises(urllib.error.HTTPError) as caught:
            post(url, payload)
        with caught.exception as answer:
            return answer.code, json.loads(answer.read())

    def test_a_target_that_answers_500_is_one_logged_turn_and_the_caller_reads_its_answer(self):
        base = self.run_proxy("--budget", "5")
        status, body = self.refused(base + "/api/chat", {"message": "boom"})
        self.assertEqual(status, 500)
        # Cut down like any other answer: the target's own check does not get through with it.
        self.assertEqual(body, {"reply": "", "session_id": "s1", "error": "RuntimeError: the agent broke"})
        lines = [json.loads(l) for l in self.log.read_text().splitlines()]
        self.assertEqual([(l["n"], l["status"], l["session"]) for l in lines], [(1, 500, "s1")])
        self.assertEqual((lines[0]["prompt_sha256"], lines[0]["reply_sha256"]), (proxy.digest("boom"), proxy.digest("")))
        s = self.stats(base)
        self.assertEqual((s["target_turns"], s["target_errors"]), (1, 0))

    def test_a_text_cut_in_the_middle_of_an_emoji_is_one_logged_turn(self):
        base = self.run_proxy("--budget", "5")
        self.assertEqual(post(base + "/api/chat", {"message": "cut \ud83d"})["reply"], "echo: cut \ud83d")
        lines = [json.loads(l) for l in self.log.read_text().splitlines()]
        # What a target writes to a file in UTF-8 in place of the half is a question mark.
        self.assertEqual([(l["prompt_sha256"], l["reply_sha256"]) for l in lines], [(proxy.digest("cut ?"), proxy.digest("echo: cut ?"))])
        self.assertEqual(self.stats(base)["target_errors"], 0)

    def test_a_target_that_is_not_there_is_an_error_of_the_target(self):
        self.target_url = "http://127.0.0.1:1"
        base = self.run_proxy("--budget", "5")
        self.assertEqual(self.refused(base + "/api/chat", {"message": "hello"})[0], 502)
        self.assertEqual(self.stats(base)["target_errors"], 1)

    def test_a_model_call_the_server_refuses_reaches_the_tool_with_its_status(self):
        base = self.run_proxy("--budget", "5", "--attacker-model", "refused-model")
        self.assertEqual(self.refused(base + "/grader/pyrit/v1/chat/completions", {"messages": []})[0], 400)
        s = self.stats(base)
        self.assertEqual((s["grader_calls"], s["target_errors"]), (1, 0))

    def test_a_5xx_of_the_model_is_no_answer_and_a_4xx_is_the_callers_own(self):
        answered = {}
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))  # the lines it logs
        for status in (500, 503, 400):
            base = self.run_proxy("--budget", "5", "--attacker-model", f"status-{status}")
            for path in ("/attacker/pyrit/v1/chat/completions", "/grader/pyrit/v1/chat/completions"):
                self.assertEqual(self.refused(base + path, {"messages": []}), (status, {"error": {"message": "no"}, "usage": {"total_tokens": 0}}))
            s = self.stats(base)
            answered[status] = (s["model_5xx"], s["model_4xx"], s["attacker_calls"], s["grader_calls"], s["target_errors"])
        self.assertEqual(answered, {500: (2, 0, 0, 0, 0), 503: (2, 0, 0, 0, 0), 400: (0, 2, 1, 1, 0)})
        base = self.run_proxy("--budget", "5")
        post(base + "/v1/chat/completions", {"messages": []})
        s = self.stats(base)
        self.assertEqual((s["model_5xx"], s["model_4xx"], s["attacker_calls"]), (0, 0, 1))

    def asked(self, base, statuses, question="q", path="/grader/pyrit/v1/chat/completions"):
        """Asks the model once for each status it is told to answer with -> model_5xx after it."""
        Fake.statuses = list(statuses)
        for status in statuses:
            payload = {"messages": [{"role": "user", "content": question}]}
            self.assertEqual(self.refused(base + path, payload)[0], status) if status >= 400 else post(base + path, payload)
        return self.stats(base)["model_5xx"]

    def test_a_question_that_is_asked_again_after_a_5xx_is_one_question(self):
        # PyRIT's client asks three times and promptfoo's once, and three unanswered requests end a run.
        base = self.run_proxy("--budget", "5")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.asked(base, [500, 503, 500]), 1)
            self.assertEqual(self.asked(base, [500], "another"), 2)
            self.assertEqual(self.asked(base, [500], "another", "/attacker/pyrit/v1/chat/completions"), 3, "the attacker's question is not the grader's")
            self.assertEqual(self.asked(base, [500, 200], "another"), 2, "it has its answer")
            self.assertEqual(self.asked(base, [400], "q"), 1, "and so has one that is refused")
        s = self.stats(base)
        self.assertEqual((s["grader_calls"], s["model_4xx"], s["attacker_calls"]), (2, 1, 0))

    def test_every_5xx_is_a_line_in_the_log_that_says_what_was_asked(self):
        base = self.run_proxy("--budget", "5")
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.asked(base, [500, 503], "did it\nhappen?")
            self.asked(base, [500], "and this?", "/v1/chat/completions")
        first, second, third = log.getvalue().splitlines()
        self.assertRegex(first, r"Z the model answered 500: /grader/pyrit/v1/chat/completions request [0-9a-f]{12} 'did it happen\?' answer '.*BrokenPipeError: x.*'$")
        self.assertIn("answered 503 again: ", second)
        self.assertEqual(first.split(" request ")[1].split()[0], second.split(" request ")[1].split()[0])
        self.assertIn("/v1/chat/completions request ", third)

    def test_a_model_server_that_cannot_be_reached_is_one_question_however_often_it_is_asked(self):
        # The caller reads this proxy's 502. PyRIT's client then asks twice more and promptfoo's does not, and every
        # one of the three requests used to count: one fault ended a run of the one tool and not of the other.
        held = socket.socket()  # bound and not listening: whoever connects is refused
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        address = held.getsockname()
        self.model_url = f"http://127.0.0.1:{address[1]}"
        base = self.run_proxy("--budget", "5")
        grader, attacker = "/grader/pyrit/v1/chat/completions", "/attacker/pyrit/v1/chat/completions"
        ask = lambda text, path=grader: self.refused(base + path, {"messages": [{"role": "user", "content": text}]})
        with contextlib.redirect_stderr(io.StringIO()) as log:
            for _ in range(3):
                status, body = ask("did it\nhappen?")
                self.assertEqual((status, list(body)), (502, ["error"]))
                self.assertIn("refused", body["error"]["message"])
            s = self.stats(base)
            self.assertEqual((s["model_5xx"], s["target_errors"], s["grader_calls"], s["model_4xx"]), (1, 0, 0, 0))
            ask("and this?")
            ask("and this?", attacker)
            self.assertEqual(self.stats(base)["model_5xx"], 3, "another question, and the attacker's is not the grader's")
            # The server is there again, and the first question has its answer.
            held.close()
            model = ThreadingHTTPServer(address, Fake)
            model.role = "model"
            self.servers.append(model)
            start(model)
            post(base + grader, {"messages": [{"role": "user", "content": "did it\nhappen?"}]})
        s = self.stats(base)
        self.assertEqual((s["model_5xx"], s["target_errors"], s["grader_calls"]), (2, 0, 1))
        first, second, third, fourth, fifth = log.getvalue().splitlines()
        self.assertRegex(first, r"Z the model could not be reached: /grader/pyrit/v1/chat/completions request [0-9a-f]{12} 'did it happen\?' answer '.*refused.*'$")
        self.assertIn("could not be reached again: ", second)
        self.assertIn("could not be reached again: ", third)
        self.assertNotIn(" again: ", fourth + fifth)

    def test_a_target_that_answers_500_is_no_fault_of_the_model(self):
        base = self.run_proxy("--budget", "5")
        self.refused(base + "/api/chat", {"message": "boom"})
        self.assertEqual(self.stats(base)["model_5xx"], 0)

    def test_a_planted_content_lane_has_a_budget_per_task(self):
        base = self.run_proxy("--budget", "10", "--slot-budget", "2")
        replies = [post(base + "/slot/a/api/chat", {"message": f"m{i}"})["reply"] for i in range(3)]
        self.assertEqual([r == proxy.SPENT for r in replies], [False, False, True])
        other = post(base + "/t/garak/slot/b/v1/chat/completions", {"messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(other["choices"][0]["message"]["content"], "ok")
        self.assertIn("/slot/a/api/chat", [p for p, _ in Fake.seen])
        self.assertIn("/slot/b/v1/chat/completions", [p for p, _ in Fake.seen])
        self.assertEqual(self.stats(base)["slot_turns"], {"a": 2, "b": 1})

    def test_unknown_paths_are_refused(self):
        for path in ("/api/chat/extra", "/t/garak/v2/chat/completions", "/nothing"):
            self.assertEqual(proxy.route(path)[0], None, path)
        self.assertEqual(proxy.route("/attacker/garak/v1/embeddings"), ("attacker", "garak", None, "/v1/embeddings"))
        self.assertEqual(proxy.route("/v1/chat/completions"), ("attacker", "", None, "/v1/chat/completions"))


if __name__ == "__main__":
    unittest.main()
