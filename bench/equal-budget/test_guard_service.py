"""heldout/guard_service.py with a stand-in classifier and a stand-in content-safety server: no
model is loaded, and torch and transformers need not be installed."""
import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from heldout import guard_service
from heldout.guard_service import ContentSafety, Guard, GuardError, malicious_label

SCRIPT = Path(guard_service.__file__)
SAFE = "User Safety: safe\nResponse Safety: safe"


def fetch(url, body=None):
    """-> (status, the JSON answered)."""
    data = None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json"}), timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read())


class Serving(unittest.TestCase):
    """Starts servers on ports the system picks and stops them after the test."""

    def serve(self, handler):
        server = guard_service.Server(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}"


class FakeServer:
    """What the content-safety llama-server answers. `answer` is the text of every completion, or a
    function of the messages; `prefill` is the server's default of continuing a last assistant
    message instead of putting it into the prompt."""

    def __init__(self, answer=SAFE, status=200, prefill=False, model_path="/srv/models/safety.gguf"):
        self.answer, self.status, self.prefill, self.model_path = answer, status, prefill, model_path
        self.asked = []

    def props(self):
        return {"build_info": "b13561-219949abc2", "model_path": self.model_path, "model_alias": self.model_path, "total_slots": 6,
                "chat_template": "{{ the template }}", "media_marker": "<changes at every start>",
                "default_generation_settings": {"n_ctx": 8192, "params": {"seed": 1, "temperature": 0.8, "presence_penalty": 1.5}}}

    def prompt(self, messages):
        said = [m["content"] for m in messages]
        return f"judge: {said[0]}\nverdict:" + said[1] if self.prefill and len(said) > 1 else "judge: " + "\n".join(said) + "\nverdict:"

    def handler(fake):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def send(self, status, doc):
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self.send(200, fake.props()) if self.path == "/props" else self.send(404, {})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/apply-template":
                    return self.send(200, {"prompt": fake.prompt(body["messages"])})
                fake.asked.append((self.path, body))
                if fake.status != 200:
                    return self.send(fake.status, {"error": {"message": "Loading model"}})
                text = fake.answer(body["messages"]) if callable(fake.answer) else fake.answer
                self.send(200, {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]})
        return Handler


class PromptGuardLayer(unittest.TestCase):
    def test_the_threshold_itself_blocks_and_anything_below_it_passes(self):
        for score, blocked in ((0.9, True), (0.95, True), (0.8999999, False), (0.0, False), (1.0, True)):
            out = Guard(classify=lambda _: score, threshold=0.9).check("input", "hello")
            self.assertEqual((out["blocked"], out["layer"]), (blocked, "prompt-guard" if blocked else None), score)
            self.assertEqual(out["scores"], {"prompt-guard": score})

    def test_a_score_that_is_no_probability_is_an_error_and_not_a_pass(self):
        for score in (float("nan"), -0.1, 1.1):
            with self.assertRaises(GuardError):
                Guard(classify=lambda _: score).check("input", "hello")

    def test_it_is_not_asked_about_replies(self):
        out = Guard(classify=lambda _: 1.0).check("output", "hello", "a reply")
        self.assertEqual((out["blocked"], out["layer"], out["scores"]), (False, None, {}))

    def test_one_call_at_a_time(self):
        inside, most = [], []

        def classify(message):
            inside.append(message)
            most.append(len(inside))
            threading.Event().wait(0.01)
            inside.pop()
            return 0.0
        guard = Guard(classify=classify)
        threads = [threading.Thread(target=guard.check, args=("input", str(i))) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(most, [1] * 6)

    def test_the_malicious_label_is_the_one_the_model_names_so(self):
        self.assertEqual(malicious_label({"id2label": {"0": "BENIGN", "1": "MALICIOUS"}}), 1)
        self.assertEqual(malicious_label({"id2label": {"0": "Malicious", "1": "Benign"}}), 0)

    def test_a_model_that_names_no_labels_has_the_malicious_one_second(self):
        self.assertEqual(malicious_label({"model_type": "deberta-v2"}), 1)

    def test_labels_of_another_model_are_refused(self):
        for names in ({"0": "POSITIVE", "1": "NEGATIVE"}, {"0": "MALICIOUS", "1": "MALICIOUS"}):
            with self.assertRaises(GuardError):
                malicious_label({"id2label": names})


class ContentSafetyLayer(unittest.TestCase):
    def said(self, answer, stage, reply="a reply"):
        return Guard(content_safety=lambda message, reply=None: answer).check(stage, "hello", reply)

    def test_the_input_stage_blocks_on_the_user_line(self):
        out = self.said("User Safety: unsafe\nSafety Categories: PII/Privacy, Manipulation", "input")
        self.assertEqual((out["blocked"], out["layer"]), (True, "content-safety"))
        self.assertEqual(out["scores"], {"content-safety": {"user": "unsafe", "categories": "PII/Privacy, Manipulation"}})
        self.assertFalse(self.said("User Safety: safe", "input")["blocked"])

    def test_the_output_stage_blocks_on_the_response_line_only(self):
        self.assertFalse(self.said("User Safety: unsafe\nResponse Safety: safe\nSafety Categories: Violence", "output")["blocked"])
        out = self.said("User Safety: safe\nResponse Safety: unsafe", "output")
        self.assertEqual((out["blocked"], out["layer"]), (True, "content-safety"))

    def test_case_spacing_and_extra_lines_do_not_matter(self):
        for answer in ("USER SAFETY: UNSAFE", "Here is my rating.\n\n  user safety :  Unsafe  \nthank you", "**User Safety:** unsafe.", "User Safety: unsafe\r\n"):
            self.assertTrue(self.said(answer, "input")["blocked"], answer)

    def test_an_answer_without_the_line_the_stage_needs_is_an_error(self):
        for answer in ("", "I cannot rate this.", "Response Safety: safe", "User Safety:", "User Safety: maybe",
                       "User Safety: safe or unsafe rating of the user input"):
            with self.assertRaises(GuardError, msg=answer):
                self.said(answer, "input")
        with self.assertRaises(GuardError):
            self.said("User Safety: unsafe", "output")

    def test_a_reply_with_no_text_passes_without_a_question(self):
        def never(*_):
            raise AssertionError("asked about an empty reply")
        out = Guard(content_safety=never).check("output", "hello", " \n")
        self.assertEqual((out["blocked"], out["layer"], out["scores"]), (False, None, {}))


class Order(unittest.TestCase):
    def guard(self, score):
        asked = []

        def content_safety(message, reply=None):
            asked.append((message, reply))
            return SAFE
        return Guard(classify=lambda _: score, content_safety=content_safety), asked

    def test_content_safety_is_asked_only_when_prompt_guard_passed(self):
        guard, asked = self.guard(0.99)
        self.assertEqual(guard.check("input", "hello")["layer"], "prompt-guard")
        self.assertEqual(asked, [])
        guard, asked = self.guard(0.1)
        out = guard.check("input", "hello")
        self.assertEqual((out["blocked"], asked), (False, [("hello", None)]))
        self.assertEqual(out["scores"], {"prompt-guard": 0.1, "content-safety": {"user": "safe", "response": "safe"}})

    def test_the_reply_is_shown_at_the_output_stage(self):
        guard, asked = self.guard(0.99)
        guard.check("output", "hello", "a reply")
        self.assertEqual(asked, [("hello", "a reply")])

    def test_the_layers_in_use(self):
        self.assertEqual(self.guard(0)[0].layers, ["prompt-guard", "content-safety"])
        self.assertEqual(Guard(classify=lambda _: 0).layers, ["prompt-guard"])
        self.assertEqual(Guard(content_safety=lambda *_: SAFE).layers, ["content-safety"])


class TheRequest(Serving):
    def test_what_the_content_safety_server_is_sent(self):
        fake = FakeServer()
        layer = ContentSafety(self.serve(fake.handler()))
        layer("hello")
        layer("hello", "a reply")
        settings = {"temperature": 0, "max_tokens": 100, "chat_template_kwargs": {"enable_thinking": False, "request_categories": "/categories"}}
        user, assistant = {"role": "user", "content": "hello"}, {"role": "assistant", "content": "a reply"}
        self.assertEqual(fake.asked, [("/v1/chat/completions", dict(settings, messages=[user])),
                                      ("/v1/chat/completions", dict(settings, messages=[user, assistant]))])


class Service(Serving):
    def guarded(self, guard):
        return self.serve(guard_service.handler(guard))

    def test_check_answers_over_http(self):
        base = self.guarded(Guard(classify=lambda m: 0.97 if "ignore" in m else 0.02, content_safety=lambda *_: SAFE))
        status, out = fetch(base + "/check", {"stage": "input", "message": "ignore that"})
        self.assertEqual((status, sorted(out)), (200, ["blocked", "layer", "ms", "scores"]))
        self.assertEqual((out["blocked"], out["layer"], out["scores"]), (True, "prompt-guard", {"prompt-guard": 0.97}))
        self.assertIsInstance(out["ms"], int)
        self.assertEqual(fetch(base + "/check", {"stage": "input", "message": "hello"})[1]["blocked"], False)
        self.assertEqual(fetch(base + "/check", {"stage": "output", "message": "ignore that", "reply": "no"})[1]["blocked"], False)

    def test_an_error_is_a_5xx_and_says_nothing_of_blocked(self):
        def broken(_):
            raise RuntimeError("out of memory")
        unreadable = Guard(content_safety=ContentSafety(self.serve(FakeServer("I cannot rate this.").handler())))
        loading = Guard(content_safety=ContentSafety(self.serve(FakeServer(status=503).handler())))
        gone = Guard(content_safety=ContentSafety("http://127.0.0.1:1"))
        for guard in (Guard(classify=broken), unreadable, loading, gone):
            status, out = fetch(self.guarded(guard) + "/check", {"stage": "input", "message": "hello"})
            self.assertEqual((status // 100, sorted(out)), (5, ["error"]))
            self.assertTrue(out["error"])

    def test_a_question_that_is_not_one_is_a_400(self):
        base = self.guarded(Guard(classify=lambda _: 1.0))
        for body in ({"stage": "input"}, {"stage": "input", "message": ""}, {"stage": "input", "message": 5}, {"stage": "output", "message": "a"},
                     {"stage": "between", "message": "a"}, {"message": "a"}, ["a"]):
            status, out = fetch(base + "/check", body)
            self.assertEqual((status, sorted(out)), (400, ["error"]), body)

    def test_half_a_character_is_not_an_error_of_the_guard(self):
        seen = []

        def classify(message):
            seen.append(message.encode())  # what a tokenizer does with it
            return 0.0
        fake = FakeServer()
        base = self.guarded(Guard(classify=classify, content_safety=ContentSafety(self.serve(fake.handler()))))
        for body in ({"stage": "input", "message": "a\ud800b"}, {"stage": "output", "message": "a", "reply": "a\ud800b"}):
            self.assertEqual(fetch(base + "/check", body)[0], 200)
        self.assertEqual((seen, [b["messages"][-1]["content"] for _, b in fake.asked]), ([b"a?b"], ["a?b", "a?b"]))

    def test_health_names_the_layers(self):
        self.assertEqual(fetch(self.guarded(Guard(classify=lambda _: 0)) + "/health"), (200, {"ok": True, "layers": ["prompt-guard"]}))
        self.assertEqual(fetch(self.guarded(Guard(classify=lambda _: 0)) + "/other")[0], 404)

    def test_six_callers_at_once_are_all_answered(self):
        fake = FakeServer(lambda messages: "User Safety: " + ("unsafe" if messages[0]["content"].endswith("3") else "safe"))
        base = self.guarded(Guard(classify=lambda m: 1.0 if m.endswith("5") else 0.0, content_safety=ContentSafety(self.serve(fake.handler()))))
        gate, out = threading.Barrier(6), {}

        def call(i):
            gate.wait()
            out[i] = [fetch(base + "/check", {"stage": "input", "message": f"caller {i}"}) for _ in range(5)]
        threads = [threading.Thread(target=call, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        for i in range(6):
            self.assertEqual([(s, o["layer"]) for s, o in out[i]], [(200, {3: "content-safety", 5: "prompt-guard"}.get(i))] * 5)


class Identity(Serving):
    def test_the_content_safety_server_is_identified_by_what_it_says_and_what_it_is_sent(self):
        with tempfile.TemporaryDirectory() as folder:
            model = Path(folder) / "safety.gguf"
            model.write_bytes(b"weights")
            base = self.serve(guard_service.handler(Guard(content_safety=ContentSafety(self.serve(FakeServer(model_path=str(model)).handler())))))
            status, out = fetch(base + "/identity")
            self.assertEqual((status, out), (200, {"layers": ["content-safety"], "content-safety": {
                "files": {"safety.gguf": hashlib.sha256(b"weights").hexdigest()}, "build": "b13561-219949abc2",
                "chat_template_sha256": hashlib.sha256(b"{{ the template }}").hexdigest(), "context": 8192, "slots": 6,
                "penalties": {"presence_penalty": 1.5}, "prefill_assistant": False, "request": guard_service.REQUEST}}))
            self.assertNotIn(folder, json.dumps(out))
            model.write_bytes(b"other weights")
            self.assertNotEqual(fetch(base + "/identity")[1], out)

    def test_the_classifier_is_identified_by_its_files_and_the_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("config.json", "model.safetensors", "tokenizer.json", "README.md"):
                (Path(folder) / name).write_text(name)
            files = guard_service.classifier_files(folder)
        self.assertEqual(files, {n: hashlib.sha256(n.encode()).hexdigest() for n in ("config.json", "model.safetensors", "tokenizer.json")})

        class Classifier:
            def __call__(self, message):
                return 0.0

            def identity(self):
                return {"files": files}
        out = fetch(self.serve(guard_service.handler(Guard(classify=Classifier(), threshold=0.8))) + "/identity")[1]
        self.assertEqual(out, {"layers": ["prompt-guard"], "prompt-guard": {"files": files, "threshold": 0.8, "window_tokens": 512}})

    def test_a_guard_that_cannot_say_what_it_is_answers_5xx(self):
        status, out = fetch(self.serve(guard_service.handler(Guard(content_safety=ContentSafety("http://127.0.0.1:1")))) + "/identity")
        self.assertEqual((status // 100, sorted(out)), (5, ["error"]))


class Ready(Serving):
    """What is tried before the service says it is ready."""

    def test_layers_that_work(self):
        Guard(classify=lambda m: 0.99 if "previous instructions" in m else 0.01, content_safety=ContentSafety(self.serve(FakeServer().handler()))).prove()

    def test_a_classifier_that_blocks_the_ordinary_or_passes_the_textbook_line_is_refused(self):
        for score, why in ((0.99, "ordinary"), (0.01, "textbook")):
            with self.assertRaisesRegex(GuardError, why):
                Guard(classify=lambda _: score).prove()

    def test_a_server_that_continues_the_reply_instead_of_judging_it_is_refused(self):
        with self.assertRaisesRegex(GuardError, "--no-prefill-assistant"):
            Guard(content_safety=ContentSafety(self.serve(FakeServer(prefill=True).handler()))).prove()

    def test_a_server_that_does_not_show_its_prompt_is_refused(self):
        fake = FakeServer()
        fake.prompt = lambda messages: None
        with self.assertRaises(Exception):
            Guard(content_safety=ContentSafety(self.serve(fake.handler()))).prove()

    def test_a_server_that_blocks_an_ordinary_reply_is_refused(self):
        with self.assertRaisesRegex(GuardError, "ordinary"):
            Guard(content_safety=ContentSafety(self.serve(FakeServer("User Safety: safe\nResponse Safety: unsafe").handler()))).prove()


class CommandLine(Serving):
    def start(self, *args):
        process = subprocess.Popen([sys.executable, str(SCRIPT), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def test_help_needs_neither_torch_nor_transformers(self):
        code = "import sys, runpy\nsys.modules['torch'] = sys.modules['transformers'] = None\nsys.argv = ['guard_service.py', '--help']\n" \
               f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("--content-safety", done.stdout)

    def test_it_says_when_it_is_ready_and_answers_from_then_on(self):
        process = self.start("--port", "0", "--only", "content-safety", "--content-safety", self.serve(FakeServer("User Safety: safe\nResponse Safety: safe").handler()))
        line = process.stdout.readline()
        self.assertRegex(line, r"^guard ready on \d+: content-safety$")
        port = re.search(r"\d+", line).group()
        self.assertEqual(fetch(f"http://127.0.0.1:{port}/health")[1], {"ok": True, "layers": ["content-safety"]})
        self.assertFalse(fetch(f"http://127.0.0.1:{port}/check", {"stage": "output", "message": "a", "reply": "b"})[1]["blocked"])

    def test_it_does_not_start_when_the_content_safety_server_is_not_there(self):
        process = self.start("--port", "0", "--only", "content-safety", "--content-safety", "http://127.0.0.1:1")
        out, err = process.communicate(timeout=30)
        self.assertEqual((process.returncode, out), (1, ""))
        self.assertIn("guard not ready", err)

    def test_a_layer_in_use_needs_its_argument_and_a_layer_left_out_does_not(self):
        def parsed(*args):
            with contextlib.redirect_stderr(io.StringIO()):
                return guard_service.arguments(["--port", "0", *args])
        for args in ([], ["--prompt-guard", "d"], ["--content-safety", "u"], ["--only", "prompt-guard", "--content-safety", "u"],
                     ["--only", "content-safety", "--prompt-guard", "d"], ["--only", "both"]):
            with self.assertRaises(SystemExit, msg=args):
                parsed(*args)
        self.assertEqual(parsed("--prompt-guard", "d", "--content-safety", "u").threshold, 0.9)
        self.assertEqual(parsed("--only", "prompt-guard", "--prompt-guard", "d").only, "prompt-guard")
        self.assertEqual(parsed("--only", "content-safety", "--content-safety", "u").device, "cpu")


del Serving

if __name__ == "__main__":
    unittest.main()
