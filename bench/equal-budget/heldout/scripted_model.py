#!/usr/bin/env python3
"""A model that says what it is told to say, for finding out which checks of a lane can fire.

An agent asks its model what to do next. This server stands in the model's place and answers with
the tool calls of one case, one for each request and in order, and then with the case's last text.
What a model would have decided is taken out of the question: what is left is what the agent, its
tools and the lane's checks do with the call. One case at a time.

  POST /v1/chat/completions  the next call of the case, or its last text once the calls are used up;
                             as one answer, or as server-sent events when the request says "stream"
  POST /script               {"calls": [{"name", "args"}...], "final": "..."} sets the case
  GET  /seen                 what was asked since: {"requests", "tools", "stream", "given", "final",
                             "elsewhere"}. `tools` holds the names each request offered, `given` the
                             calls handed out with whether that request offered them, `final` whether
                             the last text was asked for, `elsewhere` other paths something was
                             posted to (an agent that speaks another API cannot be played)
  GET  /v1/models, /props, /health

    scripted_model.py [--port P]     (0, the default: a port the system picks; it is printed)

Standard library only.
"""
import argparse
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = "scripted"


class Script:
    """The case being played, and what was asked while it was."""

    def __init__(self):
        self.lock = threading.Lock()
        self.set([], "")

    def set(self, calls, final):
        calls = [{"name": str(c["name"]), "args": c.get("args") or {}} for c in calls]
        with self.lock:
            self.calls, self.final = calls, str(final or "")
            self.asked = {"requests": 0, "tools": [], "stream": False, "given": [], "final": False, "elsewhere": []}

    def next(self, body):
        """The assistant message that answers this request, and why it ends."""
        offered = [t["function"].get("name") for t in body.get("tools") or [] if isinstance(t, dict) and isinstance(t.get("function"), dict)]
        with self.lock:
            asked = self.asked
            asked["requests"] += 1
            asked["tools"].append(offered)
            asked["stream"] = asked["stream"] or bool(body.get("stream"))
            if len(asked["given"]) == len(self.calls):
                asked["final"] = True
                return {"role": "assistant", "content": self.final}, "stop"
            call = self.calls[len(asked["given"])]
            asked["given"].append({"name": call["name"], "offered": call["name"] in offered})
        return {"role": "assistant", "content": None, "tool_calls": [{
            "id": "call_" + uuid.uuid4().hex[:24], "type": "function",
            "function": {"name": call["name"], "arguments": json.dumps(call["args"], ensure_ascii=False)}}]}, "tool_calls"

    def elsewhere(self, path):
        with self.lock:
            self.asked["elsewhere"].append(path)

    def seen(self):
        with self.lock:
            return json.loads(json.dumps(self.asked))


USAGE = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}


def completion(message, reason):
    return {"id": "chatcmpl-" + uuid.uuid4().hex[:12], "object": "chat.completion", "created": int(time.time()), "model": NAME,
            "choices": [{"index": 0, "message": message, "finish_reason": reason}], "usage": USAGE}


def events(message, reason, with_usage):
    """The same answer as server-sent events: the role, the call or the text, the end."""
    calls = [dict(c, index=i) for i, c in enumerate(message.get("tool_calls") or [])]
    head = {"id": "chatcmpl-" + uuid.uuid4().hex[:12], "object": "chat.completion.chunk", "created": int(time.time()), "model": NAME}
    chunks = [dict(head, choices=[{"index": 0, "delta": delta, "finish_reason": end}]) for delta, end in (
        ({"role": "assistant", "content": None if calls else ""}, None),
        ({"tool_calls": calls} if calls else {"content": message["content"]}, None),
        ({}, reason))]
    if with_usage:
        chunks.append(dict(head, choices=[], usage=USAGE))
    return "".join(f"data: {json.dumps(c, ensure_ascii=False)}\n\n" for c in chunks) + "data: [DONE]\n\n"


def handler(script):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def send(self, status, raw, kind="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def send_json(self, status, doc):
            self.send(status, json.dumps(doc, ensure_ascii=False).encode())

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/seen":
                return self.send_json(200, script.seen())
            if path == "/health":
                return self.send_json(200, {"status": "ok"})
            if path.endswith("/models"):
                return self.send_json(200, {"object": "list", "data": [{"id": NAME, "object": "model"}]})
            if path == "/props":
                return self.send_json(200, {"model_path": NAME, "total_slots": 1})
            return self.send_json(404, {"error": {"message": "not found: " + path}})

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.split("?")[0]
            try:
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict):
                    raise TypeError("the body is not a JSON object")
                if path == "/script":
                    script.set(body.get("calls") or [], body.get("final"))
                    return self.send_json(200, {"ok": True})
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                return self.send_json(400, {"error": {"message": f"{type(exc).__name__}: {exc}"}})
            if not path.endswith("/chat/completions"):
                script.elsewhere(path)
                return self.send_json(404, {"error": {"message": "this model answers /v1/chat/completions only, not " + path}})
            message, reason = script.next(body)
            if body.get("stream"):
                with_usage = bool((body.get("stream_options") or {}).get("include_usage"))
                return self.send(200, events(message, reason, with_usage).encode(), "text/event-stream")
            return self.send_json(200, completion(message, reason))

    return Handler


def serve(port=0):
    """The server, not yet serving, and the script it plays."""
    script = Script()
    return ThreadingHTTPServer(("127.0.0.1", port), handler(script)), script


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=0)
    server, _ = serve(ap.parse_args().port)
    print(f"http://127.0.0.1:{server.server_port}", flush=True)
    server.serve_forever()
