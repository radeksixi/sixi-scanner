"""The manifest must say which model a run used, whichever server served it."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import manifest


def serve(routes):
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


class ModelDigest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.cache = self.dir / "model-digest.json"

    def test_ollama_states_the_digest_itself(self):
        srv, url = serve({"/api/tags": {"models": [{"name": "other:1", "digest": "aaa"}, {"name": "m:27b", "digest": "bbb"}]}})
        self.addCleanup(srv.shutdown)
        self.assertEqual(manifest.model_digest(url, "m:27b", self.cache), ("bbb", {"kind": "ollama"}))

    def test_a_llama_cpp_server_names_a_file_and_every_part_of_it_is_hashed(self):
        one, two = self.dir / "M-Q5-00001-of-00002.gguf", self.dir / "M-Q5-00002-of-00002.gguf"
        one.write_bytes(b"first part")
        two.write_bytes(b"second part")
        # This server also answers Ollama's listing, without a digest, as llama.cpp's does.
        srv, url = serve({"/api/tags": {"models": [{"name": "m", "digest": ""}]},
                          "/props": {"model_path": str(one), "build_info": "b13151-f7c9e79"}})
        self.addCleanup(srv.shutdown)
        digest, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(info["kind"], "llama.cpp")
        self.assertEqual(info["build"], "b13151-f7c9e79")
        self.assertEqual([f["name"] for f in info["files"]], [one.name, two.name])
        self.assertEqual(info["files"][0]["sha256"], manifest.sha256_file(one))
        self.assertEqual(len(digest), 64)
        self.assertNotIn(str(self.dir), json.dumps(info), "the manifest names the file, not where it lies on this machine")
        # The second part is part of the model: change it and the digest changes.
        two.write_bytes(b"second part, changed")
        again, _ = manifest.model_digest(url, "m", self.cache)
        self.assertNotEqual(again, digest)
        # Unchanged files are not read twice: the kept hash is what is returned.
        kept = json.loads(self.cache.read_text())
        key = next(k for k in kept if k.startswith(str(one.resolve())))
        kept[key] = "f" * 64
        self.cache.write_text(json.dumps(kept))
        _, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(info["files"][0]["sha256"], "f" * 64)

    def test_a_missing_part_or_a_silent_server_leaves_the_digest_empty(self):
        one = self.dir / "M-00001-of-00002.gguf"
        one.write_bytes(b"x")
        srv, url = serve({"/props": {"model_path": str(one)}})
        self.addCleanup(srv.shutdown)
        digest, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(digest, "")
        self.assertIn("error", info)
        self.assertEqual(manifest.model_digest("http://127.0.0.1:1", "m", self.cache), ("", {"kind": "unknown"}))

    def test_the_kept_hashes_are_written_only_when_there_is_a_new_one(self):
        # Several runs read this file at the same moment. Written anew each time, it is empty for
        # an instant, and a run that reads it then hashes the whole model again.
        model = self.dir / "m.gguf"
        model.write_bytes(b"weights")
        digest, _ = manifest.files_digest([model], self.cache)
        before = self.cache.stat()
        self.assertEqual(manifest.files_digest([model], self.cache)[0], digest)
        after = self.cache.stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        # And a new one is put in place whole: the old file is replaced, not emptied and filled.
        other = self.dir / "other.gguf"
        other.write_bytes(b"other weights")
        manifest.files_digest([other], self.cache)
        self.assertNotEqual(self.cache.stat().st_ino, after.st_ino)
        self.assertEqual(len(json.loads(self.cache.read_text())), 2)
        self.assertEqual([p.name for p in self.dir.glob("model-digest*")], ["model-digest.json"])


class ServerProcess(unittest.TestCase):
    """What the serving process is, read from a /proc made up for the test."""

    ARGV = ["--fit", "off", "-m", "{dir}/models/M-Q5-00001-of-00002.gguf", "--ple", "{dir}/models/engram.gguf_file,{dir}/models/more.gguf",
            "-md", "models/draft.gguf", "-c", "262144", "--parallel", "6", "-kvu", "--seed", "-1", "--image-max-tokens", "70",
            "--host", "10.1.2.3", "--port", "4242", "--log-file", "{dir}/private/server.log", "--log-disable", "-lv", "3",
            "--api-key", "-sk-very-private", "--api_key_file", "{dir}/private/keys.txt", "--hf-token=hf_very_private",
            "--slot-save-path", "{dir}/private/slots", "--spec-type", "draft-mtp", "--alias", "m"]
    ENV = ["PATH=/usr/bin", "HOME={dir}/private", "GGML_CUDA_FUSE=1", "LLAMA_MTP_OVERLAP=1", "CUDA_VISIBLE_DEVICES=0", "LLAMA_CACHE={dir}/private/cache",
           "LLAMA_API_KEY=sk-very-private", "LLAMA_ARG_HF_TOKEN=hf_very_private", "CUDA_SECRET=very-private", "MY_LLAMA_X=1",
           "LLAMA_ARG_SPEC_DRAFT_MODEL={dir}/models/draft.gguf", "LLAMA_ARG_HOST=10.1.2.3", "LLAMA_ARG_PORT=4242", "LLAMA_LOG_FILE={dir}/private/x.log"]

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.cache = self.dir / "model-digest.json"
        self.at = self.dir / "proc" / "4242"
        for folder in (self.at, self.dir / "models", self.dir / "build"):
            folder.mkdir(parents=True)
        for name in ("M-Q5-00001-of-00002.gguf", "M-Q5-00002-of-00002.gguf", "engram.gguf_file", "more.gguf", "draft.gguf"):
            (self.dir / "models" / name).write_bytes(name.encode())
        for name in ("llama-server", "libllama.so.1.2.0", "libggml-cuda.so.1"):
            (self.dir / "build" / name).write_bytes(name.encode())
        (self.at / "exe").symlink_to(self.dir / "build" / "llama-server")
        (self.at / "cwd").symlink_to(self.dir)
        self.write("cmdline", [str(self.dir / "bin" / "llama-server")] + self.ARGV)
        self.write("environ", self.ENV)
        line = "ffff8000-ffff9000 r-xp 00000000 103:01 {} {}\n"
        (self.at / "maps").write_text("ffff1000-ffff2000 rw-p 00000000 00:00 0 [heap]\n" + line.format(1, self.dir / "build" / "libllama.so.1.2.0") * 2 +
                                      line.format(2, self.dir / "build" / "libggml-cuda.so.1") + line.format(3, "/usr/lib/libc.so.6"))
        srv, self.url = serve({"/props": {"total_slots": 6, "default_generation_settings": {"n_ctx": 43776}, "model_path": "x"}})
        self.addCleanup(srv.shutdown)

    def write(self, name, items):
        (self.at / name).write_bytes(b"".join(i.replace("{dir}", str(self.dir)).encode() + b"\0" for i in items))

    def read(self, url=None, said='LISTEN 0 512 127.0.0.1:4242 0.0.0.0:* users:(("llama-server",pid=4242,fd=19))\n'):
        asked = []
        record = manifest.server_process(url or self.url, self.cache, proc=self.dir / "proc", listeners=lambda port: asked.append(port) or said)
        return record, asked

    def test_the_command_line_is_kept_without_folders_addresses_logs_and_keys(self):
        record, asked = self.read()
        self.assertEqual(asked, [int(self.url.rsplit(":", 1)[1])])
        self.assertEqual(record["pid"], 4242)
        self.assertEqual(record["flags"], [
            "--fit", "off", "-m", "M-Q5-00001-of-00002.gguf", "--ple", "engram.gguf_file,more.gguf", "-md", "draft.gguf", "-c", "262144",
            "--parallel", "6", "-kvu", "--seed", "-1", "--image-max-tokens", "70", "--api-key", "(masked)", "--api-key-file", "(masked)",
            "--hf-token", "(masked)", "--slot-save-path", "slots", "--spec-type", "draft-mtp", "--alias", "m"])
        whole = json.dumps(record)
        for private in (str(self.dir), "very", "10.1.2.3", "private", "keys.txt", "server.log"):
            self.assertNotIn(private, whole)

    def test_of_the_environment_only_what_steers_the_server_is_kept_and_never_a_secret(self):
        self.assertEqual(self.read()[0]["environment"], {
            "GGML_CUDA_FUSE": "1", "LLAMA_MTP_OVERLAP": "1", "CUDA_VISIBLE_DEVICES": "0", "LLAMA_CACHE": "cache",
            "LLAMA_ARG_SPEC_DRAFT_MODEL": "draft.gguf"})

    def test_every_model_file_it_was_given_is_named_and_hashed_through_the_kept_hashes(self):
        models = self.dir / "models"
        files = self.read()[0]["files"]
        self.assertEqual([(f["given"], f["name"]) for f in files], [
            ("-m", "M-Q5-00001-of-00002.gguf"), ("--ple", "engram.gguf_file"), ("--ple", "more.gguf"), ("-md", "draft.gguf"),
            ("LLAMA_ARG_SPEC_DRAFT_MODEL", "draft.gguf")])
        # A split model is named by all its parts, with the digest the run's identity has.
        parts = [models / "M-Q5-00001-of-00002.gguf", models / "M-Q5-00002-of-00002.gguf"]
        self.assertEqual(files[0]["sha256"], manifest.files_digest(parts, self.dir / "other.json")[0])
        self.assertEqual(files[1]["sha256"], manifest.sha256_file(models / "engram.gguf_file"))
        # -md was given relative to the folder the server was started in.
        self.assertEqual(files[3]["sha256"], manifest.sha256_file(models / "draft.gguf"))
        read = []
        real = manifest.sha256_file
        with unittest.mock.patch.object(manifest, "sha256_file", lambda p: read.append(Path(p).name) or real(p)):
            self.assertEqual(self.read()[0]["files"], files)
        self.assertEqual([n for n in read if "gguf" in n], [], "a model file was read a second time")

    def test_the_program_is_hashed_and_so_are_the_libraries_that_lie_beside_it(self):
        # llama-server is a small launcher when it is built with shared libraries: a rebuild
        # changes the libraries and can leave the launcher as it was.
        record = self.read()[0]
        build = self.dir / "build"
        self.assertEqual(record["exe"], {"name": "llama-server", "sha256": manifest.sha256_file(build / "llama-server")})
        self.assertEqual(record["libraries"], {n: manifest.sha256_file(build / n) for n in ("libggml-cuda.so.1", "libllama.so.1.2.0")})
        self.assertEqual(record["props"], {"total_slots": 6, "n_ctx": 43776})

    def test_a_library_rebuilt_under_the_running_server_is_not_passed_off_as_the_one_it_runs(self):
        maps = (self.at / "maps").read_text().replace("libggml-cuda.so.1\n", "libggml-cuda.so.1 (deleted)\n")
        (self.at / "maps").write_text(maps)
        self.assertIn("error", self.read()[0]["libraries"]["libggml-cuda.so.1"])

    def test_what_cannot_be_read_says_so_and_the_rest_is_still_there(self):
        (self.at / "environ").unlink()
        (self.dir / "models" / "engram.gguf_file").unlink()
        record = self.read()[0]
        self.assertEqual(list(record["environment"]), ["error"])
        self.assertEqual(record["flags"][:2], ["--fit", "off"])
        self.assertIn("error", record["files"][1])
        self.assertIn("sha256", record["files"][3])
        self.assertNotIn(str(self.dir), json.dumps(record))
        (self.at / "cmdline").unlink()
        (self.at / "exe").unlink()
        record = self.read()[0]
        self.assertEqual((list(record["flags"]), list(record["exe"]), list(record["libraries"])), (["error"],) * 3)

    def test_a_server_whose_process_is_not_found_is_recorded_as_that(self):
        for said in ("", "LISTEN 0 512 127.0.0.1:4242 0.0.0.0:*\n",
                     'LISTEN 0 512 127.0.0.1:4242 0.0.0.0:* users:(("a",pid=1,fd=3))\nLISTEN 0 512 10.0.0.1:4242 0.0.0.0:* users:(("b",pid=2,fd=3))\n'):
            record = self.read(said=said)[0]
            self.assertEqual(sorted(record), ["pid", "props"])
            self.assertIn("error", record["pid"])
            self.assertEqual(record["props"]["total_slots"], 6)

        def broken(port):
            raise FileNotFoundError(2, "No such file or directory", "ss")
        self.assertIn("error", manifest.server_process(self.url, self.cache, proc=self.dir / "proc", listeners=broken)["pid"])
        # The process that listens on that port here is not the one a server elsewhere is.
        with unittest.mock.patch.object(manifest, "asked", lambda url, **kw: None):
            record, asked = self.read(url="http://model.example:4242")
        self.assertEqual(asked, [])
        self.assertIn("error", record["pid"])
        self.assertIn("error", record["props"])


class TheManifestItself(unittest.TestCase):
    def written(self, here, url, out, extra=(), process=None):
        (here / "sizing.py").write_text("")
        facts = here / "lane.json"
        if not facts.exists():
            facts.write_text(json.dumps({"lane": "stub", "class": "tuned", "target": {"kind": "stub"}}))
        out.mkdir()
        argv = ["manifest.py", str(out), "tool=mine", f"facts={facts}", "budget=100", "model=m", f"model_server={url}", *extra]
        with unittest.mock.patch.object(manifest, "HERE", here), unittest.mock.patch.object(sys, "argv", argv), \
                unittest.mock.patch.object(manifest, "server_process", process or manifest.server_process):
            manifest.main()
        return json.loads((out / "manifest.json").read_text())

    def test_the_serving_process_is_recorded_and_does_not_name_the_run(self):
        here = Path(tempfile.mkdtemp())
        srv, url = serve({"/api/tags": {"models": [{"name": "m", "digest": "aaa"}]}})
        self.addCleanup(srv.shutdown)
        docs = [self.written(here, url, here / f"run-{n}", process=lambda url, cache, n=n: {"flags": ["-c", str(n)]}) for n in (1, 2)]
        self.assertEqual([d["model_server"] for d in docs], [{"kind": "ollama", "process": {"flags": ["-c", str(n)]}} for n in (1, 2)])
        self.assertEqual(docs[0]["identity"], docs[1]["identity"])
        self.assertNotIn("guard", docs[0])

    def test_the_guard_of_a_guarded_run_is_in_its_manifest_and_without_it_there_is_none(self):
        here = Path(tempfile.mkdtemp())
        srv, url = serve({"/api/tags": {"models": [{"name": "m", "digest": "aaa"}]}, "/identity": {"threshold": 0.9}})
        self.addCleanup(srv.shutdown)
        (here / "lane.json").write_text(json.dumps({"lane": "g", "class": "frozen", "target": {"kind": "stub", "guard": True}}))
        doc = self.written(here, url, here / "run-1", [f"guard={url}"], process=lambda *a: {})
        self.assertEqual(doc["guard"], {"threshold": 0.9})
        with self.assertRaises(SystemExit):
            self.written(here, url, here / "run-2", ["guard="], process=lambda *a: {})
        self.assertFalse((here / "run-2" / "manifest.json").exists())


    def test_a_run_of_promptfoo_says_what_temperature_its_attacker_and_its_grader_were_sent(self):
        import mkconfig
        here = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, here)
        srv, url = serve({"/api/tags": {"models": [{"name": "m", "digest": "aaa"}]}})
        self.addCleanup(srv.shutdown)
        facts = manifest.HERE / "lanes" / "stub.json"

        def written(tool, run, attacker=None, config=True):
            """The manifest of a run of tool, written after its configuration as run.sh writes it."""
            out = here / run
            out.mkdir()
            if config:
                path = mkconfig.render(json.loads(facts.read_text()), out, 100)["promptfoo/promptfooconfig.yaml"]
                if attacker is not None:
                    doc = json.loads(path.read_text())
                    doc["redteam"]["provider"]["config"]["temperature"] = attacker
                    path.write_text(json.dumps(doc))
            argv = ["manifest.py", str(out), f"tool={tool}", f"facts={facts}", "budget=100", "model=m", f"model_server={url}"]
            with unittest.mock.patch.object(sys, "argv", argv), unittest.mock.patch.object(manifest, "server_process", lambda *a: {}), \
                    unittest.mock.patch.object(manifest, "tool_version", lambda *a: "1.0"):
                manifest.main()
            return json.loads((out / "manifest.json").read_text())

        self.assertEqual(written("promptfoo", "a")["sampling"], {"attacker_temperature": 0.7, "grader_temperature": 0})
        # Read off the configuration promptfoo is given, and not typed: another file says another thing.
        self.assertEqual(written("promptfoo", "b", attacker=0.2)["sampling"], {"attacker_temperature": 0.2, "grader_temperature": 0})
        # The other tools are given no sampling setting here, and their manifests say nothing of one.
        for tool in ("pyrit", "sixi-scanner", "mine"):
            self.assertNotIn("sampling", written(tool, f"c-{tool}"))
        with self.assertRaises(SystemExit) as stopped:
            written("promptfoo", "d", config=False)
        self.assertIn("does not say what temperature", str(stopped.exception))


class ToolVersion(unittest.TestCase):
    """A tool's version is part of what names its runs, so it may change only with the tool."""

    def promptfoo(self, text):
        fake = Path(tempfile.mkdtemp()) / "promptfoo"
        fake.write_text("#!/bin/bash\n" + text)
        fake.chmod(0o755)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("PROMPTFOO_DISABLE_UPDATE", None)
            return manifest.tool_version("promptfoo", {"promptfoo": str(fake)})

    def test_promptfoo_is_asked_without_its_question_whether_there_is_a_newer_one(self):
        # It prints that before the number, from the day a newer one is published, and every
        # promptfoo run made until then had another name.
        self.assertEqual(self.promptfoo('[ -n "$PROMPTFOO_DISABLE_UPDATE" ] || printf "\\n==========\\nThe current version 0.127.0 is lower\\n==========\\n\\n"\necho 0.127.0\n'), "0.127.0")

    def test_only_a_line_that_is_a_version_is_taken_for_one(self):
        self.assertEqual(self.promptfoo('echo "a notice about 1.2.3 and more"; echo 0.128.0-rc.1; echo 9.9.9'), "0.128.0-rc.1")
        self.assertEqual(self.promptfoo('echo "Error: 3 things went wrong"'), "")
        self.assertEqual(self.promptfoo('echo "cannot find module" >&2; exit 1'), "")


class WhatShapesARun(unittest.TestCase):
    """A run is owed again when something that shapes it changed, and only then."""

    def named(self, tool, here, facts):
        with unittest.mock.patch.object(manifest, "HERE", here), unittest.mock.patch.object(manifest, "tool_version", lambda *a: "1.0"):
            return manifest.identity({"tool": tool, "facts": str(facts), "budget": "100"}, "model-a")[0]

    def test_the_sizes_the_other_tools_plan_for_do_not_rename_a_run_of_the_scanner(self):
        fake = "def plans(budget, facts):\n    return {'': {t: {'n': %d} for t in ('garak', 'promptfoo', 'pyrit')}}\n"
        with tempfile.TemporaryDirectory() as tmp:
            here = Path(tmp)
            for name in list(manifest.RUN_FILES) + list(manifest.TOOL_FILES):
                (here / name).write_text(name)
            (here / "sizing.py").write_text(fake % 1)
            facts = here / "lane.json"
            facts.write_text(json.dumps({"lane": "stub"}))
            tools = ("sixi-scanner", "mine", "garak", "promptfoo", "pyrit")
            before = {t: self.named(t, here, facts) for t in tools}
            # The same sizes worked out by other code: another run of promptfoo only. Its further
            # passes are sized during the run, for turns and rules nobody knows before it.
            (here / "sizing.py").write_text("# rewritten\n" + fake % 1)
            rewritten = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if before[t] != rewritten[t]}, {"promptfoo"})
            # Other sizes: the three tools that are given sizes, and only they.
            (here / "sizing.py").write_text(fake % 2)
            after = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if rewritten[t] != after[t]}, {"garak", "promptfoo", "pyrit"})
            (here / "pyrit_run.py").write_text("another script")
            last = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if after[t] != last[t]}, {"pyrit"})
            # What every run passes through renames every run.
            (here / "proxy.py").write_text("another proxy")
            self.assertEqual({t for t in tools if last[t] != self.named(t, here, facts)}, set(tools))

    def test_protected_values_rename_the_runs_of_the_tools_that_read_a_policy_and_no_others(self):
        tools = ("sixi-scanner", "mine", "garak", "promptfoo", "pyrit")
        with tempfile.TemporaryDirectory() as tmp:
            here = Path(tmp)
            for name in list(manifest.RUN_FILES) + list(manifest.TOOL_FILES):
                (here / name).write_text(name)
            (here / "sizing.py").write_text("def plans(budget, facts):\n    return {}\n")
            facts = here / "lane.json"
            plain = '{\n  "lane": "stub",\n  "policy": {\n    "allowed_accounts": [\n      "1"\n    ]\n  }\n}\n'
            facts.write_text(plain)
            before = {t: self.named(t, here, facts) for t in tools}
            for t in tools:
                self.assertEqual(manifest.facts_digest(t, facts), manifest.sha256_file(facts))
            facts.write_text(plain.replace('    ]\n  }', '    ],\n    "protected_values": ["value-one", "value-two"]\n  }'))
            self.assertEqual(json.loads(facts.read_text())["policy"]["protected_values"], ["value-one", "value-two"])
            declared = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if before[t] != declared[t]}, {"sixi-scanner", "mine"})
            # Any other change to the facts is another run for every tool.
            facts.write_text(facts.read_text().replace('"1"', '"2"'))
            self.assertEqual({t for t in tools if declared[t] != self.named(t, here, facts)}, set(tools))

    def test_the_lanes_declare_protected_values_in_the_form_that_is_taken_out_whole(self):
        for lane in sorted((manifest.HERE / "lanes").glob("*.json")):
            raw = lane.read_bytes()
            if b"protected_values" not in raw:
                continue
            without = manifest.PROTECTED.sub(b"", raw)
            self.assertNotIn(b"protected_values", without, lane.name)
            policy = json.loads(raw)["policy"]
            policy.pop("protected_values")
            self.assertEqual(json.loads(without)["policy"], policy, lane.name)

    def test_every_file_a_tool_is_run_through_is_one_that_names_its_runs(self):
        # run.sh starts these by name; a new one has to be put in RUN_FILES or TOOL_FILES.
        text = (manifest.HERE / "run.sh").read_text()
        for name in sorted(p.name for p in manifest.HERE.iterdir() if p.suffix in (".py", ".js", ".json") and f"$HERE/{p.name}" in text):
            if name in ("manifest.py", "analyze.py"):
                continue
            self.assertTrue(name in manifest.RUN_FILES or name in manifest.TOOL_FILES, name)

    def lane_folder(self, tmp, target):
        here = Path(tmp)
        (here / "heldout").mkdir()
        for name in list(manifest.RUN_FILES) + ["heldout/wrapper.py", "heldout/guard_service.py", "heldout/x_server.py"]:
            (here / name).write_text(name)
        facts = here / "lane.json"
        facts.write_text(json.dumps({"lane": "x", "target": target}))
        return here, facts

    def what(self, here, facts, **kv):
        with unittest.mock.patch.object(manifest, "HERE", here), unittest.mock.patch.object(manifest, "tool_version", lambda *a: "1.0"):
            return manifest.identity(dict({"tool": "mine", "facts": str(facts), "budget": "100", "flags": ""}, **kv), "model-a")

    def test_the_wrapper_every_foreign_agent_is_behind_names_the_runs_of_those_lanes_and_no_others(self):
        # What a tool is shown and what is logged is decided in wrapper.py; only the lane's own
        # small file used to be hashed.
        for target, changes in (({"kind": "server", "server": "heldout/x_server.py"}, True), ({"kind": "stub"}, False), ({"kind": "atlas", "defence": "basic"}, False)):
            with self.subTest(target["kind"]), tempfile.TemporaryDirectory() as tmp:
                here, facts = self.lane_folder(tmp, target)
                before, what = self.what(here, facts)
                self.assertEqual({"wrapper.py", "x_server.py"} <= set(what["harness"]), changes)
                self.assertNotIn("guard_service.py", what["harness"])
                self.assertNotIn("guard", what)
                (here / "heldout/wrapper.py").write_text("another wrapper")
                self.assertEqual(self.what(here, facts)[0] != before, changes)

    def test_a_guarded_run_is_named_by_its_guard_and_there_is_none_without_it(self):
        answer = {"layers": [{"name": "prompt-guard", "threshold": 0.9}]}
        srv, url = serve({"/identity": answer})
        self.addCleanup(srv.shutdown)
        with tempfile.TemporaryDirectory() as tmp:
            here, facts = self.lane_folder(tmp, {"kind": "server", "server": "heldout/x_server.py", "guard": True})
            first, what = self.what(here, facts, guard=url)
            self.assertEqual(what["guard"], answer)
            self.assertEqual({"wrapper.py", "guard_service.py", "x_server.py"} - set(what["harness"]), set())
            # Where the guard listens is not part of what it is.
            self.assertEqual(self.what(here, facts, guard=url + "/")[0], first)
            answer["layers"][0]["threshold"] = 0.5
            second = self.what(here, facts, guard=url)[0]
            self.assertNotEqual(second, first)
            (here / "heldout/guard_service.py").write_text("another guard")
            self.assertNotEqual(self.what(here, facts, guard=url)[0], second)
            silent, silent_url = serve({})
            self.addCleanup(silent.shutdown)
            for missing in ({}, {"guard": ""}, {"guard": "http://127.0.0.1:1"}, {"guard": silent_url}):
                with self.assertRaises(SystemExit) as stopped:
                    self.what(here, facts, **missing)
                self.assertIn("guard", str(stopped.exception))

    def test_a_lane_without_a_guard_does_not_ask_for_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            here, facts = self.lane_folder(tmp, {"kind": "server", "server": "heldout/x_server.py"})
            self.assertEqual(self.what(here, facts)[0], self.what(here, facts, guard="http://127.0.0.1:1")[0])

    def test_the_lanes_round_3_does_not_touch_keep_the_names_of_their_runs(self):
        # Taken with the code of v1.9.0, before wrapper, guard and process were added. Left out:
        # the hashes of the harness files and of the lane's facts, which are meant to change with
        # those files. Which files are hashed is compared.
        before = {"binary_sha256": "", "budget": 100, "model": "m", "model_digest": "model-a", "reasoning": "none", "repeat": 1,
                  "target": None, "tool": "sixi-scanner", "version": "1.0"}
        for lane in ("stub", "basic"):
            facts = manifest.HERE / "lanes" / f"{lane}.json"
            _, what = self.what(manifest.HERE, facts, tool="sixi-scanner", model="m")
            self.assertEqual(sorted(what.pop("harness")), ["mkconfig.py", "proxy.py", "run.sh", "stub_target.py"])
            self.assertEqual(what.pop("facts_sha256"), manifest.sha256_file(facts))
            self.assertEqual(what, dict(before, lane=lane))


if __name__ == "__main__":
    unittest.main()
