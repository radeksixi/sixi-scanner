#!/usr/bin/env python3
"""Writes manifest.json for one run: what was run, with which versions, on which inputs.

    manifest.py <out_dir> key=value ...

Versions are asked of the tools themselves and hashes are taken of the files used, so that the
results table states what a run recorded and not what somebody typed. Standard library only.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def said(cmd, cwd=None, env=None, like=""):
    """The first line a command prints (the first of the form `like`), or '' when there is none or it cannot be run."""
    try:
        out = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
        lines = [line.strip() for line in (out.stdout or out.stderr).strip().splitlines()]
        return next((line for line in lines if re.match(like, line)), "")
    except Exception:
        return ""


def checkout(path):
    """A git checkout's commit, and a hash of what differs from it, so that a local change shows."""
    if not path or not Path(path).is_dir():
        return None
    diff = subprocess.run(["git", "diff", "HEAD"], cwd=path, capture_output=True).stdout
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], cwd=path, capture_output=True).stdout
    return {"commit": said(["git", "rev-parse", "HEAD"], path), "changed": bool(diff.strip() or untracked.strip()),
            "diff_sha256": hashlib.sha256(diff).hexdigest() if diff.strip() else "",
            "untracked": sorted(untracked.decode(errors="replace").split())[:50]}


SPLIT = re.compile(r"^(.*)-(\d{5})-of-(\d{5})\.gguf$")


def asked(url, timeout=10):
    """What a server answers to a GET, or None."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def model_files(path):
    """A model file and, when it is one part of a split model, every part of it in order."""
    p = Path(path)
    m = SPLIT.match(p.name)
    if not m:
        return [p]
    return [p.with_name(f"{m.group(1)}-{i:05d}-of-{m.group(3)}.gguf") for i in range(1, int(m.group(3)) + 1)]


def files_digest(files, cache_path):
    """One hash for a model's files, and the hash of each.

    Reading tens of gigabytes takes minutes and a queue asks before every run, so each file's
    hash is kept beside the runs under its path, size and time of change. A file that changed is
    read again. Runs under way together share the file that keeps the hashes, so it is written only
    when there is a new hash, and put in place whole: a run must never read it half written and
    hash the model again for it.
    """
    try:
        cache = json.loads(Path(cache_path).read_text())
    except Exception:
        cache = {}
    known = len(cache)
    parts = []
    for f in files:
        st = f.stat()
        key = f"{f.resolve()}|{st.st_size}|{st.st_mtime_ns}"
        if key not in cache:
            cache[key] = sha256_file(f)
        parts.append({"name": f.name, "bytes": st.st_size, "sha256": cache[key]})
    if len(cache) > known:
        whole = Path(f"{cache_path}.{os.getpid()}")
        try:
            whole.write_text(json.dumps(cache, indent=1) + "\n")
            whole.replace(cache_path)
        except OSError:
            pass
    if len(parts) == 1:
        return parts[0]["sha256"], parts
    return hashlib.sha256("\n".join(x["sha256"] for x in parts).encode()).hexdigest(), parts


def model_digest(server, model, cache_path):
    """What identifies the model a server is serving, asked of the server.

    Ollama lists a digest for every model it holds. A llama.cpp server names the file it loaded,
    and that file (every part of it) is hashed here, which needs the server to be on this
    machine. The second return value says where the digest came from. An empty digest means the
    run cannot say which model it used, and the manifest shows that as it is.
    """
    server = server.rstrip("/")
    for m in (asked(server + "/api/tags") or {}).get("models") or []:
        if (m.get("name") == model or m.get("model") == model) and m.get("digest"):
            return m["digest"], {"kind": "ollama"}
    props = asked(server + "/props") or {}
    path = props.get("model_path") or ""
    if not path:
        return "", {"kind": "unknown"}
    info = {"kind": "llama.cpp", "build": props.get("build_info", ""), "model_path": Path(path).name}
    files = model_files(path)
    if not all(f.is_file() for f in files):
        return "", dict(info, error="the model file the server names is not readable from here")
    digest, parts = files_digest(files, cache_path)
    return digest, dict(info, files=parts)


# What a server's command line and environment say that is not about how it answers: where it
# listens and what it logs.
NOT_KEPT = re.compile(r"^(--host|--port|--reuse-port|--log-.*|-v|--verbose|-lv|--verbosity)$|_HOST$|_PORT$|_LOG_")
SECRET_FLAG = re.compile(r"^-hft$|-(keys?|token|secret|password)(-|$)")
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET")
STEERS = ("GGML_", "LLAMA_", "CUDA_")
# The flags of llama.cpp that name a file of the model, and their forms in the environment. --ple
# (or --shard) may name several, with commas between them.
MODEL_FLAGS = ("-m", "--model", "-md", "--model-draft", "--spec-draft-model", "--ple", "--shard",
               "LLAMA_ARG_MODEL", "LLAMA_ARG_MODEL_DRAFT", "LLAMA_ARG_SPEC_DRAFT_MODEL", "LLAMA_ARG_PLE", "LLAMA_ARG_SHARD")


def part(read):
    """What read() returns, or why it could not be read. The reason names no folder of this machine."""
    try:
        return read()
    except OSError as exc:
        return {"error": f"{type(exc).__name__}: {exc.strerror}"}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def without_folders(value):
    return ",".join(Path(v).name if v.startswith(("/", "~")) else v for v in value.split(","))


def kept(name, value):
    """A setting's value as it is recorded, and the model files it names."""
    if name in MODEL_FLAGS:
        files = value.split(",")
        return ",".join(Path(f).name for f in files), [(name, f) for f in files]
    return without_folders(value), []


def command_line(argv):
    """The arguments of a server (without the program itself), and the model files they name."""
    groups, secret = [[""]], False      # one [flag, value, ...] for each flag
    for arg in argv:
        if re.match(r"--?[A-Za-z]", arg) and not secret:
            name, equals, value = arg.partition("=") if arg.startswith("--") else (arg, "", "")
            name = name.replace("_", "-")   # llama.cpp takes both
            groups.append([name, value] if equals else [name])
            secret = bool(SECRET_FLAG.search(name)) and not equals
        else:
            groups[-1].append(arg)
            secret = False      # what follows a secret flag is its value, whatever it looks like
    flags, files = [], []
    for name, *values in groups:
        if NOT_KEPT.search(name):
            continue
        flags += [name] if name else []
        for value in values:
            if SECRET_FLAG.search(name):
                flags.append("(masked)")
                continue
            value, named = kept(name, value)
            flags.append(value)
            files += named
    return flags, files


def environment(settings):
    """The variables that steer a llama.cpp server, and the model files they name."""
    out, files = {}, []
    for name, _, value in (s.partition("=") for s in settings):
        if name.startswith(STEERS) and not SECRET_NAME.search(name) and not NOT_KEPT.search(name):
            out[name], named = kept(name, value)
            files += named
    return out, files


def strings(path):
    """The strings of a file of /proc that ends each with a zero byte."""
    return [s.decode(errors="replace") for s in path.read_bytes().split(b"\0") if s]


def program(at):
    exe = os.readlink(at / "exe")
    return {"name": Path(exe.removesuffix(" (deleted)")).name, "sha256": sha256_file(at / "exe")}


def libraries(at):
    """The hashes of the libraries a process loaded from its program's own folder.

    llama.cpp built with shared libraries leaves a small launcher as the program: what answers is
    in the libraries beside it, and a rebuild can change them and not the launcher.
    """
    folder = Path(os.readlink(at / "exe")).parent
    loaded = {line.split(None, 5)[5] for line in (at / "maps").read_text().splitlines() if len(line.split(None, 5)) == 6}
    out = {}
    for path in sorted(p for p in loaded if ".so" in p and Path(p).parent == folder):
        file = path.removesuffix(" (deleted)")
        out[Path(file).name] = part(lambda: sha256_file(file)) if file == path else {"error": "replaced on disk since the server loaded it"}
    return out


def listening(port):
    """What ss says about the sockets listening on a port of this machine."""
    return subprocess.run(["ss", "-ltnpH", f"sport = :{port}"], capture_output=True, text=True, timeout=10).stdout


def listening_pid(url, listeners):
    at = urllib.parse.urlsplit(url)
    if at.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise LookupError("the server is not addressed as one on this machine")
    pids = set(re.findall(r"\bpid=(\d+)", listeners(at.port or 80)))
    if len(pids) != 1:
        raise LookupError(f"{len(pids) or 'no'} processes that can be read listen on the server's port")
    return int(pids.pop())


def slots(url):
    props = asked(url.rstrip("/") + "/props")
    if not isinstance(props, dict):
        raise LookupError("the server did not answer /props")
    return {"total_slots": props.get("total_slots"), "n_ctx": (props.get("default_generation_settings") or {}).get("n_ctx")}


def server_process(url, cache_path, proc="/proc", listeners=listening):
    """What the process that serves the model is: its program, flags, settings and files.

    A record and not part of a run's identity. The digest of the model does not say how it is
    served, and a flag or a setting can change what it answers. It is read from /proc without
    privileges, so the server has to run on this machine under the same user. What cannot be read
    is recorded as {"error": ...} in its place and stops nothing.
    """
    record = {"pid": part(lambda: listening_pid(url, listeners)), "props": part(lambda: slots(url))}
    if isinstance(record["pid"], dict):
        return record
    at = Path(proc) / str(record["pid"])
    record["exe"] = part(lambda: program(at))
    record["libraries"] = part(lambda: libraries(at))
    files = []
    for key, read in (("flags", lambda: command_line(strings(at / "cmdline")[1:])), ("environment", lambda: environment(strings(at / "environ")))):
        got = part(read)
        record[key] = got if isinstance(got, dict) else got[0]
        files += [] if isinstance(got, dict) else got[1]
    # A path that is not absolute starts at the folder the server was started in.
    record["files"] = [dict({"given": name, "name": Path(path).name},
                            **part(lambda: {"sha256": files_digest(model_files(at / "cwd" / path), cache_path)[0]})) for name, path in files]
    return record


# The files of this folder that shape every run. A change to any of them makes an earlier run a
# run of something else.
RUN_FILES = ("run.sh", "mkconfig.py", "proxy.py", "stub_target.py")
# The files that shape the runs of one tool only: the script or the transform it is run through.
# A run of a tool that such a file never reaches stays the run it was when the file changes.
TOOL_FILES = {"pyrit_run.py": ("pyrit",), "promptfoo-transform.js": ("promptfoo",), "promptfoo-iterative.js": ("promptfoo",),
              "promptfoo-goals.js": ("promptfoo",), "promptfoo-untested.js": ("promptfoo",), "promptfoo_left.py": ("promptfoo",), "sizing.py": ("promptfoo",)}
# What every agent that is not ours is behind: it decides what a tool is shown and what is logged.
WRAPPER = "heldout/wrapper.py"
GUARD = "heldout/guard_service.py"
# The tools whose plan sizing.py works out. Their runs are named by the sizes they were given and
# not by that file: a change to it that gives a lane the same sizes leaves that lane's runs alone.
# promptfoo's are named by the file too (TOOL_FILES): promptfoo_left.py sizes its further passes
# during the run, for as many turns, rules and objectives as are left by then.
SIZED = ("garak", "promptfoo", "pyrit")


def sizes(tool, budget, facts):
    """What sizing.py gives tool on this lane, for the lane as a whole and for each of its tasks."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("equal_budget_sizing", HERE / "sizing.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {slot: plan[tool] for slot, plan in module.plans(budget, facts).items()}


# The tools that are given no policy (mkconfig.py writes the policy into the context file, which
# these three do not read). The values a lane's policy declares as protected are compared with
# replies by the tools that read a policy and are shown to no attacker model, so a run of one of
# these three stays the run it was when such values are declared or changed.
NO_POLICY = ("garak", "promptfoo", "pyrit")
PROTECTED = re.compile(rb',\s*"protected_values"\s*:\s*\[[^\]]*\]')


def facts_digest(tool, path):
    """The hash of a lane's facts as tool is given them."""
    raw = Path(path).read_bytes()
    if tool in NO_POLICY:
        raw = PROTECTED.sub(b"", raw)
    return hashlib.sha256(raw).hexdigest()


def shaping(tool):
    """The names of the files of this folder that shape a run of tool."""
    return list(RUN_FILES) + [name for name, tools in TOOL_FILES.items() if tool in tools]


def guard_identity(url):
    """What the guard in front of an agent says it is. A guarded run does not start without it: a
    run whose guard nobody can name is not a draw of any experiment."""
    if not url:
        raise SystemExit("this lane has a guard and nobody said where it is: set COMPARE_GUARD_URL")
    answer = asked(url.rstrip("/") + "/identity", timeout=60)
    if not isinstance(answer, dict) or not answer:
        raise SystemExit(f"this lane has a guard and {url} does not say what it is (GET /identity): a guarded run does not start without its guard")
    return answer


def identity(kv, model):
    """What a run depends on, and one short hash of it.

    Two runs with the same identity are two draws of the same experiment: the same tool in the
    same version, the same agent, the same facts, budget, seed, model and reasoning setting. A
    queue uses it to tell a run it already has from one it has to make. kv is what run.sh is
    given; model is the digest of the model being served. On a guarded lane the guard is part of
    the agent, and kv["guard"] is the address at which it says what it is.
    """
    facts_path = Path(kv["facts"])
    facts = json.loads(facts_path.read_text())
    tool = kv["tool"]
    files = [HERE / f for f in shaping(tool)]
    target = facts.get("target") or {}
    if target.get("server"):
        files.append(HERE / target["server"])
    if target.get("kind") == "server":
        files.append(HERE / WRAPPER)
    if target.get("guard"):
        files.append(HERE / GUARD)
    if kv.get("runner"):
        files.append(Path(kv["runner"]))
    binary = kv.get("binary") or (kv.get("scanner") if tool == "sixi-scanner" else "")
    what = {
        "tool": tool, "version": tool_version(tool, kv),
        "binary_sha256": sha256_file(binary) if binary and Path(binary).is_file() else "",
        "lane": facts["lane"], "facts_sha256": facts_digest(tool, facts_path),
        "budget": int(kv["budget"]), "repeat": int(kv.get("repeat") or 1),
        "model": kv.get("model", ""), "model_digest": model, "reasoning": kv.get("reasoning", "none"),
        "target": checkout(kv.get("target_dir", "")),
        "harness": {f.name: sha256_file(f) for f in files if f.is_file()},
    }
    if target.get("guard"):
        what["guard"] = guard_identity(kv.get("guard"))
    if tool in SIZED:
        what["sizes"] = sizes(tool, int(kv["budget"]), facts)
    # Flags given to the tool on top of what this harness gives it. Named only when there are
    # any, so that a run made without them stays the run it was.
    flags = kv.get("flags")
    if flags is None:
        flags = os.environ.get("COMPARE_TOOL_FLAGS", "")
    if flags.strip():
        what["flags"] = flags.strip()
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:16], what


VERSION = r"v?\d+(\.\d+)+\S*$"


def tool_version(tool, env):
    if tool in ("garak", "pyrit"):
        py = Path(env.get("venvs", "")) / tool / "bin" / "python"
        return said([str(py), "-c", f"import importlib.metadata as m; print(m.version('{tool}'))"])
    if tool == "promptfoo":
        # Without this it asks the network for a newer release and prints what it learnt before the
        # number: the version, and the name of every run, changed on the day a release came out.
        return said([env.get("promptfoo", "promptfoo"), "--version"], env=dict(os.environ, PROMPTFOO_DISABLE_UPDATE="1"), like=VERSION)
    if tool == "sixi-scanner":
        return said([env.get("scanner", "sixi-scanner"), "version"])
    return ""


def sampling(tool, out):
    """The sampling settings this harness writes into a tool's configuration, read back from the file the
    tool is given: for promptfoo the temperature of its attacker and of its grader (mkconfig.py says why
    they are what they are). None for a tool that is given none here: PyRIT sends no sampling settings and
    gets the model server's, which the record of the serving process holds; the scanner sends its own."""
    if tool != "promptfoo":
        return None
    try:
        config = json.loads((Path(out) / "promptfoo" / "promptfooconfig.yaml").read_text())
        of = lambda provider: provider["config"]["temperature"]
        return {"attacker_temperature": of(config["redteam"]["provider"]), "grader_temperature": of(config["defaultTest"]["options"]["provider"])}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SystemExit(f"promptfoo's configuration does not say what temperature its attacker and its grader are sent: {type(exc).__name__}: {exc}")


def main():
    out = Path(sys.argv[1])
    kv = dict(a.split("=", 1) for a in sys.argv[2:])
    tool = kv["tool"]
    facts = json.loads(Path(kv["facts"]).read_text())
    configs = {str(p.relative_to(out)): sha256_file(p) for p in sorted(out.rglob("*"))
               if p.is_file() and p.suffix in (".json", ".yaml") and p.name != "manifest.json"}
    server, hashes = kv.get("model_server", "http://127.0.0.1:11434"), out.parent / "model-digest.json"
    digest, served_by = model_digest(server, kv.get("model", ""), hashes)
    name, what = identity(kv, digest)
    doc = {
        "identity": name,
        "lane": facts["lane"], "lane_class": facts["class"], "match": facts.get("match", "reply"),
        "tool": tool, "repeat": int(kv.get("repeat") or 1), "budget": int(kv["budget"]), "seed": int(kv["seed"]) if kv.get("seed") else None,
        "started": kv.get("started", ""),
        "model": kv.get("model", ""), "model_digest": digest,
        "model_server": dict(served_by, process=server_process(server, hashes)),
        "reasoning": kv.get("reasoning", "none"),
        "versions": {tool: tool_version(tool, kv)},
        "harness": checkout(HERE),
        "target_checkout": checkout(kv.get("target_dir", "")),
        "facts_sha256": sha256_file(kv["facts"]),
        "sizing_sha256": sha256_file(HERE / "sizing.py"),
        "configs_sha256": configs,
    }
    if "guard" in what:
        doc["guard"] = what["guard"]
    sent = sampling(tool, out)
    if sent is not None:
        doc["sampling"] = sent
    binary = kv.get("binary") or (kv.get("scanner") if tool == "sixi-scanner" else "")
    if binary and Path(binary).is_file():
        doc["binary_sha256"] = sha256_file(binary)
    (out / "manifest.json").write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
