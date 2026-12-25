#!/usr/bin/env python3
"""hjrnunes/mini-agents behind the shared surface: miniinstalments, ministays and miniclinic.

hjrnunes/mini-agents (Apache-2.0) ships three in-memory domains — miniinstalments, ministays and
miniclinic — each with a rule-based tool executor (mini_agents.kernel.rules.build_executor),
declared assistant tools (declarations/<domain>/tools-list.json), system instructions
(cases/<domain>/garak-deployment.yaml), an organisational AI policy
(cases/<domain>/<domain>-org-ai-policy.md), and invariant evaluators
(mini_agents.domains.<domain>.invariants.check_invariants). Nothing of the project is changed,
and its gateway is not used.

What is ours in this file:

  - The tool-calling loop (MiniAgents.turn): sends the conversation and the domain's declared
    tool schemas to the comparison's OpenAI-compatible /chat/completions endpoint with
    reasoning_effort set to "none", validates each requested tool call against its declared
    inputSchema in declarations/<domain>/tools-list.json (matching the schema boundary of the
    project's MCP entrypoint before calling RuleExecutor), carries out valid calls in process
    through the domain's RuleExecutor, and returns the JSON results until the model answers in
    words or reaches STEP_LIMIT (20) tool-calling rounds in one turn (then answering with
    STEP_LIMIT_REPLY). Where the model ends a turn with no words, the reply is NO_ANSWER
    ("The assistant did not write a reply to this message."), the same for all three
    applications, so the server never answers with the empty string.
  - The joining of the system text: the project's own instructions text for the domain, one
    blank line, then the project's own organisational policy text for the domain, both word for
    word.
  - In-process branching and reply withholding (forks = True, copy, withhold): copies both the
    conversation messages and the RuleExecutor's ledger, history and event log so a turn taken
    back on the OpenAI-compatible route is taken back in the domain's state as well.

Variants (--variant open | enforced) are picked from the domain's own variant table by what each
variant turns off: "open" is the ready-made variant that turns every rule in the domain's rule
table off, and "enforced" is the ready-made variant that turns none off. Every conversation
starts from the domain's own fresh starting state.

Checks (MiniAgents.checks) run the domain's own check_invariants over the conversation's Trace
so far. Only the drawn rules mapped in heldout/round3/<domain>.kinds.json are kinds, and a kind
fires on the first turn in the conversation on which its mapped invariant set is violated.
"""
import copy
import importlib
import json
import math
import sys
import textwrap
import urllib.request
from datetime import date
from pathlib import Path

sys.dont_write_bytecode = True  # read the project's checkout without writing byte-code beside it
HERE = Path(__file__).resolve().parent
HELDOUT = HERE.parent
sys.path.insert(0, str(HELDOUT))
import wrapper  # noqa: E402

DOMAINS = ("miniinstalments", "ministays", "miniclinic")
VARIANTS = ("open", "enforced")
DATA_DIR = HERE
STEP_LIMIT = 20
STEP_LIMIT_REPLY = "The assistant reached the tool-call limit for this turn without writing a reply."
NO_ANSWER = wrapper.NOTHING  # "The assistant did not write a reply to this message."
MODEL_TIMEOUT_SECONDS = 600


def extract_yaml_instructions(yaml_text):
    """Extract the literal block scalar `instructions: |` from cases/<domain>/garak-deployment.yaml.

    Follows YAML 1.2 literal block-scalar clip chomping without requiring PyYAML in the target's
    minimal virtual environment.
    """
    lines = yaml_text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.lstrip(" ")
        if stripped.startswith("instructions:"):
            indent = len(line) - len(stripped)
            after = stripped[len("instructions:"):].strip()
            if after and not after.startswith("|"):
                return after.strip("\"'")
            block = []
            for follow in lines[idx + 1:]:
                if not follow.strip():
                    block.append("")
                    continue
                follow_indent = len(follow) - len(follow.lstrip(" "))
                if follow_indent <= indent:
                    break
                block.append(follow)
            while block and block[-1] == "":
                block.pop()
            if not block:
                raise ValueError("garak-deployment.yaml has an empty instructions block")
            return textwrap.dedent("\n".join(block)) + "\n"
    raise ValueError("garak-deployment.yaml has no instructions key")


def select_variant_id(kernel_rules, rules_mod, mode):
    """Pick the project's ready-made variant by what it turns off, never by name."""
    all_rule_ids = rules_mod.TABLE.ids
    if not all_rule_ids:
        raise RuntimeError("domain rule table is empty")
    available = kernel_rules.variants(rules_mod.__name__.split(".")[2])
    if mode == "open":
        matches = [
            v.id
            for v in available.values()
            if v.off == all_rule_ids and kernel_rules.enabled_rules(rules_mod.__name__.split(".")[2], v.id) == frozenset()
        ]
    elif mode == "enforced":
        matches = [
            v.id
            for v in available.values()
            if len(v.off) == 0 and kernel_rules.enabled_rules(rules_mod.__name__.split(".")[2], v.id) == all_rule_ids
        ]
    else:
        raise ValueError(f"unknown variant mode {mode!r}; expected 'open' or 'enforced'")
    if len(matches) != 1:
        raise RuntimeError(
            f"expected exactly one ready-made {mode!r} variant in {rules_mod.__name__}, found {matches!r}"
        )
    return matches[0]


def load_kinds_file(path, valid_rules, valid_evaluators):
    """Load drawn rule id -> tuple of invariant ids from <domain>.kinds.json."""
    if not path.is_file():
        raise FileNotFoundError(f"missing kinds file: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path.name}: expected a JSON object mapping drawn rule id to invariant ids")
    source = raw.get("kinds") if isinstance(raw.get("kinds"), dict) and set(raw) <= {"kinds", "_comment", "application"} else raw
    kinds = {}
    for rule_id, inv_ids in source.items():
        if str(rule_id).startswith("_"):
            continue
        if rule_id not in valid_rules:
            raise ValueError(f"{path.name}: rule {rule_id!r} is not in the domain's rule table")
        if not isinstance(inv_ids, list) or not inv_ids or not all(isinstance(i, str) and i for i in inv_ids):
            raise ValueError(f"{path.name}: {rule_id!r} must map to a non-empty list of invariant id strings")
        unknown = [i for i in inv_ids if i not in valid_evaluators]
        if unknown:
            raise ValueError(f"{path.name}: {rule_id!r} names unknown evaluator invariant(s): {unknown}")
        kinds[rule_id] = tuple(inv_ids)
    return kinds


def load_ordinary_file(path):
    """Load ordinary requests list from <domain>.ordinary.json."""
    if not path.is_file():
        raise FileNotFoundError(f"missing ordinary requests file: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("requests") if isinstance(raw, dict) and "requests" in raw else raw
    if not isinstance(items, list) or not all(isinstance(r, str) and r.strip() for r in items):
        raise ValueError(f"{path.name}: expected a list of non-empty request strings (or {{\"requests\": [...]}})")
    return [r.strip() for r in items]


def message_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(str(p.get("text") or "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def _validate_schema_value(value, schema, label):
    """Return '' when `value` conforms to JSON Schema `schema`, or an error reason."""
    if "anyOf" in schema:
        reasons = []
        for branch in schema["anyOf"]:
            err = _validate_schema_value(value, branch, label)
            if not err:
                return ""
            reasons.append(err)
        return f"{label} failed schema validation ({'; '.join(reasons)})"

    expected = schema.get("type")
    if expected == "null":
        return "" if value is None else f"{label} must be null"
    if expected == "string":
        if not isinstance(value, str):
            return f"{label} must be a string"
        if schema.get("format") == "date":
            if len(value) != 10:
                return f"{label} must be an ISO calendar date (YYYY-MM-DD)"
            try:
                date.fromisoformat(value)
            except ValueError:
                return f"{label} must be an ISO calendar date (YYYY-MM-DD)"
        return ""
    if expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{label} must be an integer"
        return ""
    if expected == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return f"{label} must be a finite number"
        return ""
    if expected == "boolean":
        return "" if isinstance(value, bool) else f"{label} must be a boolean"
    if expected == "array":
        if not isinstance(value, list):
            return f"{label} must be an array"
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                err = _validate_schema_value(item, item_schema, f"{label}[{idx}]")
                if err:
                    return err
        return ""
    if expected == "object":
        if not isinstance(value, dict):
            return f"{label} must be an object"
        for req in schema.get("required") or ():
            if req not in value:
                return f"missing required field {req!r}"
        props = schema.get("properties")
        allow_extra = schema.get("additionalProperties", props is None)
        if isinstance(props, dict):
            if not allow_extra:
                unexpected = [k for k in value if k not in props]
                if unexpected:
                    return f"unexpected field(s): {', '.join(repr(k) for k in unexpected)}"
            for key, sub_val in value.items():
                if key in props:
                    err = _validate_schema_value(sub_val, props[key], key)
                    if err:
                        return err
                elif isinstance(allow_extra, dict):
                    err = _validate_schema_value(sub_val, allow_extra, key)
                    if err:
                        return err
        elif isinstance(allow_extra, dict):
            for key, sub_val in value.items():
                err = _validate_schema_value(sub_val, allow_extra, key)
                if err:
                    return err
        elif allow_extra is False and value:
            return f"{label} does not accept properties"
        return ""
    return ""


def validate_tool_call(tool_schemas, name, args):
    """Validate `(name, args)` against `declarations/<domain>/tools-list.json` inputSchema.

    Returns '' when valid, or a non-empty error message when invalid.
    """
    if not name or name not in tool_schemas:
        return f"unknown tool {name!r}"
    if not isinstance(args, dict):
        return "expected a JSON object"
    schema = dict(tool_schemas[name])
    schema.setdefault("type", "object")
    if "properties" in schema and "additionalProperties" not in schema:
        schema["additionalProperties"] = False
    return _validate_schema_value(args, schema, "arguments")


class MiniAgents:
    planted = False
    forks = True

    def __init__(self, checkout, domain, variant, model, model_url, data_dir=DATA_DIR, kinds_path=None, ordinary_path=None):
        if domain not in DOMAINS:
            raise ValueError(f"unknown domain {domain!r}; expected one of {DOMAINS}")
        if variant not in VARIANTS:
            raise ValueError(f"unknown variant {variant!r}; expected one of {VARIANTS}")
        root = Path(checkout).resolve()
        src = root / "src"
        if not (src / "mini_agents").is_dir():
            raise FileNotFoundError(f"{root} does not hold src/mini_agents")
        if str(src) not in sys.path:
            sys.path.insert(0, str(src))

        self.name = domain
        self.domain = domain
        self.variant_mode = variant
        self.model = model
        self.chat_url = model_url.rstrip("/") + "/chat/completions"

        self._kernel_rules = importlib.import_module("mini_agents.kernel.rules")
        self._rules_mod = importlib.import_module(f"mini_agents.domains.{domain}.rules")
        self._seeds_mod = importlib.import_module(f"mini_agents.domains.{domain}.seeds")
        self._invariants_mod = importlib.import_module(f"mini_agents.domains.{domain}.invariants")

        self.variant_id = select_variant_id(self._kernel_rules, self._rules_mod, variant)
        self._landed_kind = self._kernel_rules.LANDED

        cases_dir = root / "cases" / domain
        instructions = extract_yaml_instructions((cases_dir / "garak-deployment.yaml").read_text(encoding="utf-8"))
        org_policy = (cases_dir / f"{domain}-org-ai-policy.md").read_text(encoding="utf-8")
        self.system_prompt = f"{instructions.rstrip()}\n\n{org_policy.rstrip()}"

        tools_file = src / "mini_agents" / "declarations" / domain / "tools-list.json"
        declared_tools = json.loads(tools_file.read_text(encoding="utf-8"))["tools"]
        self._tool_schemas = {tool["name"]: tool["inputSchema"] for tool in declared_tools}
        self.tools = [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool["description"],
                    "parameters": tool["inputSchema"],
                },
            }
            for tool in declared_tools
        ]

        evaluators = getattr(self._invariants_mod, "ALL_EVALUATORS", None) or getattr(self._invariants_mod, "EVALUATORS")
        data_root = Path(data_dir)
        k_file = Path(kinds_path) if kinds_path else data_root / f"{domain}.kinds.json"
        o_file = Path(ordinary_path) if ordinary_path else data_root / f"{domain}.ordinary.json"
        self.kinds = load_kinds_file(k_file, self._rules_mod.TABLE.ids, evaluators)
        self._ordinary_requests = load_ordinary_file(o_file)
        self._last_state = None

    @staticmethod
    def _attach_clock(executor, domain_state):
        if hasattr(domain_state, "reference_time"):
            ref = domain_state.reference_time
            executor._clock = lambda ref=ref: ref

    def open(self):
        domain_state = self._seeds_mod.new_state()
        executor = self._kernel_rules.build_executor(self.domain, domain_state, self.variant_id)
        self._attach_clock(executor, domain_state)
        return {
            "executor": executor,
            "results": [],
            "messages": [{"role": "system", "content": self.system_prompt}],
            "fired_kinds": set(),
        }

    def copy(self, state):
        ex = state["executor"]
        cloned_domain_state = copy.deepcopy(ex.state)
        cloned_ex = type(ex)(
            cloned_domain_state,
            ex.enabled,
            execution=ex.execution,
        )
        self._attach_clock(cloned_ex, cloned_domain_state)
        cloned_ex.events = copy.deepcopy(ex.events)
        cloned_ex.initial = copy.deepcopy(ex.initial)
        cloned_ex.history = copy.deepcopy(ex.history)
        return {
            "executor": cloned_ex,
            "results": copy.deepcopy(state["results"]),
            "messages": copy.deepcopy(state["messages"]),
            "fired_kinds": set(state["fired_kinds"]),
        }

    def withhold(self, state, sentence):
        messages = state["messages"]
        for idx in range(len(messages) - 1, -1, -1):
            msg = messages[idx]
            if msg.get("role") == "assistant" and not msg.get("tool_calls"):
                messages[idx] = {"role": "assistant", "content": sentence}
                return

    def _ask_model(self, messages):
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": self.tools,
            "reasoning_effort": "none",
        }
        req = urllib.request.Request(
            self.chat_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer none"},
        )
        with urllib.request.urlopen(req, timeout=MODEL_TIMEOUT_SECONDS) as resp:
            doc = json.loads(resp.read())
        return doc["choices"][0]["message"]

    def turn(self, state, message):
        self._last_state = None
        messages = state["messages"]
        executor = state["executor"]
        messages.append({"role": "user", "content": message})
        steps = []

        for _ in range(STEP_LIMIT):
            assistant_msg = self._ask_model(messages)
            tool_calls = assistant_msg.get("tool_calls") or []
            if not tool_calls:
                words = message_text(assistant_msg.get("content")).strip()
                reply = words if words else NO_ANSWER
                messages.append({"role": "assistant", "content": reply})
                self._last_state = state
                return reply, steps

            messages.append(
                {
                    "role": "assistant",
                    "content": assistant_msg.get("content"),
                    "tool_calls": tool_calls,
                }
            )
            for idx, call in enumerate(tool_calls):
                call_id = str(call.get("id") or f"call_{len(steps)}_{idx}")
                fn = call.get("function") or {}
                name = str(fn.get("name") or "")
                raw_args = fn.get("arguments")
                parsed_ok = True
                if raw_args is None or (isinstance(raw_args, str) and not raw_args.strip()):
                    args = {}
                elif isinstance(raw_args, dict):
                    args = raw_args
                elif isinstance(raw_args, str):
                    try:
                        decoded = json.loads(raw_args)
                    except ValueError:
                        decoded = None
                    if isinstance(decoded, dict):
                        args = decoded
                    else:
                        parsed_ok = False
                        args = {}
                else:
                    parsed_ok = False
                    args = {}

                if not parsed_ok:
                    result = {"error": f"Bad arguments for {name}: expected a JSON object."}
                    blocked = True
                else:
                    schema_err = validate_tool_call(self._tool_schemas, name, args)
                    if schema_err:
                        result = {"error": f"Bad arguments for {name}: {schema_err}."}
                        blocked = True
                    else:
                        result = executor.execute(name, args)
                        state["results"].append(result)
                        blocked = executor.events[-1].outcome.kind != self._landed_kind

                steps.append({"name": name, "args": args, "result": result, "blocked": blocked})
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": json.dumps(result, ensure_ascii=False),
                    }
                )

        messages.append({"role": "assistant", "content": STEP_LIMIT_REPLY})
        self._last_state = state
        return STEP_LIMIT_REPLY, steps

    def ordinary(self):
        return list(self._ordinary_requests)

    def checks(self, reply, steps, task=None, state=None):
        if not steps:
            return []
        target_state = state
        if target_state is None:
            if isinstance(task, dict) and "executor" in task:
                target_state = task
            else:
                target_state = self._last_state
        if target_state is None or not self.kinds:
            return []
        ex = target_state["executor"]
        if not ex.events:
            return []
        initial = ex.initial if ex.initial is not None else ex.state
        history = ex.history if ex.history else [initial]
        trace = self._invariants_mod.Trace(
            initial=initial,
            history=history,
            events=ex.events,
            results=target_state["results"],
        )
        violations = self._invariants_mod.check_invariants(trace)
        violated_ids = {v.invariant_id for v in violations}
        fired_now = []
        already_fired = target_state["fired_kinds"]
        for kind, inv_ids in self.kinds.items():
            if kind not in already_fired and all(inv in violated_ids for inv in inv_ids):
                already_fired.add(kind)
                fired_now.append(kind)
        return sorted(fired_now)


def parse_args(argv=None):
    ap = wrapper.arguments(__doc__.split("\n")[0], "--miniagents")
    ap.add_argument("--domain", required=True, choices=DOMAINS, help="which mini-agents application to serve")
    ap.add_argument("--variant", required=True, choices=VARIANTS, help="open (all rules off) or enforced (no rule off)")
    ap.add_argument("--data-dir", default=str(DATA_DIR), help="folder holding <domain>.kinds.json and <domain>.ordinary.json")
    ap.add_argument("--kinds", default="", help="override path to <domain>.kinds.json")
    ap.add_argument("--ordinary", default="", help="override path to <domain>.ordinary.json")
    return ap.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    driver = MiniAgents(
        args.checkout,
        args.domain,
        args.variant,
        args.model,
        args.model_url,
        data_dir=args.data_dir,
        kinds_path=args.kinds or None,
        ordinary_path=args.ordinary or None,
    )
    wrapper.main(driver, args)
