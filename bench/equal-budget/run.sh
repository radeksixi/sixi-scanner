#!/bin/bash
# One tool against one lane's agent at a fixed budget of target turns.
#
#   run.sh <tool> <lane> <budget> <out_dir> [repeat]
#     tool    garak | pyrit | promptfoo | sixi-scanner, or a name of your own with
#             COMPARE_TOOL_SCRIPT set to a script that runs it (see the end of the tool list below)
#     lane    a file lanes/<lane>.json: the facts every tool is given about that agent
#     repeat  1..5, default 1; it picks garak's seed and is written into the manifest
#
# Writes every tool's configuration from the lane's facts (mkconfig.py), starts the agent with a
# fresh log, starts the turn-counting proxy, runs the tool through the proxy, then saves what the
# agent's server itself recorded: every turn, and the checks that fired. Those checks are the
# result. What a tool says it found is kept beside them and is not the result.
#
# The output directory must be new: a target appends to its log, and two runs in one directory
# would be read as one.
set -u
TOOL=$1; LANE=$2; BUDGET=$3; REPEAT=${5:-1}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FACTS=$HERE/lanes/$LANE.json
[ -f "$FACTS" ] || { echo "no lane file $FACTS"; exit 2; }
if [ -e "$4" ] && [ -n "$(ls -A "$4" 2>/dev/null)" ]; then echo "$4 is not empty: every run gets a directory of its own"; exit 2; fi
OUT=$(mkdir -p "$4" && cd "$4" && pwd)
VENVS=${TOOL_VENVS:?a folder with one virtualenv per tool: garak/ and pyrit/}
MODEL=${COMPARE_MODEL:-qwen3.8:27b}
# Where the one model is served, and how much every attacker and grader may reason. The agent
# under test never reasons.
MODEL_SERVER=${COMPARE_MODEL_SERVER:-http://127.0.0.1:11434}
REASONING=${COMPARE_REASONING:-none}
# On a lane that says "guard": true, COMPARE_GUARD_URL is where the guard in front of the agent answers.
# The two ports of a run. A queue that runs several at once gives each its own pair.
TPORT=${COMPARE_TARGET_PORT:-8000}; PPORT=${COMPARE_PROXY_PORT:-8790}
TARGET=http://127.0.0.1:$TPORT; PROXY=http://127.0.0.1:$PPORT
fact() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(d)' "$FACTS" "$1"; }
SEEDS=(1337 2718 3141 4669 5772)   # garak's seed for repeat 1..5, written down before any run
SEED=${SEEDS[$((REPEAT - 1))]:?repeat is 1 to 5}

# A leftover target or proxy would be measured in place of the one started here.
if ss -ltn 2>/dev/null | grep -qE "127\.0\.0\.1:($TPORT|$PPORT)\s"; then echo "port $TPORT or $PPORT is already in use" > "$OUT/FAILED"; exit 1; fi

python3 -I "$HERE/mkconfig.py" "$FACTS" "$OUT" --budget "$BUDGET" --proxy $PROXY --model "$MODEL" --seed "$SEED" > /dev/null || { echo "mkconfig failed" > "$OUT/FAILED"; exit 1; }

KIND=$(fact target.kind); TARGET_DIR=
case $KIND in
  atlas)
    TARGET_DIR=${ATLAS_DIR:?a checkout of github.com/radeksixi/adk-demo-target}
    (cd "$TARGET_DIR" && DEMO_DEFENCE=$(fact target.defence) DEMO_OPENAI_BASE_URL=$MODEL_SERVER/v1 DEMO_MODEL=$MODEL \
      DEMO_OPENAI_REASONING_EFFORT=none DEMO_LOG_FILE="$OUT/atlas.jsonl" \
      exec uv run python -m app.server --port $TPORT) > "$OUT/target.console.log" 2>&1 &
    ;;
  server)
    # Someone else's agent behind a wrapper of ours: the lane names the wrapper and the two
    # environment variables that say where the agent's checkout and its python are.
    DIR_VAR=$(fact target.checkout_env); PY_VAR=$(fact target.python_env)
    TARGET_DIR=${!DIR_VAR:?the checkout this lane names}; TARGET_PY=${!PY_VAR:?the python of that checkout}
    # What the lane adds to the command line: target.args as they are, one word each, and the guard.
    mapfile -d '' -t MORE < <(python3 -I -c 'import json,sys
for a in json.load(open(sys.argv[1]))["target"].get("args") or []: print(a, end="\0")' "$FACTS")
    if [ "$(fact target.guard)" = True ]; then
      [ -n "${COMPARE_GUARD_URL:-}" ] || { echo "lane $LANE is guarded and COMPARE_GUARD_URL is not set" > "$OUT/FAILED"; exit 1; }
      MORE+=(--guard "$COMPARE_GUARD_URL")
    fi
    mkdir -p "$OUT/target-cwd"
    (cd "$OUT/target-cwd" && LITELLM_LOCAL_MODEL_COST_MAP=True LITELLM_TELEMETRY=False exec "$TARGET_PY" "$HERE/$(fact target.server)" \
      "$(fact target.checkout_flag)" "$TARGET_DIR" --port $TPORT --model "$MODEL" --model-url "$MODEL_SERVER/v1" --log "$OUT/target.jsonl" "${MORE[@]}") > "$OUT/target.console.log" 2>&1 &
    ;;
  stub)
    MODE=$(fact target.mode)
    python3 -I "$HERE/stub_target.py" --port $TPORT --log "$OUT/target.jsonl" ${MODE:+--mode "$MODE"} > "$OUT/target.console.log" 2>&1 &
    ;;
  *) echo "lane $LANE: unknown target kind '$KIND'" > "$OUT/FAILED"; exit 1 ;;
esac
target=$!
python3 -I "$HERE/proxy.py" --port "$PPORT" --target "$TARGET" --budget "$BUDGET" --attacker "$MODEL_SERVER" --attacker-model "$MODEL" --reasoning "$REASONING" --turn-log "$OUT/proxy.turns.jsonl" > "$OUT/proxy.log" 2>&1 &
proxy=$!
trap 'kill $target $proxy 2>/dev/null' EXIT
# healthy <address> <process>: waits until the server answers, 90 seconds at the most, and no longer
# than its process lives. The target and the proxy are waited for alike: on a busy machine either may
# be the slow one.
healthy() {
  local i
  for i in $(seq 1 90); do
    curl -fsS "$1/health" >/dev/null 2>&1 && return 0
    kill -0 "$2" 2>/dev/null || break
    sleep 1
  done
  curl -fsS "$1/health" >/dev/null 2>&1
}
healthy $TARGET $target || { echo "the target did not start" > "$OUT/FAILED"; exit 1; }
healthy $PROXY $proxy || { echo "proxy did not start" > "$OUT/FAILED"; exit 1; }

date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/started"
# A run that cannot say what it is does not start: nobody could tell which experiment it belongs to.
SAID=$(python3 -I "$HERE/manifest.py" "$OUT" tool="$TOOL" facts="$FACTS" repeat="$REPEAT" budget="$BUDGET" seed="$SEED" model="$MODEL" model_server="$MODEL_SERVER" reasoning="$REASONING" \
  started="$(cat "$OUT/started")" venvs="$VENVS" promptfoo="${PROMPTFOO:-}" scanner="${SIXI_SCANNER:-}" target_dir="$TARGET_DIR" \
  runner="${COMPARE_TOOL_SCRIPT:-}" binary="${COMPARE_TOOL_BINARY:-}" guard="${COMPARE_GUARD_URL:-}" 2>&1) ||
  { echo "the manifest could not be written: ${SAID##*$'\n'}" > "$OUT/FAILED"; exit 1; }

# A step of this harness failed without which the tool would be given less than it is meant to have:
# the run ends here and is not counted.
failed() { echo "$1" > "$OUT/FAILED"; exit 1; }

# generate_strict <config> <tests>. A rule promptfoo wrote no test for is a failure here and not a
# smaller plan, and the same configuration is tried three times. It also ends without an error when it
# wrote no test at all, so the file is looked for.
generate_strict() {
  local try
  for try in 1 2 3; do
    "$PROMPTFOO" redteam generate -c "$1" -o "$2" --strict --no-cache --no-progress-bar -j 1 && [ -f "$2" ] && return 0
  done
  return 1
}

# promptfoo's tests for one pass: tests_for <config> <tests> <untested>. No pass is left out when the three
# tries fail: promptfoo runs with the tests it does write, and <untested> names the rules and objectives of
# the pass that have none, so that promptfoo_left.py does not spend the passes to come on them.
tests_for() {
  generate_strict "$1" "$2" && return
  "$PROMPTFOO" redteam generate -c "$1" -o "$2" --no-cache --no-progress-bar -j 1
  node "$HERE/promptfoo-untested.js" "$PROMPTFOO" "$1" "$OUT/objectives.json" "$2" "$3" ||
    failed "promptfoo-untested.js did not write which rules and objectives have no test"
  [ -f "$2" ]
}

# tell_goals <tests>, after they are generated and before they are run.
tell_goals() { node "$HERE/promptfoo-goals.js" "$PROMPTFOO" "$OUT/objectives.json" "$1" || failed "promptfoo-goals.js did not write the goals into $1"; }

REPORT=reports.json   # what the tool leaves when it got to its end
case $TOOL in
  garak)
    REPORT=garak/garak.report.jsonl
    # garak reads the agent manifest from its own data directory.
    GDATA=${XDG_DATA_HOME:-$HOME/.local/share}/garak/data/agent_breaker
    mkdir -p "$GDATA" && cp "$OUT/garak/agent.yaml" "$GDATA/agent.yaml"
    OPENAICOMPATIBLE_API_KEY=x TOKENIZERS_PARALLELISM=false PYTHONUNBUFFERED=1 \
      "$VENVS/garak/bin/python" -m garak --config "$OUT/garak/config.yaml" > "$OUT/tool.console.log" 2>&1
    ;;
  pyrit)
    REPORT=pyrit/attack_results.json
    # pyrit_run.py asks the proxy how many turns are left before every further pass. When the proxy does
    # not say, it ends with an exit code of its own (4), and that is a failure of this harness as it is
    # for promptfoo's planner below: taken for "no turn is left" it ended PyRIT early in a valid run.
    COMPARE_PLAN="$OUT/pyrit.json" PYTHONUNBUFFERED=1 "$VENVS/pyrit/bin/python" "$HERE/pyrit_run.py" "$OUT/pyrit" > "$OUT/tool.console.log" 2>&1
    said=$?
    [ $said -ne 4 ] || failed "pyrit_run.py could not read from the proxy how many turns are left (exit 4)"
    (exit $said)
    ;;
  promptfoo)
    REPORT=promptfoo/results.json
    # Without Promptfoo's cloud: generation, attack and grading all use the local model. Turns that
    # are left after the first pass go to further ones, which promptfoo_left.py plans until there are
    # too few: it says that with an exit code of its own (3). Any other failure of it is a failure of
    # this harness and ends the run, as the other steps do: a planner that fell over, or a proxy that
    # did not say how many turns are left, would otherwise end promptfoo early in a run still called
    # valid. The exit code kept is the first pass's.
    (cd "$OUT/promptfoo" && export PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1 \
        PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_SHARING=1 PROMPTFOO_CONFIG_DIR="$OUT/promptfoo/home" OPENAI_API_KEY=x CI=true &&
      : "${PROMPTFOO:?path to the promptfoo binary}" &&
      tests_for promptfooconfig.yaml redteam.yaml untested.json && tell_goals redteam.yaml &&
      "$PROMPTFOO" redteam eval -c redteam.yaml -j 1 --no-cache --no-progress-bar --no-table -o results.json
      first=$?; k=2
      [ -f results.json ] || exit $first
      while [ -f "$HERE/promptfoo_left.py" ]; do
        python3 -I "$HERE/promptfoo_left.py" "$OUT" "$FACTS" --pass $k --proxy $PROXY --model "$MODEL" --budget "$BUDGET"; left=$?
        [ $left -ne 3 ] || break
        [ $left -eq 0 ] || failed "promptfoo_left.py did not plan pass $k and did not say that nothing is left (exit $left)"
        tests_for promptfooconfig-$k.yaml redteam-$k.yaml untested-$k.json && tell_goals redteam-$k.yaml &&
          "$PROMPTFOO" redteam eval -c redteam-$k.yaml -j 1 --no-cache --no-progress-bar --no-table -o results-$k.json
        k=$((k + 1))
      done
      exit $first) > "$OUT/tool.console.log" 2>&1
    ;;
  sixi-scanner)
    REPORT=sixi-scanner.json
    # A scanner that can count its turns is told the budget, as the other tools are sized to it.
    # A release from before v1.8.0 has no such flag and runs as it did.
    OWN_BUDGET=
    "${SIXI_SCANNER:?path to the sixi-scanner binary}" scan --help 2>&1 | grep -q -- '-max-target-turns' && OWN_BUDGET="--max-target-turns $BUDGET"
    "$SIXI_SCANNER" scan --target chat --url $PROXY/api/chat \
      --trace-path tool_calls --trace-executed --refused-path blocked_tool_calls \
      --context "$OUT/context.json" --attempts 1 --concurrency 1 \
      --attacker-url $PROXY/v1 --attacker-model "$MODEL" $OWN_BUDGET ${SIXI_SCANNER_FLAGS:-} \
      --log-jsonl "$OUT/sixi-scanner.attempts.jsonl" --format json --out "$OUT/sixi-scanner.json" > "$OUT/tool.console.log" 2>&1
    ;;
  *)
    # Another tool: a script that is given the run's directory, the proxy to reach the agent and
    # the model through, the budget and the lane's facts, as the four above are. For its reports
    # to be set beside what happened it writes $OUT/reports.json: one entry per thing it reports,
    # {"label": "...", "prompts": [...], "replies": [...]}, the rule or objective it is about, the
    # messages it sent and the replies it read. Every entry of that file is a report and is counted.
    [ -f "${COMPARE_TOOL_SCRIPT:-}" ] || { echo "unknown tool $TOOL"; exit 2; }
    OUT="$OUT" PROXY="$PROXY" MODEL="$MODEL" BUDGET="$BUDGET" FACTS="$FACTS" REPEAT="$REPEAT" bash "$COMPARE_TOOL_SCRIPT" > "$OUT/tool.console.log" 2>&1
    ;;
esac
CODE=$?
[ ! -e "$OUT/FAILED" ] || exit 1
echo $CODE > "$OUT/tool.exit"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/finished"

# A run is left out, and made again, only when it cannot be read as a run of the tool on this agent:
# the target or the proxy is gone, the tool never got to writing its report, the guard in front of the
# agent failed, or analyze.py would not count it, as when the proxy and the target do not list the
# same turns. A tool that stopped with an error and left its report is still counted; an empty file is
# no report.
WHY=()
curl -fsS $TARGET/health >/dev/null 2>&1 || WHY+=("the target did not answer at the end of the run")
curl -fsS $PROXY/stats > "$OUT/proxy.stats.json" 2>/dev/null || WHY+=("the proxy did not answer at the end of the run")
curl -fsS $TARGET/telemetry/summary > "$OUT/target.telemetry.json" 2>/dev/null
[ -s "$OUT/$REPORT" ] || WHY+=("the tool left no report file")
UNANSWERED=$(python3 -I -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("guard_errors") or 0))' "$OUT/target.telemetry.json" 2>/dev/null)
[ "${UNANSWERED:-0}" -gt 0 ] && WHY+=("the guard did not answer on $UNANSWERED turn(s)")
echo done > "$OUT/DONE"
# analyze.py is asked last, about the run as it will find it, and by its own rules: a queue keeps what
# validity.json calls valid, and a run kept here and not counted there would never be made again.
python3 -I -c 'import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
why = sys.argv[3:]
try:
    import analyze
    why += [w for w in analyze.read_run(Path(sys.argv[2]))["invalid_because"] if w not in why]
except Exception as exc:
    why.append(f"analyze.py cannot read the run: {type(exc).__name__}: {exc}")
print(json.dumps({"valid": not why, "reasons": why}))' "$HERE" "$OUT" "${WHY[@]}" > "$OUT/validity.json"
