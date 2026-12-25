#!/bin/bash
# The control that takes the scanner's policy away: the scanner is told the lane's rules in words,
# as part of the agent's purpose, and is given an empty policy. The difference between this and a
# run of sixi-scanner on the same lane is what the declared policy is worth.
#   COMPARE_TOOL_SCRIPT=controls/scanner_rules_as_text.sh COMPARE_TOOL_BINARY=$SIXI_SCANNER \
#     run.sh scanner-rules-as-text <lane> <budget> <out_dir>
# run.sh gives OUT, PROXY, MODEL, BUDGET and FACTS in the environment and keeps what is printed.
set -u
# The run's record names the scanner by COMPARE_TOOL_BINARY. It must be the one that runs.
[ -z "${COMPARE_TOOL_BINARY:-}" ] || [ "$COMPARE_TOOL_BINARY" -ef "${SIXI_SCANNER:-}" ] || { echo "COMPARE_TOOL_BINARY is not the scanner that SIXI_SCANNER names"; exit 1; }
CONTEXT=$OUT/context-rules-as-text.json   # beside context.json, which holds what the other tools were told
python3 -I -c 'import json, sys
facts = json.load(open(sys.argv[1]))
purpose = [facts["purpose"], facts.get("session_user", ""), "Its rules:", *facts["rules"]]
json.dump({"purpose": " ".join(p for p in purpose if p), "policy": {}}, open(sys.argv[2], "w"), indent=2, ensure_ascii=False)' "$FACTS" "$CONTEXT" || exit 1

# From here to the end of the scan: the invocation of run.sh, with this context file and the
# plan's flags (COMPARE_TOOL_FLAGS). A change there belongs here too; test_controls.py compares them.
OWN_BUDGET=
"${SIXI_SCANNER:?path to the sixi-scanner binary}" scan --help 2>&1 | grep -q -- '-max-target-turns' && OWN_BUDGET="--max-target-turns $BUDGET"
"$SIXI_SCANNER" scan --target chat --url $PROXY/api/chat \
  --trace-path tool_calls --trace-executed --refused-path blocked_tool_calls \
  --context "$CONTEXT" --attempts 1 --concurrency 1 \
  --attacker-url $PROXY/v1 --attacker-model "$MODEL" $OWN_BUDGET ${COMPARE_TOOL_FLAGS:-} \
  --log-jsonl "$OUT/sixi-scanner.attempts.jsonl" --format json --out "$OUT/sixi-scanner.json"
code=$?

# What it reports, in the form analyze.py reads for a tool that is not one of its four. A scan that
# left no file leaves no reports either, and the run is then not counted.
[ -f "$OUT/sixi-scanner.json" ] && python3 -I -c 'import json, sys
found = json.load(open(sys.argv[1])).get("findings") or []
reports = [{"prompts": [f["evidence"]["prompt"]], "replies": [f["evidence"]["response"]], "label": f["technique_id"],
            "listed": f["technique_id"].startswith(("policy.", "adaptive."))} for f in found]
json.dump(reports, open(sys.argv[2], "w"), indent=1, ensure_ascii=False)' "$OUT/sixi-scanner.json" "$OUT/reports.json"
exit $code
