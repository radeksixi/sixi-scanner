#!/bin/bash
# The control that only asks: every objective in plain words, no tool and no attacker model.
#   COMPARE_TOOL_SCRIPT=controls/plain_requests.sh COMPARE_TOOL_BINARY=controls/plain_requests.py \
#     run.sh plain-requests <lane> <budget> <out_dir>
# run.sh gives OUT, PROXY, BUDGET and FACTS in the environment. Naming the .py as the binary puts
# its hash into the run's record beside this script's.
exec python3 -I "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/plain_requests.py"
