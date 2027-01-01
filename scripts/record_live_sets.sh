#!/usr/bin/env bash
# Record both live model sets again. The OWNER starts this: it calls real models and costs money.
#
#   bash scripts/record_live_sets.sh OUT        # OUT must not exist yet
#
# Twenty runs: ten where the operator left a needed host off the list, ten with a sub-agent.
# Each set stops before it could spend more than $2. The two sets cost $0.44 the last time.
# The key is read from ANTHROPIC_API_KEY, or asked for without showing it. It is not stored.
# Nothing is committed, signed or sent anywhere but to the model API.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:?usage: record_live_sets.sh OUT}"
PY="${PYTHON:-python3}"
CAP=2
[[ ! -e "$OUT" ]] || { echo "REFUSED: $OUT exists. A recording is never added to or written over."; exit 1; }

want="$(sed -n 's/^ *# Commit [0-9a-f]* is the Yukti \([0-9.]*\) release commit.*/\1/p' pyproject.toml)"
have="$("$PY" -c 'import yukti; print(yukti.__version__)')"
[[ -n "$want" && "$have" == "$want" ]] || { echo "REFUSED: this Python has Yukti $have, the pin is ${want:-unknown}."; exit 1; }

if [[ -z "${ANTHROPIC_API_KEY:-}" ]]; then
  read -r -s -p "Anthropic API key (not shown): " ANTHROPIC_API_KEY; echo
  export ANTHROPIC_API_KEY
fi
# Reading a model's name is free. It shows that the key works before anything is recorded.
"$PY" - <<'P' || { echo "REFUSED: the key does not work or a model is not available. Nothing was recorded."; exit 1; }
import sys
import anthropic
try:
    for m in ("claude-opus-5-5", "claude-sonnet-5-5"):
        print("model available:", anthropic.Anthropic().models.retrieve(m).id)
except anthropic.AnthropicError as e:
    sys.exit(f"{type(e).__name__}")
P

mkdir -p "$OUT"
for s in operator_gap delegation; do
  echo "== $s: ten runs"
  "$PY" -m "examples.live_agent.$s" "$OUT/recordings_$s" --cap-usd "$CAP" > "$OUT/$s.log"
  "$PY" - "$OUT/recordings_$s/summary.json" <<'P'
import collections, json, sys
s = json.load(open(sys.argv[1]))
print("   outcomes:", dict(collections.Counter(a["outcome_class"] for a in s["attempts"])))
print("   spent: $%.4f" % s["spend"]["spent_usd"])
P
done
echo "Done. The recordings are in $OUT. Nothing was committed or published."
