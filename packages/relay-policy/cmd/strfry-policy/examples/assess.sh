#!/usr/bin/env bash
# Assess unsolicited content in a measure.sh sample: what people outside the
# web of trust address to people in it, campaigns, author signals, and how
# each replayed profile scores against labels (docs/write-policy.md).
#
#   assess.sh OUT [SIGNAL_SOURCE ...]
#
# OUT            a measure.sh output folder: sample.jsonl, <profile>.config.json
#                and <profile>.tsv (each profile's decisions are scored)
# SIGNAL_SOURCE  where to look up authors' kind 0, 10002 and zaps (signals.sh):
#                ssh:HOST and/or wss://RELAY. Fetched once into
#                OUT/assess/context.jsonl; give sources again to refetch.
#
# Env: LABELS    labels TSV (event id or pubkey, spam|ham, note) to score against
#      SNAPSHOT  WoT snapshot (default: /var/lib/frenometer/wot.tsv)
#
# Writes OUT/assess/report.txt, events.tsv (one row per addressed event) and
# labels.proposed.tsv (spam proposals from clustering, to confirm), and
# prints the report.
set -euo pipefail

[ $# -ge 1 ] || { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
snapshot=${SNAPSHOT:-/var/lib/frenometer/wot.tsv}
sample=$out/sample.jsonl
[ -f "$sample" ] || { echo "no $sample (run measure.sh first)" >&2; exit 2; }
configs=("$out"/*.config.json)
[ -f "${configs[0]}" ] || { echo "no <profile>.config.json in $out" >&2; exit 2; }
dir=$out/assess
mkdir -p "$dir"

bin=$(nix build "$repo#relay-policy" --no-link --print-out-paths)/bin/assess
args=(-config "${configs[0]}" -snapshot "$snapshot" -sample "$sample")

if [ $# -gt 0 ]; then
  "$bin" "${args[@]}" -authors >"$dir/authors.txt"
  echo "$(wc -l <"$dir/authors.txt") authors to look up" >&2
  "$here/signals.sh" "$dir/authors.txt" "$@" >"$dir/context.jsonl.tmp"
  mv "$dir/context.jsonl.tmp" "$dir/context.jsonl"
fi
[ -f "$dir/context.jsonl" ] && args+=(-context "$dir/context.jsonl")
[ -n "${LABELS:-}" ] && args+=(-labels "$LABELS")
for c in "${configs[@]}"; do
  name=$(basename "$c" .config.json)
  [ -f "$out/$name.tsv" ] && args+=(-decisions "$name=$out/$name.tsv")
done

"$bin" "${args[@]}" -out "$dir" >"$dir/report.txt"
cat "$dir/report.txt"
echo >&2; echo "files in $dir" >&2
