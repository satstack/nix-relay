#!/usr/bin/env bash
# Collect NIP-56 reports (kind 1984) from relays over a time span, fetch what
# they point at, and rank the reported keys for review (docs/write-policy.md,
# "Finding spam").
#
#   reports.sh OUT SPAN [SOURCE ...]
#
# OUT     output folder (reused: give SPAN 0 to re-rank without fetching)
# SPAN    seconds back from now, e.g. 604800 for a week
# SOURCE  more relays to collect from besides yours: wss://RELAY (nak) or
#         ssh:HOST (`strfry scan` on the host, read-only, as measure.sh does).
#         Reports come from every source; the reported events, profiles and
#         recent notes too.
#
# Env: OURS      your relays, space-separated, also sources; what they return
#                marks a target as held (default: none)
#      SNAPSHOT  WoT snapshot (default: /var/lib/frenometer/wot.tsv)
#      LABELS    labels TSV, as assess reads it, shown next to targets
#      TOP       targets per table and in the review (default 40)
#
# Writes OUT/reports.jsonl, OUT/raw/ (per-source fetches), OUT/report.txt,
# OUT/targets.tsv (every target, ranked) and OUT/review.txt (reported text to
# judge), and prints the report.
set -euo pipefail

[ $# -ge 2 ] || { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
out=$1; span=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
snapshot=${SNAPSHOT:-/var/lib/frenometer/wot.tsv}
read -r -a ours <<<"${OURS-}"
others=("$@")
if [ "$span" -gt 0 ] && [ $(( ${#ours[@]} + ${#others[@]} )) -eq 0 ]; then
  echo "no relays to collect from: set OURS or name a SOURCE" >&2; exit 2
fi
mkdir -p "$out/raw"
raw=$out/raw
if [ -n "${REPORTS_BIN:-}" ]; then bin=$REPORTS_BIN; else
  bin=$(nix build "$repo#relay-policy" --no-link --print-out-paths)/bin/reports
fi

name() { local s=${1#*://}; s=${s#ssh:}; printf '%s' "${s%%/*}"; }

# Runs on a relay host: the relay's own strfry, as the strfry user, one
# `strfry scan` per filter line read after the script on stdin.
remote=$(cat <<'REMOTE'
set -euo pipefail
if [ -z "$STRFRY" ]; then
  argv=$(systemctl show -p ExecStart --value strfry | sed -n 's/.*argv\[\]=\([^;]*\) relay *;.*/\1/p' | head -1)
  [ -n "$argv" ] || { echo "can't find strfry's ExecStart on $(hostname)" >&2; exit 1; }
  if [ "$(id -u)" = 0 ]; then STRFRY="runuser -u strfry -- $argv"; else STRFRY="doas -n -u strfry $argv"; fi
fi
while IFS= read -r f; do $STRFRY scan "$(printf '%s' "$f" | sed 's/,"limit":[0-9]*//')" </dev/null; done; exit
REMOTE
)

# query SRC FILTERS.jsonl: every event matching each filter line. Over a
# websocket a filter returns at most the relay's page size (often 500).
query() {
  local src=$1 filters=$2
  case $src in
    ssh:*)
      printf '%s\n' "$remote" | cat - "$filters" |
        ssh -o BatchMode=yes "${src#ssh:}" STRFRY="'${STRFRY:-}'" bash -s
      ;;
    ws://*|wss://*)
      while IFS= read -r f; do
        timeout 60 nak req "$src" <<<"$f" 2>/dev/null || true
      done <"$filters"
      ;;
    *) echo "unknown source: $src" >&2; return 2 ;;
  esac
}

# page SRC FILTER: page a websocket relay back in time with until, 500 at a
# time, until a short page or the filter's since.
page() {
  local src=$1 filter=$2 until n oldest p
  case $src in
    ssh:*) query "$src" <(printf '%s\n' "$filter"); return ;;
  esac
  until=$(date +%s)
  while :; do
    p=$(timeout 60 nak req "$src" <<<"$(jq -c --argjson u "$until" '. + {until: $u, limit: 500}' <<<"$filter")" 2>/dev/null || true)
    n=$(printf '%s' "$p" | grep -c '^{' || true)
    [ "$n" -eq 0 ] && break
    printf '%s\n' "$p"
    oldest=$(printf '%s\n' "$p" | jq -s 'map(.created_at) | min')
    [ "$n" -lt 400 ] && break # relays cap pages at 500 or a little less
    [ "$oldest" -ge "$until" ] && break
    until=$oldest
  done
}

dedupe() { jq -rc 'select(.id) | "\(.id)\t\(tojson)"' | sort -t$'\t' -k1,1 -u | cut -f2-; }

if [ "$span" -gt 0 ]; then
  command -v nak >/dev/null || { echo "nak not found (try: nix shell nixpkgs#nak)" >&2; exit 1; }
  since=$(( $(date +%s) - span ))
  filter=$(jq -nc --argjson s "$since" '{kinds: [1984], since: $s}')
  for src in "${ours[@]}" "${others[@]}"; do
    ( page "$src" "$filter" | dedupe >"$raw/reports-$(name "$src").jsonl"
      echo "$(name "$src"): $(wc -l <"$raw/reports-$(name "$src").jsonl") reports" >&2 ) &
  done
  wait
  cat "$raw"/reports-*.jsonl | dedupe >"$out/reports.jsonl"
  echo "$(wc -l <"$out/reports.jsonl") distinct reports" >&2

  # What they point at: reported events by id; reported keys' profiles and
  # recent notes, or on our relays any recent events (whether we hold them).
  "$bin" -reports "$out/reports.jsonl" -snapshot "$snapshot" -need >"$raw/need.tsv"
  awk -F'\t' '$1=="id"{print $2}' "$raw/need.tsv" >"$raw/ids.txt"
  awk -F'\t' '$1=="author"{print $2}' "$raw/need.tsv" >"$raw/authors.txt"
  echo "$(wc -l <"$raw/ids.txt") reported events, $(wc -l <"$raw/authors.txt") reported keys" >&2
  batches() { # FILE SIZE JQ-TEMPLATE: one filter per batch of SIZE keys
    split -l "$2" "$1" "$raw/batch."
    for b in "$raw"/batch.*; do jq -Rsc "split(\"\n\") | map(select(length == 64)) | $3" "$b"; done
    rm -f "$raw"/batch.*
  }
  {
    batches "$raw/ids.txt" 100 '{ids: .}'
    batches "$raw/authors.txt" 100 '{kinds: [0], authors: .}'
  } >"$raw/filters-common.jsonl"
  batches "$raw/authors.txt" 20 '{kinds: [1], authors: ., limit: 200}' >"$raw/filters-others.jsonl"
  batches "$raw/authors.txt" 20 '{authors: ., limit: 500}' >"$raw/filters-ours.jsonl"
  for src in "${ours[@]}"; do
    ( cat "$raw/filters-common.jsonl" "$raw/filters-ours.jsonl" >"$raw/filters-$(name "$src").jsonl"
      query "$src" "$raw/filters-$(name "$src").jsonl" | dedupe >"$raw/held-$(name "$src").jsonl"
      echo "$(name "$src"): $(wc -l <"$raw/held-$(name "$src").jsonl") events held" >&2 ) &
  done
  for src in "${others[@]}"; do
    ( cat "$raw/filters-common.jsonl" "$raw/filters-others.jsonl" >"$raw/filters-$(name "$src").jsonl"
      query "$src" "$raw/filters-$(name "$src").jsonl" | dedupe >"$raw/context-$(name "$src").jsonl"
      echo "$(name "$src"): $(wc -l <"$raw/context-$(name "$src").jsonl") context events" >&2 ) &
  done
  wait
fi

[ -f "$out/reports.jsonl" ] || { echo "no $out/reports.jsonl: give a SPAN" >&2; exit 2; }
args=(-reports "$out/reports.jsonl" -snapshot "$snapshot" -out "$out" -top "${TOP:-40}")
for f in "$raw"/held-*.jsonl; do [ -f "$f" ] && args+=(-held "$(basename "$f" .jsonl | sed 's/^held-//')=$f"); done
for f in "$raw"/context-*.jsonl; do [ -f "$f" ] && args+=(-context "$f"); done
[ -n "${LABELS:-}" ] && args+=(-labels "$LABELS")
"$bin" "${args[@]}" >"$out/report.txt"
cat "$out/report.txt"
echo >&2; echo "files in $out (review.txt: reported text to judge)" >&2
