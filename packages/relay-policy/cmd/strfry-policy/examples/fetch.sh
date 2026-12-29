#!/usr/bin/env bash
# Page back through one relay's events from now to $2 seconds ago, 500 at a time.
set -euo pipefail
relay=$1; span=$2; out=$3
since=$(( $(date +%s) - span )); until=$(date +%s)
: > "$out"
while :; do
  page=$(timeout 60 nak req -l 500 --since "$since" --until "$until" "$relay" </dev/null 2>/dev/null || true)
  n=$(printf '%s' "$page" | grep -c . || true)
  [ "$n" -eq 0 ] && break
  printf '%s\n' "$page" >> "$out"
  oldest=$(printf '%s\n' "$page" | jq -s 'map(.created_at)|min')
  [ "$n" -lt 500 ] && break
  [ "$oldest" -ge "$until" ] && break
  until=$oldest
  sleep 1
done
# Pages overlap at their edges: drop repeats by id, and put the events in
# created_at order, which the replay's rate buckets need.
jq -r '"\(.created_at)\t\(.id)\t\(tojson)"' "$out" | sort -t$'\t' -k1,1n -k2,2 -u | cut -f3- > "$out.tmp"
mv "$out.tmp" "$out"
wc -l "$out"
