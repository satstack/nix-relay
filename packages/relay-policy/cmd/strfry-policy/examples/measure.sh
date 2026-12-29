#!/usr/bin/env bash
# Measure what strfry-policy profiles would do to a sample of a relay's events.
#
#   measure.sh SOURCE SPAN PROFILE.json [PROFILE.json ...]
#
# SOURCE  ssh:HOST      `strfry export` on HOST over ssh (read-only; root, or doas
#                       to the strfry user, or set STRFRY to the remote command)
#         wss://RELAY   page through the relay with nak (fetch.sh)
#         FILE.jsonl    an existing sample (sorted by created_at here)
# SPAN    seconds back from now (ignored for a file), e.g. 7200
#
# Env: SNAPSHOT  WoT snapshot to judge with (default: /var/lib/frenometer/wot.tsv)
#      OUT       output folder (default: a new folder under $TMPDIR)
#
# Writes OUT/sample.jsonl, OUT/<profile>.tsv (one decision per event) and
# OUT/report.txt, and prints the report.
set -euo pipefail

[ $# -ge 3 ] || { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
src=$1; span=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
snapshot=${SNAPSHOT:-/var/lib/frenometer/wot.tsv}
out=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/strfry-policy-measure.XXXXXX")}
mkdir -p "$out"
sample=$out/sample.jsonl
for p in "$@"; do [ -f "$p" ] || { echo "no such profile: $p" >&2; exit 2; }; done
[ -f "$snapshot" ] || echo "warning: no snapshot at $snapshot; only the allow list is a tier" >&2

until=$(date +%s); since=$(( until - span ))
case $src in
  ssh:*)
    host=${src#ssh:}
    echo "exporting $span s from $host ..." >&2
    # The relay's own binary and config, from the running unit; export walks
    # the created_at index, so the output is already in order.
    ssh -o BatchMode=yes "$host" STRFRY="'${STRFRY:-}'" since=$since until=$until bash -s >"$sample" <<'EOF'
set -euo pipefail
if [ -z "$STRFRY" ]; then
  # "{ path=... ; argv[]=/nix/store/...strfry --config=/nix/store/...json relay ; ... }"
  argv=$(systemctl show -p ExecStart --value strfry | sed -n 's/.*argv\[\]=\([^;]*\) relay *;.*/\1/p' | head -1)
  [ -n "$argv" ] || { echo "can't find strfry's ExecStart on $(hostname)" >&2; exit 1; }
  # As the strfry user, so LMDB's files keep their owner.
  if [ "$(id -u)" = 0 ]; then STRFRY="runuser -u strfry -- $argv"; else STRFRY="doas -n -u strfry $argv"; fi
fi
$STRFRY export --since="$since" --until="$until"
EOF
    ;;
  ws://*|wss://*)
    echo "fetching $span s from $src ..." >&2
    command -v nak >/dev/null || { echo "nak not found (try: nix shell nixpkgs#nak)" >&2; exit 1; }
    bash "$here/fetch.sh" "$src" "$span" "$sample" >&2
    ;;
  *)
    [ -f "$src" ] || { echo "no such sample: $src" >&2; exit 2; }
    # Put it in created_at order (the rate buckets need it), one copy per id.
    jq -r '"\(.created_at)\t\(.id)\t\(tojson)"' "$src" | sort -t$'\t' -k1,1n -k2,2 -u | cut -f3- >"$sample.tmp"
    mv "$sample.tmp" "$sample"
    ;;
esac

bin=$(nix build "$repo#relay-policy" --no-link --print-out-paths)/bin/strfry-policy

{
  events=$(grep -c . "$sample" || true)
  first=$(head -1 "$sample" | jq -r .created_at 2>/dev/null || echo 0)
  last=$(tail -1 "$sample" | jq -r .created_at 2>/dev/null || echo 0)
  printf 'sample: %s events, %s bytes, %s to %s (%s h)\n' "$events" "$(wc -c <"$sample")" \
    "$(date -u -d "@$first" +%FT%TZ)" "$(date -u -d "@$last" +%FT%TZ)" \
    "$(awk -v a="$first" -v b="$last" 'BEGIN{printf "%.1f", (b-a)/3600}')"
  echo "snapshot: $snapshot"
  echo "Per-address limits (ratePerIp, ephemeral) are not tested by a replay."
} >"$out/report.txt"

for p in "$@"; do
  name=$(basename "$p" .json)
  jq --arg f "$snapshot" '.snapshotFile=$f | .dryRun=false | del(.metricsFile)' "$p" >"$out/$name.config.json"
  "$bin" -config "$out/$name.config.json" -replay "$sample" >"$out/$name.tsv" 2>"$out/$name.log"
  # Columns: id kind pubkey class action reason bytes created_at
  awk -F'\t' -v name="$name" '
    BEGIN { split("", rn); split("", kn); split("", pn) }  # arrays, even if nothing is refused
    NR == 1 { next }
    function pct(a, b) { return b ? sprintf("%5.1f%%", 100 * a / b) : "    -" }
    {
      n++; b += $7; ok = ($5 == "accept")
      if (ok) { an++; ab += $7 }
      c = $4; cn[c]++; cb[c] += $7; if (ok) { can[c]++; cab[c] += $7 }
      if (!ok) {
        r = $4 "/" $6; rn[r]++; rb[r] += $7
        if (!((r, $3) in ra)) { ra[r, $3] = 1; rk[r]++ }
        kn[r "\t" $2]++
        if ($6 ~ /^rate/) { pn[$3]++; if (!(($3, $2) in pk)) { pk[$3, $2] = 1; pkinds[$3] = pkinds[$3] " " $2 } }
      }
      # Busiest authors, for sizing rates (ephemeral keys are mostly throwaway: skipped).
      if (c != "ephemeral") {
        un[$3]++; ucl[$3] = c
        if (!(($3, $2) in uk)) { uk[$3, $2] = 1; ukinds[$3] = ukinds[$3] " " $2 }
        w = int($8 / 600); if (++uw[$3, w] > upk[$3]) upk[$3] = uw[$3, w]
        if (!t0 || $8 < t0) t0 = $8; if ($8 > t1) t1 = $8
      }
    }
    END {
      printf "\n== %s\n", name
      printf "accepted %d of %d events (%s), %d of %d bytes (%s)\n", an, n, pct(an, n), ab, b, pct(ab, b)
      printf "\n%-16s %8s %8s %6s %12s %6s\n", "class", "events", "accepted", "", "bytes", ""
      for (c in cn) printf "%-16s %8d %8d %s %12d %s\n", c, cn[c], can[c], pct(can[c], cn[c]), cb[c], pct(cab[c], cb[c]) | "sort -k2,2nr"
      close("sort -k2,2nr")
      printf "\n%-26s %8s %12s %8s\n", "refused: class/reason", "events", "bytes", "authors"
      if (!length(rn)) print "  (none)"
      for (r in rn) printf "%-26s %8d %12d %8d\n", r, rn[r], rb[r], rk[r] | "sort -k2,2nr"
      close("sort -k2,2nr")
      if (length(kn)) {
        printf "\nrefusals by kind (top 15):\n"
        for (k in kn) { split(k, p, "\t"); printf "%8d  %-26s kind %s\n", kn[k], p[1], p[2] | "sort -nr | head -15" }
        close("sort -nr | head -15")
      }
      if (length(pn)) {
        printf "\nrate-limited authors (top 10: refusals, kinds):\n"
        for (a in pn) printf "%8d  %s…  kinds%s\n", pn[a], substr(a, 1, 16), pkinds[a] | "sort -nr | head -10"
        close("sort -nr | head -10")
      }
      h = (t1 - t0) / 3600; if (h < 1/60) h = 1/60
      printf "\nbusiest authors (top 10; peak = most events in one 10-minute window):\n"
      printf "%8s %8s %6s  %-17s %-14s %s\n", "events", "per min", "peak", "pubkey", "class", "kinds"
      for (a in un) printf "%8d %8.1f %6d  %s…  %-14s%s\n", un[a], un[a] / (h * 60), upk[a], substr(a, 1, 16), ucl[a], substr(ukinds[a], 1, 40) | "sort -nr | head -10"
      close("sort -nr | head -10")
    }' "$out/$name.tsv" >>"$out/report.txt"
done

cat "$out/report.txt"
echo >&2; echo "files in $out" >&2
