#!/usr/bin/env bash
# Fetch "real user" signals for assess: kind 0 and 10002 by the given authors,
# and zap receipts (9735) naming them as sender (#P).
#
#   signals.sh AUTHORS.txt SOURCE [SOURCE ...] > context.jsonl
#
# AUTHORS.txt  one hex pubkey per line (assess -authors)
# SOURCE       ssh:HOST  the relay's own database: `strfry scan` over ssh,
#                        read-only (root, or doas to the strfry user, or set
#                        STRFRY to the remote command), as measure.sh does
#              wss://R   any relay, with nak; profiles and relay lists are on
#                        indexers such as wss://purplepag.es, zap receipts on
#                        the big relays (damus, nos.lol, primal)
#
# Asks in batches of 100 authors and prints each event once.
set -euo pipefail

[ $# -ge 2 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
authors=$1; shift
[ -f "$authors" ] || { echo "no such file: $authors" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/signals.XXXXXX")
trap 'rm -rf "$work"' EXIT
split -l 100 "$authors" "$work/batch."

# One filter pair per batch, as JSON lines.
for b in "$work"/batch.*; do
  jq -Rsc 'split("\n") | map(select(length == 64)) | {kinds: [0, 10002], authors: .}' "$b"
  jq -Rsc 'split("\n") | map(select(length == 64)) | {kinds: [9735], "#P": .}' "$b"
done >"$work/filters.jsonl"

# Runs on the relay host: the relay's own strfry binary and config, from the
# running unit, as the strfry user so LMDB's files keep their owner. Reads
# filters, one per line, after the script on stdin.
cat >"$work/remote.sh" <<'REMOTE'
set -euo pipefail
if [ -z "$STRFRY" ]; then
  argv=$(systemctl show -p ExecStart --value strfry | sed -n 's/.*argv\[\]=\([^;]*\) relay *;.*/\1/p' | head -1)
  [ -n "$argv" ] || { echo "can't find strfry's ExecStart on $(hostname)" >&2; exit 1; }
  if [ "$(id -u)" = 0 ]; then STRFRY="runuser -u strfry -- $argv"; else STRFRY="doas -n -u strfry $argv"; fi
fi
while IFS= read -r f; do $STRFRY scan "$f" </dev/null; done; exit
REMOTE

for src in "$@"; do
  case $src in
    ssh:*)
      host=${src#ssh:}
      echo "scanning $host ($(wc -l <"$work/filters.jsonl") filters) ..." >&2
      # bash reads a piped script line by line, so the loop's read gets the
      # filter lines that follow it.
      cat "$work/remote.sh" "$work/filters.jsonl" |
        ssh -o BatchMode=yes "$host" STRFRY="'${STRFRY:-}'" bash -s
      ;;
    ws://*|wss://*)
      command -v nak >/dev/null || { echo "nak not found (try: nix shell nixpkgs#nak)" >&2; exit 1; }
      echo "asking $src ..." >&2
      while IFS= read -r f; do
        # nak reads the filter from stdin; a relay that never sends EOSE is cut at 60 s.
        timeout 60 nak req "$src" <<<"$f" 2>/dev/null || true
      done <"$work/filters.jsonl"
      ;;
    *) echo "unknown source: $src" >&2; exit 2 ;;
  esac
done | jq -rc 'select(.id) | "\(.id)\t\(tojson)"' | sort -t$'\t' -k1,1 -u | cut -f2-
