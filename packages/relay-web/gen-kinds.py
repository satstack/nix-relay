#!/usr/bin/env python3
"""Write kinds.tsv (kind number, name) from nostr-protocol/registry-of-kinds.

    ./gen-kinds.py registry-of-kinds/schema.yaml > kinds.tsv

Reads only the top-level `kinds:` map's numbers and descriptions, so it needs
no YAML library. relay-web embeds the result to name kinds on /status.
"""
import re
import sys

src = open(sys.argv[1], encoding="utf-8").read().splitlines()
out, kind, inside = [], None, False
for line in src:
    if line.startswith("kinds:"):
        inside = True
        continue
    if inside and line and not line.startswith(" "):
        break
    if not inside:
        continue
    m = re.match(r"^  (\d+):\s*$", line)
    if m:
        kind = int(m.group(1))
        continue
    m = re.match(r"^    description:\s*(.+?)\s*$", line)
    if m and kind is not None:
        name = m.group(1).strip("'\"").replace("\t", " ")
        out.append((kind, name))
        kind = None
# Registry names that mislead about what relays carry. 25050 is "Call Offer"
# there, from Amethyst's NIP-AC, which only sends it inside 21059 gift wraps;
# bare 25050 on relays is other apps' WebRTC signaling.
FIXES = {25050: "WebRTC Signaling"}
out = [(k, FIXES.get(k, n)) for k, n in out]
# Busy kinds the registry lacks, named by their apps.
EXTRA = {21421: "OpenTune Connect", 29333: "AndroPack"}
out += [(k, n) for k, n in EXTRA.items() if k not in dict(out)]

print("# kind\tname, from nostr-protocol/registry-of-kinds (gen-kinds.py)")
for k, n in sorted(out):
    print(f"{k}\t{n}")
