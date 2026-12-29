# strfry-policy example profiles

`public.json` and `community.json` are the two profiles of `services.nixRelay.writePolicy.profile`. The module reads
its defaults from these files. What they allow and how to tune them: [docs/write-policy.md](../../../../../docs/write-policy.md).

The scripts measure a relay from your own machine and change nothing on it. Run one without arguments for its usage.

| Script | What it does |
|---|---|
| `measure.sh` | replays a sample of stored events through profiles: what each accepts and refuses |
| `assess.sh` | lists what strangers send to people in the web of trust, in a `measure.sh` folder |
| `reports.sh` | collects NIP-56 reports and ranks the reported keys |
| `signals.sh`, `fetch.sh` | used by the others: look up authors' relay lists and zaps, page through a relay |

They need `jq`, `nix`, and `nak` for relays given as `wss://`. Set `SNAPSHOT` to your web of trust snapshot.

- A replay needs events in `created_at` order. `strfry export` and `fetch.sh` give that; `measure.sh` sorts files.
- In your own scripts, give `nak req` a `</dev/null`, or it waits for a filter on stdin.
- Event content is untrusted text.
