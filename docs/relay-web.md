# relay-web

`web` gives the relay its own web pages in place of strfry's stock page. Nostr clients aren't affected: websockets and
NIP-11 still go to the relay, and only ordinary page requests come here.

```nix
services.nixRelay.web = {
  enable = true;
  theme = { accent = "#f7931a"; accent2 = "#8b5cf6"; };
  admin = {
    notice = "Maintenance **Sunday 01:00 UTC**, about five minutes.";
    support.lightning = "tips@example.com";
  };
};
```

What pages there are follows from what you run:

| Page | Shows | There when |
|---|---|---|
| `/` | relay info | always |
| `/apps` | tiles for other services | always |
| [`/policies`](#policies) | the rules in force | a policy module is on, or you wrote an `intro` |
| [`/status`](#status) | charts of the last days | `prometheus.enable` |
| [`/wot`](#web-of-trust) | look up a key | `writePolicy` has a snapshot |
| [`/metering`](#metering) | what costs money and how to pay | [metering](ecash.md) charges |
| your own | markdown, publications | you add them |

There is no database and nothing to back up. The pages work without JavaScript, load nothing from third parties except images,
and are dark unless the visitor switches (`theme.defaultMode`). The config is checked when the system is built.

## Relay info

The front page shows the relay's NIP-11 document as clients see it, every address including the onion, and:

- `admin.admins`: keys shown with their profiles, read from the relay. Defaults to `operators`. A profile appears once the admin's
  kind 0 is on this relay.
- `admin.contact`: a list of `{ label; value; url; }`. Defaults to `relayInfo.contact`.
- `admin.notice`: markdown at the top of the page, for maintenance and incidents.
- `admin.support.lightning`: a lightning address.

## Apps and pages

```nix
services.nixRelay.web = {
  apps = [ { name = "Grafana"; url = "https://grafana.example.com"; description = "Dashboards"; } ];
  pages = [ { path = "/about"; title = "About"; file = ./about.md; } ];
};
```

[Blossom](blossom.md) on the same host gets a tile by itself (`autoApps`). Pages are linked in the header in the order given.
HTML in markdown is dropped.

## Policies

`/policies` states the write policy, read-gate's limits and retention in words and exact numbers, generated from the same settings
the services run on. Rules in a dry run are marked "Measured, not enforced". It doesn't show who is on your allow or deny
list.

`policies.intro` puts your own markdown above that: terms, how to reach you, takedown requests.

## Status

`/status` reads the host's Prometheus, by default the one `services.nixRelay.prometheus` runs. The module adds scrape jobs for
read-gate and, if [its metrics file is set up](write-policy.md#metrics), the write policy. Choose panels with `status.panels`:

| Panel | Shows |
|---|---|
| `kinds` | the ten most common kinds stored, 7 days |
| `connections` | authenticated connections by tier, 7 days |
| `decisions` | events accepted and refused, by rule, 7 days |
| `events`, `served` | events stored and data sent per day, 14 days |
| `bulk` | bulk reads by class, 7 days |

A panel without data is left out. Figures run an hour behind on purpose, and there is no load, memory or live traffic, so the page
doesn't tell an attacker how an attack is going. Visitors never reach Prometheus: the page is refreshed every
`status.cacheSeconds` (300).

Prometheus keeps 15 days by default, which is enough for these.

## Web of trust

`/wot` tells anyone whether a key is in your [web of trust](wot.md), why, and what this relay gives it: publishing limits, reading,
retention, and the Blossom quota if Blossom runs here. Refusals from those services link to it.

- Anyone can look up any key, blocked ones included. If you don't want that, set `wot.enable = false`.
- `wot.cadence` is how the page says the snapshot is rebuilt, "about once a quarter" by default. Set it to what you do.

## Metering

`/metering` explains the [metered kinds](ecash.md) to users and developers: which they are, the price, and an example to copy.

## Publications

A publication shows one author's long-form posts (kind 30023) as a site: an index, a page per issue, RSS, and a podcast feed if the
issues have audio. It reads them live from the relay, so publishing to the relay is all it takes.

```nix
services.nixRelay.web = {
  publications.weekly = {
    title = "The Weekly";
    author = "npub1…";
    dPrefix = "weekly-";                     # only posts whose d tag starts with this
    podcast = true;                          # default false
  };
  home = "publication:weekly";               # make it the front page; relay info moves to /relay
};
```

It lives at `/weekly/`, an issue at `/weekly/<rest of the d tag>/`, and the feeds at `/weekly/feed.xml` and
`/weekly/podcast.xml`. **Don't change `path` once a feed is out**: podcast apps would lose it.

What it reads:

| Kind | Used for |
|---|---|
| 30023 | the issue: `title`, `summary`, `published_at`, `t` tags, and audio from an `imeta` tag |
| 54 | the episode, tied to the issue by an `a` tag: chapters, transcript, image |
| 10154 | the show: title, description, image, website |
| 5 | deletions |

An issue is in the podcast feed only if its audio has a `size`. Chapters are Podcasting 2.0 JSON at a
[Blossom](blossom.md) URL, and are used only if the file matches the hash in the URL. Feed GUIDs come from the events' `i`
tags.

`nostr:` links go to `nostrViewer`, njump.me by default.

## Changing the pages

`packages/relay-web/dev.sh` runs the pages on `http://127.0.0.1:8090` and reloads the browser as you edit. It copies
`dev.example.json` to `dev.json` the first time; point `strfry` in it at your own relay.
