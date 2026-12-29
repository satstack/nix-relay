# nix-relay

A NixOS flake for running a public [Nostr](https://nostr.com) relay.

[strfry](https://github.com/hoytech/strfry) is the relay. nix-relay packages it and adds what a
public relay needs around it: TLS and routing, spam and crawler limits, disk budgeting, web pages,
media hosting and metrics. Each part is a NixOS option, off until you turn it on.

## Features

- **strfry 1.1.3 behind Caddy**, with NIP-05, page-cache protection, and a compaction job that takes
  the relay down for a few seconds. ([strfry](docs/strfry.md))
- **Write policy**: rate, size and byte limits by web of trust, and rules against reply spam.
  ([write policy](docs/write-policy.md))
- **Read gate**: NIP-42 AUTH, limits on firehoses and crawlers, a connection cap, load shedding, and
  an AUTH-only entrance for Tor. ([read-gate](docs/read-gate.md))
- **Metered kinds**: readers of the kinds you choose pay by the megabyte with Cashu ecash.
  ([metering](docs/ecash.md))
- **Retention**: deletes by who wrote an event, its kind and its age, to fit a disk budget, while the
  relay runs. ([retention](docs/retention.md))
- **Web pages**: relay info, policies generated from your config, a status page, a web of trust
  lookup, and long-form publications with RSS and podcast feeds. ([relay-web](docs/relay-web.md))
- **Blossom media server** with upload quotas by web of trust. ([Blossom](docs/blossom.md))
- **Prometheus metrics** and a Grafana dashboard. ([dashboard](docs/dashboard.md))

The parts that can refuse or delete something start in a dry run, so you can see what they would do
first.

## Quick start

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    nix-relay.url = "github:satstack/nix-relay/v0.2.0";
  };

  outputs = { nixpkgs, nix-relay, ... }: {
    nixosConfigurations.relay = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        nix-relay.nixosModules.default
        {
          networking.firewall.allowedTCPPorts = [ 80 443 ];
          services.caddy.enable = true;
          services.nixRelay = {
            enable = true;
            relayName = "relay.example.com";
            relayInfo = {
              description = "A public Nostr relay.";
              pubkey = "<your pubkey, 64 hex characters>";
              contact = "admin@example.com";
            };
          };
        }
      ];
    };
  };
}
```

That is a working relay that accepts everything. [Getting started](docs/getting-started.md) goes from
there to one that can face the public.

## Documentation

| Page | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Install, check, turn on the protections in order; ports, units, backups, updates |
| [strfry](docs/strfry.md) | The relay itself: settings, Caddy, NIP-05, memory, command line, your own write policy script |
| [Web of trust](docs/wot.md) | Tiers, the snapshot file, allow and deny lists |
| [Write policy](docs/write-policy.md) | Who may publish what, tuning, measuring a change |
| [read-gate](docs/read-gate.md) | Who may read how much, Tor, connection cap, metrics |
| [Metering](docs/ecash.md) | Charging readers with ecash, and the payment protocol |
| [Retention](docs/retention.md) | What is kept and for how long, compaction |
| [relay-web](docs/relay-web.md) | The relay's web pages |
| [Blossom](docs/blossom.md) | Media server, upload quotas, pruning |
| [Dashboard](docs/dashboard.md) | Grafana dashboard and the labels it expects |

Every option has a description in [`modules/`](modules).

## Packages

`packages.<system>` has `strfry` (the default), `relay-policy`, `relay-web`, `blossom-server`, `deno`
and `grafana-dashboards`. `x86_64-linux` is what is tested. All but `blossom-server` are also defined for
`aarch64-linux`, untested.

## Status

Version 0.2.0 ([release notes](docs/releases/0.2.0.md)). It runs public relays today, but options may still change between
0.x versions.

## License

[0BSD](LICENSE): do what you like with it, no attribution needed.

The patches are the exception, because they change other people's code and follow its license: those
for strfry (`packages/strfry-*.patch`) are GPL-3.0, and the one for blossom-server
(`packages/blossom-server/`) is MIT. The programs this flake builds keep their own licenses.
