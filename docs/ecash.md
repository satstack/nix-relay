# Metering

read-gate can charge people for reading some kinds of events. They pay ahead with a [Cashu](https://cashu.space) token
over the relay's own websocket: no account, no invoice, no web shop. Keys in a [tier](wot.md) read free, and
publishing is free for everyone.

## Why you might

Some apps use relays to pass messages between devices: call setup, playback sync, update notices. These are ephemeral, so
they cost no storage, but every one goes out to everyone listening. On a public relay a few such apps can be most of the
traffic.

**Few, if any, clients can pay a relay today.** In practice, metering a kind turns it off for people outside your web of
trust, and tells them why. If you only want the traffic gone, that may be enough. Don't expect income.

Don't meter kinds people need to log in or be paid, such as 24133 (remote signers) and 23194 to 23197 (wallets), or 21059
(ephemeral gift wraps), which carry calls the relay can't tell apart.

## Setting it up

```nix
services.nixRelay = {
  readGate.metered = {
    enable = true;
    dryRun = false;                                 # default true: count only, take no payment
    kinds = [ 25050 21421 29333 ];                  # default; choose your own
    bytesPerSat = 64 * 1024 * 1024;                 # default: 1 sat for 64 MiB
    mint = "https://mint.minibits.cash/Bitcoin";    # default
  };
  web.enable = true;                                # its /metering page explains it to users
};
```

1. **Choose kinds** from your own numbers: `topk(10, sum by (kind) (rate(nostr_events_total[1d])))` shows the busiest. The
   defaults are WebRTC signalling, a music app's device sync, and an updater's heartbeats.
2. **Run it dry first.** `read_gate_metered_bytes_total{outcome="withheld"}` is what charging would hold back.
   Once you charge, it only counts what strfry still sent, so expect it to fall to almost nothing.
3. **Turn relay-web on** no later than charging, since refusals link to its page.
4. **Back up `/var/lib/private/read-gate`.** See below.
5. **Pay a sat yourself**, with the example on `/metering`, and see it in `read_gate_metered_sats_total`.
6. **Watch for retry loops** in the first hours: `read_gate_metered_refused_total{at="req"}` growing much faster than
   `read_gate_metered_told_total` means clients ask again at once.

`dryRun = true` turns charging off again. Balances are kept meanwhile.

## The money

`/var/lib/private/read-gate`, readable by root only, holds two files:

- **`tokens.txt`** is what you collected, one token per line. **Anyone who has the file can spend it.** To cash in, move
  the file away and redeem each line in a Cashu wallet, for example with `cdk-cli receive`. read-gate starts a new file at the
  next payment.
- **`credits.json`** is what your customers have left. It holds hashes, not tokens.

Until you redeem a token, the mint holds the sats behind it. A mint can disappear, so redeem often and choose one you
trust. read-gate takes tokens from the configured mint only and never contacts another.

If the log says `money received is only in memory`, read-gate can't write `tokens.txt`. Fix that **before** restarting it.

A mint's fee, if it has one, comes out of the customer's credit.

## Protocol

For client developers. The same information, with your relay's price and mint, is on `/metering`.

| Client sends | Relay answers |
|---|---|
| `["PAY"]` | `["PAY-TERMS", {"kinds":[25050],"metric":"bytes","step_size":67108864,"price_per_step":["cashu","1","sat","<mint>"],"left":0}]` |
| `["PAY","cashuB…"]` | `["PAY-OK", {"allotment":67108864,"left":67108864}]` or `["PAY-ERROR", {"code":"…","message":"…"}]` |

`allotment` is what this token bought, and `left` what remains of it. In `PAY-TERMS`, `left` is the connection's total. A
byte is a byte of an event message before compression, and is charged once it is written to the client.

**The token is the receipt.** After a dropped connection, or on another device, send the same token again to go on with
what is left. It is never charged twice. Connections can share a token, and one connection can use ten. Credit doesn't expire and
is good on this relay only.

A subscription to metered kinds without credit gets `CLOSED` with `blocked:`, first with the price and a link, afterwards only
`blocked: metered kind`. One that names other kinds too gets the first message as a `NOTICE` and stays open.

| `code` | Meaning |
|---|---|
| `payment-error-token-spent` | already spent elsewhere, or used up here |
| `payment-error-invalid-token` | not a `cashuB` token in sats, or the mint rejects it |
| `payment-error-mint-not-accepted` | from another mint |
| `payment-error-below-swap-fee` | the mint's fee would take all of it |
| `payment-error-mint-unreachable` | not spent; try later |
| `payment-outcome-unknown` | no clear answer from the mint; send the same token again |
| `mint-rate-limited` | too many payments, or too many failed ones |
| `payment-processing-failed` | anything else; the message says what |
| `payment-not-needed` | nothing is charged for: a dry run, or a key in a tier |

The messages follow [TollGate](https://github.com/OpenTollGate/tollgate), which sells network access the same way.
