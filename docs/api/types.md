# Types

`#include <nftpp/types.hpp>`

Each kind of value has its own type, so mixing them up is a compile error. For example, a
connection-tracking *status* passed where a *state* is expected, or a plain number:

```cpp
rule.match_ct_state(CtState::New);          // OK
rule.match_ct_state(CtStatus::SeenReply);   // error: wrong type
rule.match_ct_state(8);                     // error: not a CtState
```

The table and chain types (`Family`, `ChainType`, `Hook`, `Priority`, `Policy`) are on
[table.md](table.md) and [chain.md](chain.md). `NatFlag` and `PortRange` are on [nat.md](nat.md).

## Combining flags

`CtState`, `CtStatus` and `NatFlag` are sets of bits. Combine values of the **same** type with
`|` or `|=`:

```cpp
CtState s = CtState::Established | CtState::Related;
NatFlag f = NatFlag::Persistent;
f |= NatFlag::Random;

CtState::New | CtStatus::Assured;   // error: different types
L4Proto::TCP | L4Proto::UDP;        // error: L4Proto is one choice, not a set
```

## CtState

What `ct state` matches. A connection is in exactly one state.

| Value | Meaning |
|---|---|
| `New` | first packet of a new connection |
| `Established` | part of a connection that has seen traffic both ways |
| `Related` | a new connection tied to an existing one (FTP data, ICMP errors) |
| `Invalid` | doesn't fit any connection; usually dropped |
| `Untracked` | connection tracking was turned off for this packet |

## CtStatus

What `ct status` matches. A connection can have several at once.

| Value | Meaning |
|---|---|
| `Expected` | expected by a helper (e.g. FTP) |
| `SeenReply` | a reply has been seen |
| `Assured` | the connection is established and won't be dropped early |
| `Confirmed` | the connection entry is in the table |
| `SNAT` | the source was translated |
| `DNAT` | the destination was translated |

## BitMatch

How `match_ct_state` and `match_ct_status` compare the given bits.

| Value | Matches when |
|---|---|
| `Any` | at least one of the bits is set (the default) |
| `All` | every one of the bits is set |
| `None` | none of the bits is set |

## CtDirection

| Value | Packets |
|---|---|
| `Original` | from the side that opened the connection |
| `Reply` | from the other side |

## L4Proto

`TCP`, `UDP`, `DCCP`, `SCTP`, `UDPLITE`: the protocols that have ports.

## Limit, LimitType, Per

The rate for [`match_limit` and `match_limit_over`](rule.md#rate-limiting): `Limit{.rate = 10,
.per = Per::Minute}`. `LimitType` is `Packets` or `Bytes`; `Per` is `Second`, `Minute`, `Hour`,
`Day` or `Week`.
