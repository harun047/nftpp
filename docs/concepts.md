# How nftables works

What you need to know about nftables to use nftpp well. Each section shows the idea in nft
syntax and in nftpp. For the methods themselves, see the [API reference](api/README.md).

## The packet path

Netfilter gives the kernel's network stack five **hooks**: points where your chains can see
packets.

```
incoming ─► Prerouting ─► routing ─┬─► Input ─► this machine
                                   │                │
                                   │             Output
                                   │                │
                                   │             routing
                                   │                │
                                   └─► Forward ─────┴─► Postrouting ─► outgoing
```

- **Prerouting:** every incoming packet, before the kernel decides where it goes.
- **Input:** packets for this machine.
- **Forward:** packets passing through this machine (a router).
- **Output:** packets this machine sends.
- **Postrouting:** every outgoing packet, after routing.

A typical host firewall filters in Input. A router filters in Forward, and does NAT in
Prerouting and Postrouting.

## Tables and families

A **table** holds chains. It has a name and a **family**, and both together identify it:
`ip fw` and `inet fw` are two different tables.

The family decides which packets reach the table:

| Family | Packets |
|---|---|
| `Family::Ip` | IPv4 |
| `Family::Ip6` | IPv6 |
| `Family::Inet` | both |

With `inet`, one table covers both protocols, so rules that don't involve an address
(ports, interfaces, conntrack, marks) are written once:

```cpp
Table fw("fw", Family::Inet);
input.rule().match_dport(22, L4Proto::TCP).accept();   // IPv4 and IPv6
```

### Table family and address family

Two different things are called "family":

- the **table's** family decides which packets enter the table;
- an **address's** family (IPv4 or IPv6) decides which packets one rule applies to.

An IPv4 packet can never come from `fd00::1`, so a rule with an address applies to one
protocol only. In an `inet` table, nftpp adds that check for you:

```cpp
input.rule().match_src_addr("10.0.0.0/8").accept();   // only IPv4 packets
input.rule().match_src_addr("fd00::/64").accept();    // only IPv6 packets
```

An address that can never match its table, such as an IPv6 NAT target in an `ip` table,
throws `std::invalid_argument` while you build the rule.

## Base chains and regular chains

A **base chain** is attached to a hook, so packets pass through it. A **regular chain** isn't
attached to anything: it only runs when another chain jumps to it. nftpp creates regular
chains until you call `make_base()`.

```
nft:    chain input { type filter hook input priority filter; policy drop; }
nftpp:  input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop});
```

| Setting | Decides |
|---|---|
| **type** | what the chain may do: `Filter` (accept or drop), `Nat` (translate addresses), `Route` (reroute after a mark change) |
| **hook** | where packets enter it |
| **priority** | the order among chains on the **same** hook: the lowest number runs first |
| **policy** | what happens to a packet that no rule decided on: `Accept` (the default) or `Drop` |

Priorities are plain numbers, so offsets work: `Priority::Filter + 10` runs just after the
usual filter chains.

### `accept` isn't final; `drop` is

When several base chains share a hook, a packet goes through all of them in priority order.
`accept` only ends the **current** chain: the next chain on the hook still sees the packet,
and can drop it. `drop` ends everything.

```
chain a { type filter hook output priority 0;  accept }
chain b { type filter hook output priority 10; meta l4proto icmp drop }
```

A ping here is **blocked**: chain `a` accepts it, then chain `b` drops it. (Tested: `a`'s
counter shows the pings accepted, `b`'s shows them dropped.) So to let something through,
every base chain on that hook must allow it.

## Rules

A rule is a list of **matches** followed by a **verdict**:

```
nft:    tcp dport 22 ct state new accept
nftpp:  rule.match_dport(22, L4Proto::TCP).match_ct_state(CtState::New).accept();
```

- Matches are ANDed, in order. The first one that fails ends the rule, and the packet goes on
  to the next rule.
- If every match succeeds, the verdict is applied: `accept`, `drop` or `reject`. A rule
  without a verdict (for example one that only sets a mark) lets the packet continue to the
  next rule.
- If no rule decides, the chain's policy does.

Order matters: put the rules that match most traffic (usually
`ct state established,related accept`) first.

## Connection tracking

Conntrack follows **connections**, not single packets. Every packet gets a **state**:

| `CtState` | Meaning |
|---|---|
| `New` | starts a new connection |
| `Established` | part of a connection that has seen traffic in both directions |
| `Related` | starts a connection related to an existing one: FTP data, or an ICMP error about one |
| `Invalid` | conntrack couldn't classify it |
| `Untracked` | exempted from tracking |

This makes a stateful firewall short: allow replies to what you started, then decide only
about new connections.

```cpp
input.rule().match_ct_state(CtState::Established | CtState::Related).accept();
input.rule().match_ct_state(CtState::Invalid).drop();
input.rule().match_dport(22, L4Proto::TCP).accept();   // new SSH connections
```

A packet is in exactly one state. **Status** bits (`CtStatus`) are different: they describe
the connection, several can be set at once, for example `CtStatus::DNAT` for a connection
whose destination was translated.

## NAT

NAT rewrites addresses or ports, in chains of type `Nat`:

| | Rewrites | Hook | nftpp |
|---|---|---|---|
| DNAT | the destination: port forwarding | Prerouting (Output for local traffic) | `dnat("10.0.0.5:8080")` |
| SNAT | the source: sharing one public address | Postrouting | `snat("203.0.113.1")` |
| Masquerade | the source, to the outgoing interface's address | Postrouting | `masquerade()` |

DNAT happens before routing, so the kernel routes the packet to its new destination. SNAT
happens after routing, once the outgoing interface is known.

### Only the first packet of a connection

NAT chains see **only the first packet** of each connection. Conntrack remembers the
translation and applies it to every later packet, in both directions, without running the
chain again. (Tested: during four pings, a NAT chain counted 1 packet while a filter chain on
the same hook counted 8.)

So a NAT rule can't treat packets of one connection differently, and changing NAT rules
doesn't affect connections that already exist.

NAT chains only run for packets conntrack tracks. Any `dnat`, `snat`, `masquerade` or
`ct` rule switches tracking on, so this only shows when you test with a NAT chain that has no
NAT rule yet: it sees nothing at all.

### Which family

The kernel's NAT needs to know whether it rewrites IPv4 or IPv6. nftpp works it out as nft
does:

- **With an address**, from the address. In an `inet` table, `dnat("10.0.0.5")` handles IPv4
  connections; add a second rule, such as `dnat("[fd00::5]")`, for IPv6.
- **Port only** (`dnat(":8080")`), from the table: IPv4 in `ip`, IPv6 in `ip6`, both in `inet`.

## Marks

A **mark** is a 32-bit number that rules can set and match. It doesn't leave the machine; it
connects rules to each other and to policy routing (`ip rule add fwmark ...`).

| | Lives on | nftpp |
|---|---|---|
| packet mark | one packet | `match_mark`, `set_mark`, `set_mark_bits` |
| connection mark | the connection: every packet of it sees it | `match_ct_mark`, `set_ct_mark`, `set_ct_mark_bits` |

The usual pattern marks a connection once, then copies the mark to each of its packets:

```cpp
pre.rule().match_ct_state(CtState::New).match_iifname("wan1").set_ct_mark(1);
pre.rule().restore_mark();   // packet mark = connection mark
```

A **mask** selects bits, so several independent marks can share the 32 bits:
`set_mark_bits(0x10, 0xf0)` changes bits 4-7 and keeps the rest.

## Transactions

A `Batch` call is one **transaction**: the kernel applies all of it or none of it. If one rule
is rejected, nothing changes, and `BatchError` lists what was rejected. There is never a
half-applied firewall.

`commit()` **adds** to what the kernel has, so committing the same table twice duplicates its
rules. `replace()` deletes and recreates the table in one transaction, so running your program
again gives the same result. It's usually what you want.

### Handles

The kernel gives every rule a **handle**, a number, and deletes single rules only by handle
(`nft -a list ruleset` shows them). nftpp learns the handles only if you ask, with
`Echo::Handles`, because that makes the kernel send a reply per rule:

```cpp
batch.replace(fw, Echo::Handles);
batch.remove(ssh_rule);   // needs ssh_rule.handle()
```

Handles count per table and start again when a table is recreated, so nftpp forgets them
whenever their table is replaced or removed.

## Reading a rule's expressions

The kernel doesn't know `tcp dport 22`. A rule reaches it as a list of small
**expressions** working on **registers** (scratch slots). nft and nftpp both translate to
them, and `std::cout << rule` shows the result, in the same format as `nft --debug=netlink`:

```cpp
rule.match_dport(22, L4Proto::TCP).accept();
std::cout << rule;
```

```
inet fw input
  [ meta load l4proto => reg 1 ]                        ← the transport protocol into reg 1
  [ cmp eq reg 1 0x00000006 ]                           ← is it 6 (TCP)? if not, stop
  [ payload load 2b @ transport header + 2 => reg 1 ]   ← 2 bytes at offset 2: the dport
  [ cmp eq reg 1 0x00001600 ]                           ← is it 22?
  [ immediate reg 0 accept ]                            ← reg 0 holds the verdict
```

| Expression | Does |
|---|---|
| `meta load` | loads packet metadata: protocol, interface, mark, ... |
| `payload load` | loads bytes from a packet header |
| `ct load` | loads conntrack data: state, status, mark, ... |
| `cmp` | compares a register; if false, the rule stops |
| `bitwise` | `(reg & mask) ^ xor`, see below |
| `immediate` | puts a constant in a register; in reg 0, a verdict |

### Byte order

Packet headers are big-endian: port 22 is the bytes `00 16`. The dump prints each register as
a little-endian 32-bit number on most machines, so the bytes appear reversed: `0x00001600`.
The same goes for addresses: `10.0.0.0` is the bytes `0a 00 00 00`, printed `0x0000000a`.

### Bitwise: `(reg & mask) ^ xor`

One operation does everything with bits. Per bit:

| mask bit | xor bit | result |
|---|---|---|
| 1 | 0 | keep the bit |
| 0 | 0 | clear it |
| 0 | 1 | set it |
| 1 | 1 | flip it |

Some examples from nftpp:

```
match_ct_state(CtState::Established | CtState::Related)
  [ ct load state => reg 1 ]
  [ bitwise reg 2 = ( reg 1 & 0x00000006 ) ^ 0x00000000 ]   ← keep only those two bits
  [ cmp neq reg 2 0x00000000 ]                              ← is either set?

match_src_addr("10.0.0.0/8")
  [ payload load 4b @ network header + 12 => reg 1 ]        ← the source address
  [ bitwise reg 1 = ( reg 1 & 0x000000ff ) ^ 0x00000000 ]   ← keep the first byte (the /8)
  [ cmp eq reg 1 0x0000000a ]                               ← is it 10?

set_mark_bits(0x10, 0xf0)
  [ meta load mark => reg 1 ]
  [ bitwise reg 1 = ( reg 1 & 0xffffff0f ) ^ 0x00000010 ]   ← clear bits 4-7, then set 0x10
  [ meta set mark with reg 1 ]
```

When a rule doesn't do what you expect, compare `std::cout << rule` with
`nft --debug=netlink add rule ...` for the same rule in nft syntax. If they differ, the
difference is the bug. To try it without touching your firewall:

```sh
unshare -rn sh -c 'nft add table inet t; nft add chain inet t c;
                   nft --debug=netlink add rule inet t c tcp dport 22 accept'
```
