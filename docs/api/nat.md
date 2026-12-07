# NAT

`#include <nftpp/rule.hpp>`

NAT rules go in a chain made with `ChainType::Nat`. Only the first packet of a connection goes
through it; the kernel applies the same translation to the rest of the connection.

```cpp
Chain &pre = t.chain("prerouting");
pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat, std::nullopt});
pre.rule().match_dport(80, L4Proto::TCP).dnat("10.0.0.5:8080");

Chain &post = t.chain("postrouting");
post.make_base({ChainType::Nat, Hook::Postrouting, Priority::SrcNat, std::nullopt});
post.rule().match_oifname("wan0").masquerade();
```

## dnat, snat

```cpp
Rule &dnat(std::string_view spec);
Rule &dnat(const NatTarget &target);
Rule &snat(std::string_view spec);
Rule &snat(const NatTarget &target);
```

- `dnat` rewrites the destination. Use it in `Prerouting` or `Output`.
- `snat` rewrites the source. Use it in `Postrouting` or `Input`.

The string form takes the text nft writes after `dnat to` / `snat to`. Both forms check the
target and throw `std::invalid_argument` if it is bad.

## masquerade

```cpp
Rule &masquerade();
Rule &masquerade(std::string_view spec);        // the text nft writes after "masquerade"
Rule &masquerade(const MasqOptions &options);
```

`snat` to whatever address the outgoing interface has. Use it in `Postrouting`, for interfaces
whose address changes (DHCP, PPP).

| nft | nftpp |
|---|---|
| `masquerade` | `.masquerade()` |
| `masquerade to :1024-65535` | `.masquerade(":1024-65535")` |
| `masquerade to :1024-65535 fully-random` | `.masquerade(":1024-65535 fully-random")` |
| `masquerade random,persistent` | `.masquerade("random,persistent")` |

The struct form names the same options:

```cpp
post.rule().match_oifname("wan0").match_proto(L4Proto::TCP)
    .masquerade({.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom});
```

Masquerade has no address. A string with one, such as `"10.0.0.1"`, throws
`std::invalid_argument`: for a fixed address, use `snat`. A port range needs a protocol match
before it, as in nft.

## Target strings

| String | Meaning |
|---|---|
| `"10.0.0.5"` | address |
| `"10.0.0.5:8080"` | address and port |
| `"10.0.0.5-10.0.0.9"` | address range |
| `"10.0.0.5:8000-8100"` | address and port range |
| `"10.0.0.5-10.0.0.9:8000-8100"` | both ranges |
| `":8080"` | port only, keep the address |
| `"fd00::5"`, `"fd00::5-fd00::9"` | IPv6 address or range |
| `"[fd00::5]:8080"`, `"[fd00::5-fd00::9]:8000-8100"` | IPv6 with a port: brackets required |

- Without brackets, an IPv6 string is all address: `"fd00::5:80"` is the address `fd00::5:80`,
  not port 80.
- Flags go after a space, comma-separated: `"10.0.0.5 persistent,random"`.

Rejected: ports of 0, ranges that run backwards, ranges mixing IPv4 and IPv6, brackets around
an IPv4 address, and `random` together with `fully-random`.

## NatTarget

```cpp
struct NatTarget {
    std::optional<std::string> addr_min;   // empty = keep the address
    std::optional<std::string> addr_max;   // empty = single address
    std::optional<PortRange>   ports;      // empty = keep the port
    NatFlag                    flags = NatFlag::None;
    std::optional<Family>      family;     // set by validate(): Family::Ip or Family::Ip6

    static NatTarget parse(std::string_view spec);   // string -> checked target
    void validate();                                 // checks the fields, sets family
};

struct PortRange {
    PortRange(uint16_t port);                 // one port
    PortRange(uint16_t lo, uint16_t hi);      // lo..hi, inclusive
};
```

The struct form, for when the values are already separate:

```cpp
rule.dnat({.addr_min = "10.0.0.5", .ports = PortRange{8080}});
rule.snat({.addr_min = "fd00::5", .flags = NatFlag::Persistent});
```

`dnat` and `snat` call `validate()` themselves; call it yourself only to check a target early.

## NatFlag

Combine with `|` (see [types.md](types.md#combining-flags)).

| Value | String | Effect |
|---|---|---|
| `NatFlag::Persistent` | `persistent` | a client always gets the same address from a range |
| `NatFlag::Random` | `random` | randomise the source port mapping |
| `NatFlag::FullyRandom` | `fully-random` | fully randomise it (no `random` together with this) |

## Address family

The kernel's NAT needs to know whether it rewrites IPv4 or IPv6. nftpp works it out, as nft does:

- **With an address**, from the address: `"10.0.0.5"` is IPv4, `"[fd00::5]"` is IPv6. In an
  `inet` table, an IPv4 target only rewrites IPv4 connections; add a second rule for IPv6.
- **Port only** (`":8080"`), from the table: `ip`, `ip6`, or in an `inet` table, both.

An address that can never match its table, such as an IPv6 target in an `ip` table, throws
`std::invalid_argument` when you build the rule.
