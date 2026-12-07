# Chain

`#include <nftpp/chain.hpp>`

Get a chain from its table with `table.chain("name")`. A chain is a **regular chain** until you
call `make_base()`, which hooks it into the kernel's packet path.

```cpp
Chain &input = t.chain("input");
input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop});
input.rule().match_ct_state(CtState::Established | CtState::Related).accept();
```

The `make_base` line is equivalent to
`nft add chain inet fw input '{ type filter hook input priority filter; policy drop; }'`.

## make_base

```cpp
void make_base(const BaseConfig &cfg);

struct BaseConfig {
    ChainType type;
    Hook hook;
    int32_t priority;
    std::optional<Policy> policy;   // empty = kernel default (accept)
};
```

## ChainType

```cpp
enum class ChainType { Filter, Nat, Route };
```

| Value | Use for |
|---|---|
| `Filter` | accepting and dropping packets |
| `Nat` | [`dnat`, `snat`, `masquerade`](nat.md). Only the first packet of each connection goes through it. |
| `Route` | `Hook::Output` only: re-route a packet when a rule changes its mark or address |

## Hook

```cpp
enum class Hook : uint32_t { Prerouting, Input, Forward, Output, Postrouting, Ingress };
```

| Value | Packets |
|---|---|
| `Prerouting` | every incoming packet, before routing |
| `Input` | packets for this host |
| `Forward` | packets routed through this host |
| `Output` | packets this host sends |
| `Postrouting` | every outgoing packet, after routing |
| `Ingress` | every incoming packet, before `Prerouting` (`inet` family, kernel 5.10+) |

These are the hooks of the `ip`, `ip6` and `inet` families. `arp`, `bridge` and `netdev` number
their hooks differently and are not supported yet.

## Priority

Plain `int32_t` constants. Lower runs first. Add an offset to run just before or after a
standard chain: `Priority::Filter + 10`.

| Constant | Value | Typical use |
|---|---|---|
| `Priority::Raw` | -300 | before connection tracking |
| `Priority::Mangle` | -150 | changing packets |
| `Priority::DstNat` | -100 | `dnat`, in `Prerouting` |
| `Priority::Filter` | 0 | filtering |
| `Priority::Security` | 50 | security modules |
| `Priority::SrcNat` | 100 | `snat` and `masquerade`, in `Postrouting` |

## Policy

```cpp
enum class Policy : uint32_t { Drop, Accept };
```

What a base chain does with a packet that no rule accepted or dropped. If you leave it empty,
the kernel uses `Accept`.

## Other members

| Member | Description |
|---|---|
| `Rule &rule()` | Adds a rule at the end of the chain and returns it. |
| `const std::string &name() const`, `const std::string &table() const` | The chain and table names. |
| `Family family() const` | The table's family. |
| `bool is_base() const` | `true` after `make_base()`. |
| `const std::deque<Rule> &rules() const` | The rules added so far. |
| `nftnl_chain *native_handle() const` | The underlying libnftnl chain. |

nftpp has no `jump` or `goto` yet, so a regular chain can't be reached from a rule.
