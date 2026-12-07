# Changelog

All notable changes to nftpp are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0.0, minor versions may contain breaking API changes.

## [Unreleased]

### Added

- `Table`, `Chain` and `Rule` as RAII wrappers over libnftnl objects; every object
  exposes its libnftnl handle via `native_handle()`.
- `#include <nftpp/nftpp.hpp>` to get the whole library in one include.
- Tables by family: `Table("demo", Family::Ip)`; also `Ip6`, `Inet`, `Arp`, `Bridge`, `Netdev`.
- Base chains via `Chain::make_base()`:
  `make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop})`.
  `Priority` holds nft's named priorities as plain numbers, so `Priority::Filter + 10` works.
- `Table::chain()` and `Chain::rule()` to build a ruleset in place.
- `Batch::commit()`: sends a whole table (chains and rules) to the kernel as one
  atomic transaction. If the kernel rejects it, `commit()` throws `BatchError`
  (a `std::system_error`) listing every rejected table, chain and rule.
  Use `describe()` to print one; for a rule, it shows the rule's expressions and
  marks the one the kernel rejected.
- `Batch::replace()`: makes the kernel's table exactly the given one, in one transaction.
- `Batch::remove()` for tables, chains and rules, and `Batch::flush()` for chains.
  Removing a single rule needs its handle: commit with `Echo::Handles` to get them
  (`Rule::handle()`). Without it, `remove(rule)` throws `std::logic_error`.
- `masquerade()` takes nft-style strings (`":1024-65535 fully-random"`) or a
  `MasqOptions` with named fields.
- `Rule::to_string()` and `operator<<`: a rule's expressions, in the format of
  `nft --debug=netlink`.
- Port-only NAT targets (`dnat(":8080")`) take the table's family, as in nft.
- Rule matches:
  - interfaces: `match_iifname`, `match_oifname` (exact, or prefix with trailing `*`)
  - addresses: `match_src_ip`, `match_dst_ip` (IPv4 only), `match_src_ip6`, `match_dst_ip6`
    (IPv6 only), `match_src_addr`, `match_dst_addr` (either); all take an address or CIDR
  - transport: `match_proto`, `match_dport`, `match_dport_range`
  - conntrack: `match_ct_state`, `match_ct_status`, `match_ct_direction`, `match_ct_mark`
  - marks: `match_mark`
  - rate limiting: `match_limit` and `match_limit_over`, with a `Limit` of named fields
    (`{.rate = 10, .per = Per::Minute}`)
- Rule actions: `accept`, `drop`, `reject`, `reject_tcp_reset`, `set_mark`, `set_mark_bits`,
  `set_ct_mark`, `set_ct_mark_bits`, `save_mark`, `restore_mark`.
- NAT:
  - `dnat` and `snat`, from an nft-style string (`rule.dnat("10.0.0.5:8080")`) or a
    `NatTarget` struct; addresses and ports can be single values or ranges, IPv4 or IPv6
  - `NatTarget::parse()` and `NatTarget::validate()` to check a target before using it
  - `masquerade`, with an optional port range
  - options as `NatFlag::Persistent`, `NatFlag::Random`, `NatFlag::FullyRandom`
- Typed constants: conntrack states and status bits are `CtState` and `CtStatus`, and NAT
  options are `NatFlag`. Combine them with `|`
  (`CtState::Established | CtState::Related`). Passing one kind where another is
  expected, or a plain number, is a compile error.
- Examples: `examples/basic_firewall.cpp`; build with `-DNFTPP_BUILD_EXAMPLES=ON`.

- Tests (`-DNFTPP_BUILD_TESTS=ON`): every rule method compared with nft's own output,
  input validation, and `Batch` against the kernel in a private network namespace.
- Rules generate the same expressions as nft: whole-byte prefixes load only those bytes,
  `ip` and `ip6` tables skip the redundant family check, and an address of the other
  family in an `ip` or `ip6` table throws `std::invalid_argument` (it can never match).

### Known limitations

- Hooks cover the `ip`, `ip6` and `inet` families only; `arp`, `bridge` and `netdev`
  base chains are not supported yet.
- nftpp no longer needs any kernel headers in your code. If you include one yourself,
  such as `<linux/netfilter.h>`, include it *after* the nftpp headers, or glibc and
  kernel definitions clash.
