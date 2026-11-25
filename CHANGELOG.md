# Changelog

All notable changes to nftpp are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0.0, minor versions may contain breaking API changes.

## [Unreleased]

### Added

- `Table`, `Chain` and `Rule` as RAII wrappers over libnftnl objects; every object
  exposes its libnftnl handle via `native_handle()`.
- Base chains via `Chain::make_base()` (type, hook, priority, optional policy).
- `Table::chain()` and `Chain::rule()` to build a ruleset in place.
- `Batch::commit()`: sends a whole table (chains and rules) to the kernel as one
  atomic transaction.
- Rule matches:
  - interfaces: `match_iifname`, `match_oifname` (exact, or prefix with trailing `*`)
  - addresses: `match_src_ip`, `match_dst_ip`, `match_src_ip6`, `match_dst_ip6`,
    `match_src_addr`, `match_dst_addr` (CIDR)
  - transport: `match_proto`, `match_dport`, `match_dport_range`
  - conntrack: `match_ct_state`, `match_ct_status`, `match_ct_direction`, `match_ct_mark`
  - marks: `match_mark`
  - rate limiting: `match_rate_limit`
- Rule actions: `accept`, `drop`, `reject`, `reject_tcp_reset`, `masquerade`,
  `set_mark`, `set_mark_bits`, `set_ct_mark`, `set_ct_mark_bits`, `save_mark`,
  `restore_mark`.
- Examples: `examples/basic_firewall.cpp`; build with `-DNFTPP_BUILD_EXAMPLES=ON`.

### Known limitations

- DNAT and SNAT are not implemented yet.
- `Batch::commit()` does not yet report kernel errors (in progress; it will throw
  `BatchError` listing every rejected table, chain and rule).
- Kernel headers such as `<linux/netfilter.h>` must be included *after* nftpp headers,
  or glibc and kernel definitions clash.
