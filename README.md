# nftpp

A C++20 library for building nftables firewalls and NAT rules. It talks to the kernel over
netlink through libnftnl, with no `nft` binary and no libnftables.

```cpp
#include <nftpp/nftpp.hpp>
using namespace nftpp;

Table fw("fw", Family::Inet);

Chain &input = fw.chain("input");
input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop});
input.rule().match_ct_state(CtState::Established | CtState::Related).accept();
input.rule().match_iifname("lo").accept();
input.rule().match_dport(22, L4Proto::TCP).accept();

Batch batch;
batch.commit(fw);   // the whole table, applied atomically
```

## Scope

nftpp is **not** a complete wrapper of libnftnl. It covers what most
firewall and NAT setups need:

- tables, base and regular chains
- rules built from common expressions (payload, meta, ct, cmp, bitwise,
  immediate, nat, masquerade, limit)
- atomic batches

Anything nftpp doesn't wrap is still reachable: every object exposes its
underlying libnftnl handle through `native_handle()`, so you can set extra
attributes with libnftnl directly (see [docs/guide.md](docs/guide.md#attributes-nftpp-doesnt-wrap)).

Missing something you need? Open an issue — coverage grows with real use cases.

## Written for readability

nftpp puts readable code ahead of complete coverage. A rule should read like the
nft rule it replaces:

```
nft:    tcp dport 22 ct state new limit rate over 10/second drop
nftpp:  rule.match_dport(22, L4Proto::TCP)
            .match_ct_state(CtState::New)
            .match_rate_limit(10, RateLimitType::Packets, 0, true)
            .drop();
```

- **Names, not numbers.** Families, hooks, priorities, policies, conntrack states and NAT
  flags are named types (`Family::Inet`, `Hook::Input`, `CtState::New`) instead of kernel
  constants. You never include kernel headers.
- **Mistakes don't compile.** Each kind of value has its own type, so passing a conntrack
  status where a state is expected, or a plain number, is a compile error.
- **One call per clause.** Each method adds one part of a rule and returns the rule, so a rule
  is one readable chain of calls.
- **Strings where nft uses strings.** Addresses and NAT targets are written as in nft:
  `"10.0.0.0/8"`, `"[fd00::5]:8080"`.

## Errors throw

Methods throw instead of returning error codes:

| Exception | When |
|---|---|
| `std::invalid_argument` | bad input, while you build the rule: a bad address or prefix, port 0, a backwards range, an empty interface name, a mark with bits outside its mask |
| `std::runtime_error` | libnftnl could not allocate an object |
| `nftpp::BatchError` | the kernel rejected the batch; nothing was applied. `failures()` lists every rejected table, chain and rule |
| `std::system_error` | `Batch::commit()` could not send the batch (socket errors, a batch too large for the send buffer) |

A mistake in your own code fails where you made it, before anything reaches the kernel.
`BatchError` derives from `std::system_error`, so a plain `catch (const std::exception &)`
still catches it:

```cpp
try { batch.commit(fw); }
catch (const BatchError &e) {
    std::cerr << e.what() << "\n";   // batch rejected: chain 'fw/input': Operation not supported
    for (const auto &f : e.failures())
        std::cerr << "  " << describe(f) << "\n";
}
```

## Documentation

- [docs/api/](docs/api/README.md): reference, one page per class
- [docs/guide.md](docs/guide.md): walk-through
- [CHANGELOG.md](CHANGELOG.md)

## Building

Needs a C++20 compiler, CMake 3.16+, libnftnl and libmnl.

```sh
cmake -S . -B build -DNFTPP_BUILD_EXAMPLES=ON
cmake --build build
```

Changing the kernel's ruleset needs `CAP_NET_ADMIN`. To try the examples without touching
your real firewall, run them in a throwaway network namespace:

```sh
unshare -rn sh -c './build/basic_firewall && nft list ruleset'
```
