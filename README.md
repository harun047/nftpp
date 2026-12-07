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

Chain &pre = fw.chain("prerouting");
pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat});
pre.rule().match_dport(80, L4Proto::TCP).dnat("10.0.0.5:8080");

Batch batch;
batch.replace(fw);   // the kernel's table "fw" is now exactly this, applied atomically
```

> **Status:** early and unreleased (0.1.0). The API may still change.

## Why nftpp

Programs that manage a firewall usually either run the `nft` binary or generate text or JSON
for libnftables. nftpp builds the rules directly as C++ objects instead:

- **No external tool or parser.** The rules go straight to the kernel over netlink.
- **Many mistakes are caught early.** A wrong kind of value doesn't compile, and bad input
  (an invalid address, port 0) throws while you build the rule, not when you apply it.
- **Errors point at your code.** When the kernel rejects a batch, nftpp tells you which of
  your tables, chains and rules it rejected (see [Errors throw](#errors-throw)).

## Scope

nftpp is **not** a complete wrapper of libnftnl. It covers what most
firewall and NAT setups need:

- tables, base and regular chains
- rules built from common expressions (payload, meta, ct, cmp, bitwise,
  immediate, nat, masquerade, limit)
- atomic batches: add, replace, flush and remove tables, chains and rules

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
            .match_limit_over({.rate = 10, .per = Per::Second})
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
  `"10.0.0.0/8"`, `"[fd00::5]:8080"`, `":8080"`.

To see exactly what a rule will send to the kernel, print it. The format is the same as
`nft --debug=netlink`, so you can compare the two:

```cpp
std::cout << rule << "\n";
```

## Errors throw

Methods throw instead of returning error codes:

| Exception | When |
|---|---|
| `std::invalid_argument` | bad input, while you build the rule: a bad address or prefix, port 0, a backwards range, an empty interface name, a mark with bits outside its mask, an IPv6 address in an `ip` table |
| `std::runtime_error` | libnftnl could not allocate an object |
| `nftpp::BatchError` | the kernel rejected the batch; nothing was applied. `failures()` lists every rejected table, chain and rule |
| `std::system_error` | `Batch::commit()` could not send the batch (socket errors, a batch too large for the send buffer) |

A mistake in your own code fails where you made it, before anything reaches the kernel.
`BatchError` derives from `std::system_error`, so a plain `catch (const std::exception &)`
still catches it.

When the kernel rejects something, nftpp maps its reply back to your objects. Here, SNAT was
put in a filter chain, where the kernel doesn't allow it:

```cpp
try { batch.replace(fw); }
catch (const BatchError &e) {
    for (const auto &f : e.failures())
        std::cerr << describe(f) << "\n";
}
```

```
rule #0 in chain 'fw/input': Operation not supported
  inet fw input
    [ meta load l4proto => reg 1 ]
    [ cmp eq reg 1 0x00000006 ]
    [ payload load 2b @ transport header + 2 => reg 1 ]
    [ cmp eq reg 1 0x00001600 ]
    [ immediate reg 1 0x0100000a ]
    [ nat snat ip addr_min reg 1 ]
```

When the kernel also says which part of the rule it rejected, `describe()` names it and
marks that line, for example `expression #4 (limit)` with `<-- rejected`.

## Documentation

- [docs/api/](docs/api/README.md): reference, one page per class
- HTML reference of every class and function, from the header comments (needs
  [Doxygen](https://www.doxygen.nl)): `cmake --build build --target docs`, then open
  `build/docs/html/index.html`
- [docs/guide.md](docs/guide.md): walk-through
- [docs/concepts.md](docs/concepts.md): how nftables works: hooks, chains, conntrack, NAT,
  transactions, and reading a rule's expressions
- [examples/](examples/): small programs, built with `-DNFTPP_BUILD_EXAMPLES=ON`
- [CHANGELOG.md](CHANGELOG.md)

## Building

Needs:

- a C++20 compiler and CMake 3.16+
- libnftnl and libmnl (development packages)
- Linux with nf_tables. To learn which object or expression the kernel rejected, kernel 4.12
  or later; older kernels still reject bad batches, with less detail.

```sh
cmake -S . -B build -DNFTPP_BUILD_EXAMPLES=ON
cmake --build build
```

Changing the kernel's ruleset needs `CAP_NET_ADMIN`. To try the examples without touching
your real firewall, run them in a throwaway network namespace:

```sh
unshare -rn sh -c './build/basic_firewall && nft list ruleset'
```

### Tests

```sh
cmake -S . -B build -DNFTPP_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build
```

For each rule method, the test checks nftpp's expressions against nft's own output for the
same rule, recorded with `nft --debug=netlink`. For example:

```sh
nft --debug=netlink add rule inet t c tcp dport 22 accept
```

Register numbers are normalized before comparing; nothing else is. Where nft is available,
an oracle test re-runs nft and checks that the recorded output still matches. The other tests
check that bad input throws, and run commits, replaces and removals against the real kernel.
The kernel tests run in a private network namespace and never touch your firewall. Without
user namespaces or `nft`, those tests are skipped. See [CONTRIBUTING.md](CONTRIBUTING.md).

The test suite was written with [Claude](https://claude.com/claude-code) (Anthropic).

## Using it in your project

There are no install rules yet. Add nftpp to your CMake project as a subdirectory, for
example a git submodule:

```cmake
add_subdirectory(third_party/nftpp)
target_link_libraries(your_app PRIVATE nftpp::nftpp)
```

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
