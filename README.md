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

## Contents

- [Why nftpp](#why-nftpp)
- [Written for readability](#written-for-readability)
- [Errors throw](#errors-throw)
- [What's supported](#whats-supported)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Building and installing](#building-and-installing)
- [Tests](#tests)
- [License](#license)

## Why nftpp

Programs that manage a firewall usually either run the `nft` binary or generate text or JSON
for libnftables. nftpp builds the rules directly as C++ objects instead:

- **No external tool or parser.** The rules go straight to the kernel over netlink.
- **Many mistakes are caught early.** A wrong kind of value doesn't compile, and bad input
  (an invalid address, port 0) throws while you build the rule, not when you apply it.
- **Errors point at your code.** When the kernel rejects a batch, nftpp tells you which of
  your tables, chains and rules it rejected (see [Errors throw](#errors-throw)).

nftpp is **not** a complete wrapper of libnftnl. It covers what most firewall and NAT setups
need (see [What's supported](#whats-supported) and [Limitations](#limitations)). Anything it
doesn't wrap is still reachable: every object exposes its underlying libnftnl handle through
`native_handle()`, so you can set extra attributes with libnftnl directly (see
[docs/guide.md](docs/guide.md#attributes-nftpp-doesnt-wrap)).

Missing something you need? Open an issue. Coverage grows with real use cases.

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

| Exception               | When                                                                                                                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `std::invalid_argument` | bad input, while you build the rule: a bad address or prefix, port 0, a backwards range, an empty interface name, a mark with bits outside its mask, an IPv6 address in an `ip` table |
| `std::runtime_error`    | libnftnl could not allocate an object                                                                                                                                                 |
| `nftpp::BatchError`     | the kernel rejected the batch; nothing was applied. `failures()` lists every rejected table, chain and rule                                                                           |
| `std::system_error`     | `Batch::commit()` could not send the batch (socket errors, a batch too large for the send buffer)                                                                                     |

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

## What's supported

### Tables, chains and families

| Area               | Supported                                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------------------------ |
| **Families**       | `Ip`, `Ip6` and `Inet` (IPv4 + IPv6)                                                                         |
| **Base chains**    | `Chain::make_base()` with type, hook, priority and optional policy                                           |
| **Regular chains** | Chains with no hook                                                                                          |
| **Chain types**    | `Filter`, `Nat` and `Route`                                                                                  |
| **Hooks**          | `Prerouting`, `Input`, `Forward`, `Output`, `Postrouting`, and `Ingress` (`inet`, kernel 5.10+)              |
| **Priorities**     | Named (`Raw`, `Mangle`, `DstNat`, `Filter`, `Security`, `SrcNat`) with offsets, e.g. `Priority::Filter + 10` |
| **Policy**         | `Accept` and `Drop`                                                                                          |

### Matching

| Area            | Methods                                                                                                                                                       |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Interfaces**  | `match_iifname`, `match_oifname` (exact name, or prefix with trailing `*`)                                                                                    |
| **Addresses**   | `match_src_addr` / `match_dst_addr` (either family), `match_src_ip` / `match_dst_ip` (IPv4), `match_src_ip6` / `match_dst_ip6` (IPv6); single address or CIDR |
| **Protocols**   | `match_proto` for TCP, UDP, DCCP, SCTP and UDP-Lite                                                                                                           |
| **Ports**       | `match_dport`, `match_dport_range`                                                                                                                            |
| **Conntrack**   | `match_ct_state`, `match_ct_status`, `match_ct_direction`, `match_ct_mark`                                                                                    |
| **Marks**       | `match_mark`, with optional mask                                                                                                                              |
| **Rate limits** | `match_limit` and `match_limit_over`: packets or bytes, per second/minute/hour/day/week, with burst                                                           |

### Actions

| Area                | Methods                                                                 |
| ------------------- | ----------------------------------------------------------------------- |
| **Verdicts**        | `accept`, `drop`, `reject` (ICMP port unreachable), `reject_tcp_reset`  |
| **Packet mark**     | `set_mark`, `set_mark_bits` (masked)                                    |
| **Connection mark** | `set_ct_mark`, `set_ct_mark_bits` (masked), `save_mark`, `restore_mark` |

### NAT

- `dnat` and `snat`, from an nft-style string (`"10.0.0.5:8080"`) or a `NatTarget` struct
- Address pools and port ranges, IPv4 and IPv6, including port-only targets (`":8080"`)
- `masquerade`, with optional port range and flags
- Flags: `NatFlag::Persistent`, `Random`, `FullyRandom`
- `NatTarget::parse()` and `validate()` to check a target before using it

### Applying rules

- **Atomic transactions:** every `Batch` call is all-or-nothing.
- `Batch::replace()` swaps a table in one transaction, so there is no moment without a firewall.
- `Batch::commit()`, `remove()` (table, chain, rule) and `flush()` (chain).
- Rule handles via `Echo::Handles`, so single rules can be removed later.

### Safety and diagnostics

- **Typed values:** families, hooks, conntrack states and flags are named types. Mixing them
  up, or passing a plain number, is a compile error.
- **Kernel constants checked at build time** against the real kernel headers
  (`src/kernel_values.cpp`). You never include kernel headers yourself.
- **Early validation:** bad addresses, port 0, backwards ranges, bad marks and similar throw
  `std::invalid_argument` while you build the rule.
- **Errors mapped to your code:** `BatchError` lists which table, chain, rule and expression
  the kernel rejected (`describe()`), with the kernel's own message where it gives one
  (kernel 4.12+).
- **Debugging:** `std::cout << rule` prints the expressions in `nft --debug=netlink` format.
- **Escape hatch:** `native_handle()` on `Table`, `Chain` and `Rule` exposes the libnftnl
  object.

## Limitations

nftpp is at an early stage (`0.1.x`). The following are **not yet supported**.

### Families and hooks

- **`arp`, `bridge` and `netdev` families:** the `Family` values exist, but nftpp has no
  hooks for them yet.

### Objects

- **Sets and maps:** no named or anonymous sets, verdict maps or concatenated set elements.
- **Stateful objects:** no named counters, quotas or flowtables.

### Rules

- **Verdicts:** no `jump`, `goto`, `return`, `queue` or `redirect`.
- **Other actions:** no `log` or counter expression.
- **Matching:** no source-port, ICMP, TTL or DSCP matches, and no rule comments.

### Reading the ruleset

- **Write-only:** nftpp sends rules to the kernel but cannot list or parse what is already
  there. Use `nft list ruleset` for that.
- **No nft syntax parser:** rules are built with C++ calls, not parsed from nft text. NAT
  targets and masquerade options are the one exception: they take nft-style strings.

### Platform

- **Linux only**, with `nf_tables` in the kernel.
- **Privileges:** changing the ruleset needs `CAP_NET_ADMIN`.
- **Kernel 4.12+** for detailed error reports. Older kernels still reject bad batches, with
  less detail.
- **`Hook::Ingress`** needs kernel 5.10+.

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

## Building and installing

### Requirements

- CMake 3.16 or later
- A C++20 compiler
- `pkg-config` (or `pkgconf`)
- Development files for **libnftnl** and **libmnl**
  - Debian/Ubuntu: `sudo apt install libnftnl-dev libmnl-dev pkg-config`
  - Fedora: `sudo dnf install libnftnl-devel libmnl-devel pkgconf-pkg-config`
  - Arch: `sudo pacman -S libnftnl libmnl pkgconf`
- Linux with nf_tables. To learn which object or expression the kernel rejected, kernel 4.12
  or later.

### Build

```sh
cmake -S . -B build -DNFTPP_BUILD_EXAMPLES=ON
cmake --build build
```

Changing the kernel's ruleset needs `CAP_NET_ADMIN`. To try the examples without touching
your real firewall, run them in a throwaway network namespace:

```sh
unshare -rn sh -c './build/basic_firewall && nft list ruleset'
```

### Install

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build
```

By default this installs to `/usr/local`. To choose another location:

```sh
cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build build
cmake --install build
```

To stage the install into a package root (e.g. for packaging):

```sh
DESTDIR=/tmp/stage cmake --install build
```

#### What gets installed

Paths follow the standard GNU layout (`GNUInstallDirs`), relative to the prefix. The library
directory may be `lib64` or `lib/<triplet>` depending on your distro.

| What                                                                                         | Location           |
| -------------------------------------------------------------------------------------------- | ------------------ |
| Public headers                                                                               | `include/nftpp/`   |
| Library (`libnftpp.a`, or `libnftpp.so` + symlinks if built with `-DBUILD_SHARED_LIBS=ON`)   | `lib/`             |
| CMake package files (`nftppConfig.cmake`, `nftppConfigVersion.cmake`, `nftppTargets*.cmake`) | `lib/cmake/nftpp/` |

#### Build options

| Option                    | Default | Description                                                    |
| ------------------------- | ------- | -------------------------------------------------------------- |
| `NFTPP_BUILD_EXAMPLES`    | `OFF`   | Build the programs in `examples/`                              |
| `NFTPP_BUILD_TESTS`       | `OFF`   | Build the tests in `tests/` (uses GoogleTest, or downloads it) |
| `NFTPP_ENABLE_SANITIZERS` | `OFF`   | Build with AddressSanitizer + UBSan                            |
| `BUILD_SHARED_LIBS`       | `OFF`   | Build a shared library instead of a static one                 |

#### Using nftpp from another CMake project

```cmake
find_package(nftpp 0.1 REQUIRED)

add_executable(myapp main.cpp)
target_link_libraries(myapp PRIVATE nftpp::nftpp)
```

`find_package(nftpp)` also locates `libnftnl` and `libmnl` through pkg-config and links them
for you, so you do not need to list them yourself. The consuming system therefore needs
`pkg-config` and the libnftnl/libmnl development packages installed too.

If you installed to a non-default prefix, tell CMake and pkg-config where to look:

```sh
cmake -S . -B build -DCMAKE_PREFIX_PATH=$HOME/.local
```

Version compatibility is `SameMinorVersion`: a project requesting `0.1` accepts any `0.1.x`,
but not `0.2`.

#### Uninstall

CMake has no built-in uninstall target, but it records what it installed:

```sh
sudo xargs rm -v < build/install_manifest.txt
```

## Tests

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

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
