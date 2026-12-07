# Rule

`#include <nftpp/rule.hpp>`

Get a rule with `chain.rule()`. A rule is a list of matches followed by an action. All matches
must be true for the action to run. Every method returns `Rule &`, so calls chain:

```cpp
input.rule().match_iifname("eth0").match_dport(22, L4Proto::TCP).accept();
```

All errors below are `std::invalid_argument`, thrown when the rule is built.

## Interfaces

```cpp
Rule &match_iifname(const std::string &ifname);   // interface the packet came in on
Rule &match_oifname(const std::string &ifname);   // interface it will leave through
```

`"eth0"` matches exactly. A trailing `*` matches a prefix: `"ppp*"` matches `ppp0`, `ppp1`, and so on.
Throws if the name is empty or longer than 15 characters.

## Addresses

```cpp
Rule &match_src_addr(const std::string &cidr);   // IPv4 or IPv6
Rule &match_dst_addr(const std::string &cidr);
Rule &match_src_ip(const std::string &ip);       // IPv4 only
Rule &match_dst_ip(const std::string &ip);
Rule &match_src_ip6(const std::string &ip6);     // IPv6 only
Rule &match_dst_ip6(const std::string &ip6);
```

Each takes an address (`"10.0.0.1"`, `"fd00::1"`) or a network (`"10.0.0.0/8"`, `"fd00::/64"`).

- Host bits are ignored: `"10.1.2.3/8"` matches the same packets as `"10.0.0.0/8"`.
- A rule with an IPv4 address only matches IPv4 packets, and an IPv6 address only IPv6 packets.
  So `"0.0.0.0/0"` means "any IPv4 packet", which is useful in an `inet` table.
- Throws on a bad address, on a prefix over 32 (IPv4) or 128 (IPv6), or when an `_ip` / `_ip6`
  function gets the other family.

## Ports and protocol

```cpp
Rule &match_proto(L4Proto proto);
Rule &match_dport(uint16_t dport, L4Proto proto);
Rule &match_dport_range(uint16_t lo, uint16_t hi, L4Proto proto);   // lo..hi, inclusive
```

`match_dport*` also match the protocol, because a port means nothing without one.
`L4Proto` is `TCP`, `UDP`, `DCCP`, `SCTP` or `UDPLITE` (see [types.md](types.md#l4proto)).
Throws on port 0 or on `lo > hi`.

## Connection tracking

```cpp
Rule &match_ct_state(CtState state, BitMatch match = BitMatch::Any);
Rule &match_ct_status(CtStatus status, BitMatch match = BitMatch::Any);
Rule &match_ct_direction(CtDirection direction);
Rule &match_ct_mark(uint32_t mark, uint32_t mask = 0xffffffff);
```

```cpp
rule.match_ct_state(CtState::Established | CtState::Related).accept();
rule.match_ct_state(CtState::Invalid).drop();
rule.match_ct_status(CtStatus::DNAT);                   // connections that were DNATed
rule.match_ct_direction(CtDirection::Reply);
```

`BitMatch` says how the given bits are compared: `Any` (at least one set), `All` (every one set)
or `None` (none set). A connection has exactly one state, so `match_ct_state` with `All` and
more than one state never matches, and nftpp throws instead. Also throws on an empty set.
See [types.md](types.md) for the values.

## Rate limiting

```cpp
Rule &match_limit(const Limit &limit);        // nft: limit rate 10/second
Rule &match_limit_over(const Limit &limit);   // nft: limit rate over 10/second
```

`match_limit` matches while traffic stays under the limit; `match_limit_over` matches the
traffic above it. `Limit` has named fields, all but `rate` optional, in this order:

| Field | Default | Meaning |
|---|---|---|
| `rate` | required | how many packets (or bytes) are allowed; at least 1 |
| `per` | `Per::Second` | over what time: `Second`, `Minute`, `Hour`, `Day`, `Week` |
| `type` | `LimitType::Packets` | count `Packets` or `Bytes` |
| `burst` | as nft: 5 packets, 0 bytes | how far a short spike may go above the rate |

```cpp
// nft: tcp dport 22 ct state new limit rate over 10/minute drop
rule.match_dport(22, L4Proto::TCP)
    .match_ct_state(CtState::New)
    .match_limit_over({.rate = 10, .per = Per::Minute})
    .drop();

// nft: limit rate 1 mbytes/second burst 64 kbytes
rule.match_limit({.rate = 1024 * 1024, .type = LimitType::Bytes, .burst = 64 * 1024});
```

Designated initializers must follow the field order above. A rate of 0 throws
`std::invalid_argument`.

## Packet mark

```cpp
Rule &match_mark(uint32_t mark, uint32_t mask = 0xffffffff);   // (packet mark & mask) == mark
Rule &set_mark(uint32_t mark);                                 // replace the whole mark
Rule &set_mark_bits(uint32_t mark, uint32_t mask);             // change only the masked bits
```

`set_mark_bits` keeps every bit outside `mask` and writes `mark` into the bits inside it. That
covers setting bits (`set_mark_bits(v, v)`), clearing bits (`set_mark_bits(0, v)`) and writing
a field (`set_mark_bits(5, 0xf)`). It throws if `mask` is 0 or if `mark` has bits outside `mask`.

## Connection mark

```cpp
Rule &match_ct_mark(uint32_t mark, uint32_t mask = 0xffffffff);   // (connection mark & mask) == mark
Rule &set_ct_mark(uint32_t mark);
Rule &set_ct_mark_bits(uint32_t mark, uint32_t mask);   // same rules as set_mark_bits
Rule &save_mark();      // ct mark = packet mark
Rule &restore_mark();   // packet mark = ct mark
```

The packet mark lasts for one packet; the connection mark stays with the connection. Use
`save_mark` to remember a decision and `restore_mark` on later packets.

## Actions

```cpp
Rule &accept();
Rule &drop();
Rule &reject();             // ICMP "port unreachable" (ICMPv6 for IPv6)
Rule &reject_tcp_reset();   // TCP reset; use after match_proto(L4Proto::TCP)
```

NAT actions are on their own page: [nat.md](nat.md).

## Other members

| Member | Description |
|---|---|
| `const std::string &table() const`, `const std::string &chain() const` | Where the rule belongs. |
| `Family family() const` | The table's family. |
| `std::optional<uint64_t> handle() const` | The kernel's handle, which `Batch::remove(rule)` needs. **Empty unless the table was committed with `Echo::Handles`**; see [batch.md](batch.md#removing-single-rules-echohandles). |
| `std::string to_string() const`, `std::cout << rule` | The rule's expressions, in the same format as `nft --debug=netlink`. For reading and comparing, not parsing. |
| `nftnl_rule *native_handle() const` | The underlying libnftnl rule. |
