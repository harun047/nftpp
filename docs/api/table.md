# Table

`#include <nftpp/table.hpp>`

A table holds chains, and chains hold rules. Build the whole table in memory, then send it
with [`Batch::commit()`](batch.md).

```cpp
Table t("fw", Family::Inet);
Chain &input = t.chain("input");
```

## Constructor

```cpp
Table(const std::string &name, Family family);
```

Equivalent to `nft add table <family> <name>`.

## Family

```cpp
enum class Family : uint8_t { Ip, Ip6, Inet, Arp, Bridge, Netdev };
```

| Value | nft name | Sees |
|---|---|---|
| `Family::Ip` | `ip` | IPv4 only |
| `Family::Ip6` | `ip6` | IPv6 only |
| `Family::Inet` | `inet` | IPv4 and IPv6 |
| `Family::Arp`, `Bridge`, `Netdev` | `arp`, `bridge`, `netdev` | tables can be created, but nftpp has no base-chain hooks for these yet (see [chain.md](chain.md#hook)) |

## Members

| Member | Description |
|---|---|
| `Chain &chain(const std::string &name)` | Adds a chain to this table and returns it. Chains are sent in the order they were added. The reference stays valid while the table lives. |
| `const std::string &name() const` | The table name. |
| `Family family() const` | The table family. |
| `const std::deque<Chain> &chains() const` | The chains added so far. |
| `nftnl_table *native_handle() const` | The underlying libnftnl table. |

`chain()` always adds a new `Chain` object. Calling it twice with the same name gives two
objects for one kernel chain; keep the reference from the first call instead.

## Firewall

`#include <nftpp/firewall.hpp>`

A thin owner of one table.

```cpp
Firewall fw("fw", Family::Inet);   // or Firewall(Table{...})
Table &t = fw.table();
```
