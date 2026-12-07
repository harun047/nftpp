# Batch

`#include <nftpp/batch.hpp>`

Sends a table, with all its chains and rules, to the kernel in one transaction. The kernel
applies all of it or none of it.

```cpp
Table t("fw", Family::Inet);
// ... chains and rules ...

Batch batch;
batch.commit(t);
```

Needs `CAP_NET_ADMIN` (root, or a user namespace such as `unshare -rn`).

## commit

```cpp
void commit(const Table &table);
```

Sends the table, then its chains in the order they were added, then each chain's rules in
order. Rules are appended to their chain.

Throws `BatchError` when the kernel rejects the batch (see below), and `std::system_error` when
the batch can't be sent:

| Error | Cause |
|---|---|
| `EMSGSIZE` | the batch is larger than the socket send buffer can be raised to, or needs more pages than the system allows in one send |
| other errno | `sendmsg`, `poll` or `recvfrom` failed |

The `Batch` constructor throws `std::runtime_error` if it can't allocate the batch or open the
netlink socket.

## BatchError

Thrown when the kernel rejects the batch: a bad rule, a chain type the hook doesn't allow,
missing permissions. **Nothing was applied.** It derives from `std::system_error`.

```cpp
try { batch.commit(t); }
catch (const BatchError &e) {
    e.what();       // "batch rejected (3 errors, first shown): chain 't/bad': Operation not supported"
    e.code();       // the first failure's error: e.code() == std::errc::operation_not_supported
    for (const BatchFailure &f : e.failures())
        std::cout << describe(f) << "\n";   // "rule #0 in chain 't/bad': No such file or directory"
}
```

`failures()` is sorted with the earliest message first. That one is usually the cause; later
ones often just follow from it (rules fail with "No such file or directory" because their
chain was rejected).

```cpp
struct BatchFailure {
    uint32_t seq;
    std::error_code code;
    ErrorLocation where;                     // which of your objects
    std::optional<std::string> kernel_msg;   // the kernel's own explanation, if it sent one
    std::optional<uint32_t> bad_attr_offset; // where in the message the bad attribute is

    // rule failures only
    std::optional<std::string> rule_text;    // rule.to_string()
    std::optional<size_t> expr_index;        // the rejected expression, from 0, if the kernel said
    std::string expr_name;                   // its kind: "limit", "nat", ...
};

struct ErrorLocation {
    ObjectKind kind;                   // Table, Chain, Rule, or Unknown (the batch itself)
    std::string table;
    std::string chain;                 // empty for Table / Unknown
    std::optional<size_t> rule_index;  // Rule only: position in its chain, from 0
};

std::string describe(const BatchFailure &f);
```

For a rule, `describe()` adds the rule's expressions and marks the one the kernel rejected,
when the kernel says which:

```
rule #0 in chain 't/in', expression #4 (limit): Invalid argument
  inet t in
    [ meta load l4proto => reg 1 ]
    ...
    [ limit rate 0/second burst 0 type packets flags 0x0 ]   <-- rejected
    [ immediate reg 0 accept ]
```

## Limitations

- **Committing a table again adds its rules again.** Tables and chains that already exist are
  reused, but rules are always appended, so you get duplicates.
- A `Batch` can be reused for several commits, but not copied.
