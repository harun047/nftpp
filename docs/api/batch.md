# Batch

`#include <nftpp/batch.hpp>`

Sends tables, chains and rules to the kernel, and removes them. Every method is one
transaction: the kernel applies all of it or none of it.

```cpp
Table t("fw", Family::Inet);
// ... chains and rules ...

Batch batch;
batch.replace(t);   // the kernel's table "fw" is now exactly t
```

Needs `CAP_NET_ADMIN` (root, or a user namespace such as `unshare -rn`). A `Batch` can be
reused for any number of calls, but not copied.

| Method | Does |
|---|---|
| `commit(table, echo = Echo::None)` | adds the table, its chains and rules to what the kernel has |
| `replace(table, echo = Echo::None)` | makes the kernel's table exactly `table` |
| `remove(table)` | deletes the table and everything in it |
| `remove(chain)` | deletes the chain and its rules |
| `flush(chain)` | deletes all rules of the chain; the chain stays |
| `remove(rule)` | deletes one rule. **Only works if its table was sent with `Echo::Handles`** |

## commit

```cpp
void commit(const Table &table, Echo echo = Echo::None);
```

Sends the table, then its chains in the order they were added, then each chain's rules in
order. Tables and chains that already exist are reused; rules are always appended. So
**committing the same table twice adds its rules twice**: use `replace` to update a table.

## replace

```cpp
void replace(const Table &table, Echo echo = Echo::None);
```

Deletes the kernel's table of the same name and family, if there is one, and creates `table`,
in one transaction. Packets never see a moment without a firewall, and running your program
twice gives the same ruleset. This is usually the method you want.

## remove and flush

```cpp
void remove(const Table &table);
void remove(const Chain &chain);
void flush(const Chain &chain);
```

They only use the object's name, table and family, so you can delete a table your program
didn't build in this run:

```cpp
batch.remove(Table("fw", Family::Inet));
```

Deleting something that doesn't exist throws `BatchError` with "No such file or directory".
A chain that another chain jumps to can't be removed.

## Removing single rules: Echo::Handles

The kernel identifies a rule only by its **handle**, a number it picks when it creates the
rule (`nft -a list ruleset` shows them). nftpp learns the handles only if you ask for them:

```cpp
batch.commit(fw, Echo::Handles);   // or replace(fw, Echo::Handles)
// ...
batch.remove(ssh_rule);            // ssh_rule.handle() is set: this works
```

> **Without `Echo::Handles`, `remove(rule)` cannot work.** It throws `std::logic_error`
> ("the rule has no handle ...") instead of guessing. `Echo::None` is the default because it
> is faster: the kernel sends nothing back on success. `Echo::Handles` costs one small reply
> per rule.

`Rule::handle()` returns the handle, or nothing. nftpp clears it whenever it would no longer
be right:

| After | Handles of the affected rules |
|---|---|
| `commit(table)` / `replace(table)` with `Echo::None` | cleared |
| `commit(table)` / `replace(table)` with `Echo::Handles` | the new rules' handles |
| `remove(table)`, `remove(chain)`, `flush(chain)`, `remove(rule)` | cleared |

The kernel numbers rules per table and starts again when a table is recreated, so an old
handle could point at a different rule. If you change the ruleset with other tools, or with a
different `Table` object of the same name, handles held by your `Rule` objects may be stale.
Removing a rule whose handle no longer exists throws `BatchError`.

## Errors

Every method throws `BatchError` when the kernel rejects the transaction (see below), and
`std::system_error` when it can't be sent:

| Error | Cause |
|---|---|
| `EMSGSIZE` | the batch is larger than the socket send buffer can be raised to, or needs more pages than the system allows in one send |
| `ENOBUFS` | with `Echo::Handles` only: the batch **was applied**, but the replies overflowed the receive buffer and some handles were lost (raise `net.core.rmem_max`) |
| other errno | `sendmsg`, `poll` or `recvfrom` failed |

The `Batch` constructor throws `std::runtime_error` if it can't open the netlink socket.

## BatchError

Thrown when the kernel rejects the transaction: a bad rule, a chain type the hook doesn't
allow, a missing table, missing permissions. **Nothing was applied.** It derives from
`std::system_error`.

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
    ObjectKind kind;                      // Table, Chain, Rule, or Unknown (the batch itself)
    std::string table;
    std::string chain;                    // empty for Table / Unknown
    std::optional<size_t> rule_index;     // a rule being added: position in its chain, from 0
    std::optional<uint64_t> rule_handle;  // a rule being removed: its handle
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
