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

Throws `std::system_error` when the batch can't be sent:

| Error | Cause |
|---|---|
| `EMSGSIZE` | the batch is larger than the socket send buffer can be raised to, or needs more pages than the system allows in one send |
| other errno | `sendmsg`, `poll` or `recvfrom` failed |

The `Batch` constructor throws `std::runtime_error` if it can't allocate the batch or open the
netlink socket.

## Limitations

- **Kernel rejections don't throw yet.** If the kernel rejects the batch (a bad rule, an unknown
  chain type, missing permissions), nothing is applied, but `commit()` prints the rejected
  table, chain or rule and the kernel's message to standard output and returns normally. It
  will throw `BatchError` instead in a later version.
- **Use one `Batch` per commit.** A `Batch` keeps everything it has sent, so a second `commit()`
  on the same object sends the first table again.
- **Committing a table again adds its rules again.** Tables and chains that already exist are
  reused, but rules are always appended, so you get duplicates.
- A `Batch` can't be copied.
