# nftpp API reference

One page per part of the library. For a walk-through, see [../guide.md](../guide.md); for how
nftables itself works, see [../concepts.md](../concepts.md).

> These pages were written by Claude, Anthropic's AI assistant, from the nftpp source code.

```cpp
#include <nftpp/nftpp.hpp>   // everything; or include the single headers below
```

| Page | Header | Contents |
|---|---|---|
| [table.md](table.md) | `nftpp/table.hpp` | `Table`, `Family` |
| [chain.md](chain.md) | `nftpp/chain.hpp` | `Chain`, `BaseConfig`, `ChainType`, `Hook`, `Priority`, `Policy` |
| [rule.md](rule.md) | `nftpp/rule.hpp` | matches and actions on a `Rule` |
| [nat.md](nat.md) | `nftpp/rule.hpp`, `nftpp/types.hpp` | `dnat`, `snat`, `masquerade`, `NatTarget`, `NatFlag` |
| [types.md](types.md) | `nftpp/types.hpp`, `nftpp/flags.hpp` | `CtState`, `CtStatus`, `BitMatch`, `L4Proto`, combining flags with `\|` |
| [batch.md](batch.md) | `nftpp/batch.hpp` | `Batch::commit()`: sending a table to the kernel |

## Conventions

- Everything lives in namespace `nftpp`. Examples below assume `using namespace nftpp;`.
- Every `Rule` method returns `Rule &`, so calls chain:
  `chain.rule().match_dport(22, L4Proto::TCP).accept();`
- Bad input throws `std::invalid_argument` when the rule is built, not when it is committed.
  `std::runtime_error` means libnftnl failed to allocate.
- `Table`, `Chain`, `Rule` and `Batch` own libnftnl objects. They can be moved but not copied.
- You never need kernel headers such as `<linux/netfilter.h>`. If you include one yourself,
  include it *after* the nftpp headers.
- Each object exposes its libnftnl handle through `native_handle()`, for attributes nftpp does
  not wrap. Don't free the handle, and don't change attributes nftpp manages (name, table, type,
  hook, priority, policy).
