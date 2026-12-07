## Chains

Chains belong to a table: create them with `table.chain()`.

A base chain, equivalent to
`nft add chain inet fw incoming '{ type filter hook input priority filter; policy drop; }'`:

```cpp
nftpp::Table fw("fw", nftpp::Family::Inet);

nftpp::Chain &incoming = fw.chain("incoming");
incoming.make_base({nftpp::ChainType::Filter, nftpp::Hook::Input,
                    nftpp::Priority::Filter, nftpp::Policy::Drop});
```

A regular chain: no `make_base()`, so packets only reach it through a `jump` from another chain:

```cpp
nftpp::Chain &from_wan = fw.chain("from_wan");
```

nftpp has no `jump` yet. New to base and regular chains? See
[concepts.md](concepts.md#base-chains-and-regular-chains). Every chain setting is listed in
[api/chain.md](api/chain.md).

### Attributes nftpp doesn't wrap

nftpp covers the common chain settings, not every libnftnl attribute. For
anything else, use `native_handle()` to reach the underlying `nftnl_chain`
and set it with libnftnl directly.

For example, an ingress chain needs a device, equivalent to
`nft add chain inet fw wan_in '{ type filter hook ingress device "ether1" priority -500; }'`:

```cpp
nftpp::Chain &wan_in = fw.chain("wan_in");
wan_in.make_base({nftpp::ChainType::Filter, nftpp::Hook::Ingress, -500, std::nullopt});

// not wrapped by nftpp: set it through libnftnl
nftnl_chain_set_str(wan_in.native_handle(), NFTNL_CHAIN_DEV, "ether1");
```

When using the native handle:

- **Don't free it.** The `Chain` still owns it and frees it in its destructor.
- **Don't change attributes nftpp manages** (name, table, type, hook,
  priority, policy). nftpp keeps its own copy of these, so `name()`,
  `is_base()` and friends would return stale values.
