# Batch error reporting — work plan

Goal: when the kernel rejects a batch, `Batch::commit()` throws one `BatchError`
that lists **every** failure, each pointing at the table/chain/rule that caused
it, plus the kernel's extended-ACK details where available.

---

## Status (2026-11-25)

Done and verified:

- [x] `NETLINK_EXT_ACK` + `NETLINK_CAP_ACK` enabled in `Batch()` (best-effort, return ignored on purpose)
- [x] `mnl_socket_close` in `~Batch()`
- [x] `ObjectKind` + `Origin` (indexes only) in the anonymous namespace of `src/batch.cpp`
- [x] `commit()` records one `Origin` per message via `push_back`; `first_seq` = the table's seq
- [x] `Table::name()` and `Table::chain(name)` added
- [x] Test: `examples/broken_batch.cpp`, built with `-DNFTPP_BUILD_EXAMPLES=ON`

**Branch:** `batch-error-reporting` (not pushed, not merged into `main`). Commits
`6bca1e9` (build fixes) and `b7e630f` (this work, WIP). After those: rule-order fix
(`NLM_F_APPEND`), `CHANGELOG.md`, `examples/basic_firewall.cpp`, `docs/testing-plan.md`.
Check what's still uncommitted with `git status`.

Test output today (debug prints):

```
Chain 1 0        <- chain#1 "bad" (nat can't hook forward)
Rule  1 0        <- cascade: chain missing
Rule  1 1        <- cascade: chain missing
commit() returned normally      <- WRONG for now: the throw was removed
```

Also confirmed: the batch is atomic (`nft list ruleset` afterwards is empty, even
the valid chain#0 is gone).

Run the test with:

```bash
cmake -B build -DNFTPP_BUILD_EXAMPLES=ON && cmake --build build
unshare -rn ./build/broken_batch
```

`unshare -rn` = new user + network namespace: you're root inside, the host
firewall is untouched, everything vanishes when the process exits.

---

## Step 1 — Bounds-check the lookup (do this first, it's a crash)

`src/batch.cpp`, receive loop:

```cpp
int idx = nlh->nlmsg_seq - first_seq;
auto orgn = origins[idx];
```

- An error on the batch-begin message (seq `first_seq - 1`) gives `idx = -1` → UB.
  Same for batch-end (one past the last slot).
- Fix: `size_t idx = static_cast<uint32_t>(err_seq - first_seq);` then
  `if (idx < origins.size())` → use it, else → `Unknown` / batch-level.
- Read the seq from `msg_err->msg.nlmsg_seq` (the echoed request header), not
  `nlh->nlmsg_seq` (the reply header). Same value in practice, but the echoed one
  is the one that *means* "the message that failed".

## Step 2 — Public types in `include/nftpp/batch.hpp`

These are what users see, so they hold **names**, not indexes.

```cpp
enum class ObjectKind { Table, Chain, Rule, Unknown };   // public now — move it here,
                                                         // keep Origin internal

struct ErrorLocation {
    ObjectKind kind;
    std::string table;
    std::string chain;                 // empty for Table / Unknown
    std::optional<size_t> rule_index;  // only for Rule
};

struct BatchFailure {
    uint32_t seq;
    std::error_code code;                    // std::error_code(-msg_err->error, std::generic_category())
    ErrorLocation where;
    std::optional<std::string> kernel_msg;   // NLMSGERR_ATTR_MSG   (step 5)
    std::optional<uint32_t> bad_attr_offset; // NLMSGERR_ATTR_OFFS  (step 5)
    // step 7 adds: std::optional<size_t> expr_index; std::string expr_name;
};

class BatchError : public std::system_error {
    std::vector<BatchFailure> m_failures;
public:
    BatchError(std::vector<BatchFailure> failures);   // base gets failures[0].code + summary
    const std::vector<BatchFailure> &failures() const noexcept;
};
```

Think about:

- `std::system_error(std::error_code, const std::string&)` is the base ctor you want.
  You need the summary string *before* calling it — a static helper
  `make_summary(const std::vector<BatchFailure>&)` solves that.
- Construct the base from `failures[0]` → the vector must be non-empty and sorted
  first. Who guarantees that: the constructor or the caller?
- Optional: `std::string describe(const BatchFailure&)` as a free function, so users
  can print each failure the same way the summary does.

## Step 3 — Resolve and collect in `commit()`

Replace the debug prints with:

1. `std::vector<BatchFailure> failures;` before the receive loop.
2. For each error: look up the `Origin` (step 1), turn it into an `ErrorLocation`:
   - `table.name()` always
   - `table.chains()[o.chain_idx].name()` for Chain / Rule
   - `o.rule_idx` → `rule_index` for Rule only
3. `push_back` a `BatchFailure`.

Names are resolved **only here, on failure** — successful commits pay nothing.

## Step 4 — Throw

After the receive loop:

```cpp
if (!failures.empty()) {
    std::sort(... by seq ...);   // lowest seq first = most likely root cause
    throw BatchError(std::move(failures));
}
```

Sorting by raw seq breaks if `m_seq` wraps past `UINT32_MAX` mid-batch. Sort by
`seq - first_seq` (the slot) instead and the wrap is harmless.

Summary format suggestion (`what()`):

```
batch rejected: chain 't/bad': Operation not supported (+2 more)
```

One line, first failure in full, count of the rest. Everything else lives in
`failures()`.

Re-run the test. Expected last line: `caught: batch rejected: ...` and exit code 1.
Update `examples/broken_batch.cpp` to catch `BatchError` and loop over `failures()`.

## Step 5 — Parse the extended-ACK TLVs

See "How TLVs work and why they help" below for the background.

In the receive loop, for each error message:

```
if (!(nlh->nlmsg_flags & NLM_F_ACK_TLVS))  → no TLVs, done

offset = sizeof(nlmsgerr)
if (!(nlh->nlmsg_flags & NLM_F_CAPPED))      // CAP_ACK unsupported → full request echoed
    offset += msg_err->msg.nlmsg_len - sizeof(nlmsghdr)

mnl_attr_parse(nlh, offset, callback, &failure)
```

`mnl_attr_parse`'s offset is counted **from the start of the payload** (after the
reply's `nlmsghdr`), which is exactly what the arithmetic above gives.

Callback (a plain function or a captureless lambda; `data` = `BatchFailure*`):

```
switch (mnl_attr_get_type(attr))
    NLMSGERR_ATTR_MSG:  validate MNL_TYPE_NUL_STRING → kernel_msg = mnl_attr_get_str(attr)
    NLMSGERR_ATTR_OFFS: validate MNL_TYPE_U32        → bad_attr_offset = mnl_attr_get_u32(attr)
    default: ignore
return MNL_CB_OK;
```

Constants live in `<linux/netlink.h>` (`NLMSGERR_ATTR_*`, `NLM_F_CAPPED`,
`NLM_F_ACK_TLVS`).

Tip: **first just print whatever TLVs come back** for the broken batch before
designing around them. nf_tables fills `MSG` rarely and `OFFS` more often, and it
varies with the error and the kernel version. Find out what your kernel actually sends.

## Step 6 — Receive-side hardening

Matters more now that many errors can come back:

- `rbuf` is `MNL_SOCKET_BUFFER_SIZE` (~8 KB). With CAP_ACK each error is small, but if
  CAP_ACK isn't supported a big rule is echoed whole. Consider `MNL_SOCKET_DUMP_SIZE`
  (32 KB) or bigger.
- If the socket's **receive** buffer overflows, the kernel drops errors silently and
  `recvfrom` fails with `ENOBUFS`. `nft` raises `SO_RCVBUF` in proportion to the batch
  size, which is worth copying. At minimum, give `ENOBUFS` a clear error message
  ("some errors were lost").

## Step 7 (stretch) — Turn `OFFS` into "expression #N (name)"

This is where TLVs really pay off — see below. Plan:

1. Add `const nlmsghdr *nlh` to `Origin`, filled in when you build each message.
   The batch pages stay alive until `m_batch` is freed/reset, so the pointer is
   valid while you resolve errors. **Resolve before any future batch reset.**
2. On failure with `bad_attr_offset` and kind == Rule:
   - parse the original rule message: `mnl_attr_parse(orig_nlh, sizeof(nfgenmsg), ...)`
   - find `NFTA_RULE_EXPRESSIONS` (a nest) → iterate its `NFTA_LIST_ELEM`s with
     `mnl_attr_for_each_nested`
   - each elem covers bytes `[(char*)elem - (char*)orig_nlh, + elem->nla_len)`;
     the one containing `bad_attr_offset` is the culprit → its position = `expr_index`
   - inside that elem, `NFTA_EXPR_NAME` is the expression name ("payload", "cmp", "nat", ...)
3. Result: `chain 't/input', rule #1, expression #3 (payload): Operation not supported`

---

## How TLVs work and why they help

The errno alone is vague: `EINVAL` or `EOPNOTSUPP` on a rule with 8 expressions
doesn't tell you which one. Seq + `Origin` gets you to the **rule**; TLVs get you
**inside** it.

| Question                          | Answered by               |
|-----------------------------------|---------------------------|
| Which object failed?              | seq + `Origin` (done)     |
| Why?                              | errno (`msg_err->error`)  |
| Which part of it?                 | `NLMSGERR_ATTR_OFFS`      |
| Any explanation from the kernel?  | `NLMSGERR_ATTR_MSG`       |

- **`OFFS`** is a byte offset into *your own* request message. You still have that
  message (in `m_batch`), so you can walk it and find which attribute sits at that
  offset → which expression. This is how `nft` underlines the exact bad part of a
  rule with `^^^^`.
- **`MSG`** is free text from the kernel (when the code path sets it). Pass it straight
  through to users.
- Newer kernels (6.0+) can also send `NLMSGERR_ATTR_MISS_TYPE` / `MISS_NEST`: "you
  forgot required attribute X". Useful for spotting bugs in nftpp's own serialization.
  Treat them like `OFFS`: optional, ignored if absent.

Rule of thumb: everything from TLVs is **optional**. The error report must make sense
without them (old kernels, error paths that don't set them); they only add detail.

---

## Bugs noticed along the way (not part of this work)

- **Rule order (FIXED 2026-11-25):** rules were sent without `NLM_F_APPEND`, so the
  kernel prepended them and every chain came out reversed. Now
  `NLM_F_CREATE | NLM_F_APPEND`. Found by running `examples/basic_firewall.cpp`; see
  `docs/testing-plan.md`.
- **Include order:** user code that includes `<linux/netfilter.h>` *before* nftpp
  headers fails with `redefinition of struct in_addr`. Fix: public headers include
  `<netinet/in.h>` first, or export nftpp's own family/hook constants so users don't
  need kernel headers.
- **`Rule::parse_prefix`** returns 128 when there's no `/`. Correct for IPv6, wrong for
  IPv4 (should be 32). (It was also defined without `Rule::` → link error; now fixed.)
- **`Chain::operator=(Chain&&)`**: `if (m_chain = nullptr)` is an *assignment*, so the old
  chain is never freed. Should be `!=`.
- **`Batch()` ctor:** if `nftnl_batch_alloc` fails, the socket is already open when it
  throws → leak (the dtor doesn't run for a ctor that threw).
- **`commit()` twice** on one `Batch` re-sends the first batch's messages (`m_batch` is
  never reset).
- `#pragma once` in `src/batch.cpp` does nothing.
- `m_fd` naming: the member is `fd`; every other member uses `m_`.
