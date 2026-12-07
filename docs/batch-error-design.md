# How batch error reporting fits together

Three separate jobs:

1. carrying an error code
2. giving a readable one-line summary
3. showing exactly where the error is

`std::system_error` handles the first two. The carets (`^^^`) are a separate job
that only fits in at one specific point.

See also: [netlink-error-offsets.md](netlink-error-offsets.md) (reply layout, TLVs,
path walking) and [batch-errors-plan.md](batch-errors-plan.md) (the step-by-step plan).

---

## 1. What `std::system_error` is

It's the standard library's exception for "an OS call failed with an errno":

```
std::exception                 what()            ← every C++ program can catch this
  └─ std::runtime_error
       └─ std::system_error    what() + code()   ← code() is an std::error_code
            └─ nftpp::BatchError   + failures()  ← our extra detail
```

`std::error_code` is two things: an int (e.g. `95`) and a category
(e.g. `generic_category`) that knows how to turn that int into text
(`"Operation not supported"`). When you build one:

```cpp
throw std::system_error(std::error_code(EOPNOTSUPP, std::generic_category()),
                        "batch rejected: chain 't/bad'");
```

`what()` returns both parts joined, so in libstdc++ you get:

```
batch rejected: chain 't/bad': Operation not supported
```

The standard only promises that `what()` contains your text and the code's
message. Joining them with `": "` is what libstdc++ does.

You never call `strerror` yourself, and the errno stays available as a number for
code that wants to check it.

---

## 2. How that standardizes error handling

Inheriting from `system_error` lets each caller choose how much detail to deal
with, without nftpp forcing anything on them.

**Level 1: the caller knows nothing about nftpp.**

```cpp
catch (const std::exception &e) { std::cerr << e.what() << "\n"; }
```
```
batch rejected: chain 't/bad': Operation not supported (+2 more)
```

This is useful with zero effort. Generic `main()` wrappers, logging frameworks and
test runners all handle it.

**Level 2: the caller wants to react to the kind of error.**

```cpp
catch (const std::system_error &e)
{
    if (e.code() == std::errc::operation_not_supported)
        /* kernel lacks a module, try a fallback */;
}
```

`std::errc` is portable, so they compare against names rather than raw numbers.

**Level 3: the caller wants everything.**

```cpp
catch (const nftpp::BatchError &e)
{
    for (const auto &f : e.failures())
        std::cerr << nftpp::describe(f) << "\n";   // full detail, incl. ^^^
}
```

This is why the plan says "derive from system_error": it slots into the error
handling C++ code already has. A custom exception that didn't derive from
`system_error` would force everyone to know about `BatchError` before they could
print anything.

---

## 3. Where the `^^^` fits

`BatchError` doesn't produce carets by itself. Carets need three things:

1. The **bytes we sent** (`origin.hdr`, inside `m_batch`)
2. The **offset** from the kernel (`OFFS`)
3. Some **text** to put the carets under

There's a timing problem: the bytes only live **inside `commit()`**. By the time
the user catches the exception, `commit()` has returned, and `m_batch` is about to
be reset or reused. Any pointer stored in the exception would dangle.

So the rule is to **resolve everything while the bytes are still alive, and store
only plain data in the exception**:

```
inside commit()                                          inside BatchFailure (plain data)
────────────────────────────────────────────────         ─────────────────────────────────
read_error(nlh)        → code, seq, OFFS, MSG    ──►     code, kernel_msg
origins[seq-first]     → kind, ci, ri            ──►
table / chain names    → "t", "bad"              ──►     where {Rule, "t", "bad", 1}
locate(origin.hdr,OFFS)→ path                    ──►     expr_index = 1, expr_name = "cmp"
render + carets        → text line + column      ──►     snippet = "rule inet t bad meta cmp"
                                                         caret_col = 26, caret_len = 3
───────────── m_batch can die after this ──────────────
throw BatchError(failures)
```

Then `describe(f)` only formats data it already has:

```
Error: Operation not supported
rule inet t bad meta cmp
                     ^^^
```

`what()` stays a single line (Level 1), and `describe()` gives the multi-line
nft-style view (Level 3). Both read from the same `BatchFailure`, so they can
never disagree.

---

## 4. The whole picture

```
 user code                      nftpp                                  kernel
 ─────────                      ─────                                  ──────
 batch.commit(table) ───►  build messages, record Origin{kind,ci,ri,hdr}
                           sendmsg ──────────────────────────────────►  validates batch
                                                                        rejects → NLMSG_ERROR
                           recv ◄──────────────────────────────────── (one per failed msg)
                           for each reply:
                             read_error      → KernelError
                             Origin lookup   → which object
                             locate + render → which part + snippet
                             → BatchFailure (plain data)
                           throw BatchError ──┐
 catch ◄──────────────────────────────────────┘
   std::exception  → what()            one line
   system_error    → code()            react by errno
   BatchError      → failures()        loop, describe() → ^^^
```

Each piece has a place in this:

| Piece | File | Job |
|---|---|---|
| `AttrRange`, `first_attr`, `next_attr` | `src/attr_walk.hpp/.cpp` | walk envelopes (replaces libmnl's C-only macros) |
| `locate()` | `src/attr_walk.hpp/.cpp` | `OFFS` → path to the rejected field |
| `KernelError`, `read_error()` | `src/batch.cpp` | read code, seq, `OFFS`, `MSG` from one reply |
| `Origin` | `src/batch.cpp` | seq → which table / chain / rule, plus its bytes (`hdr`) |
| `BatchFailure` | not written yet (plan step 2) | carries the resolved result as plain data |
| `BatchError` | not written yet (plan steps 2–4) | delivers it in a form standard C++ code already knows how to catch |

---

## 5. Status when this was written (2026-11-28)

| Plan step | Status |
|---|---|
| 1. Bounds-check the `origins` lookup | ✅ done |
| 2. Public types (`ErrorLocation`, `BatchFailure`, `BatchError`) | ⬜ |
| 3. Collect a `BatchFailure` per error instead of printing | ⬜ (`KernelError` already carries `code`, `seq`, `bad_offset`, `message`) |
| 4. Throw after the receive loop | ⬜ ← fixes "commit() returned normally" |
| 5. Parse the extended-ack TLVs | ✅ done (`read_error`) |
| 6. Receive-side hardening (`ENOBUFS`, buffer size) | ⬜ |
| 7. `OFFS` → "expression #N (name)" | 🟡 `locate()` exists, not yet turned into fields |

Note: step 7 in `batch-errors-plan.md` suggests `mnl_attr_for_each_nested`. That
macro doesn't compile in C++, so use `attr_walk.hpp` there.
