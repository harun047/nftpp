# From a kernel error offset to `^^^^^`

Notes on turning an extended-ack error reply into a pointer at the exact
field that failed, and printing it nft-style.

Everything below was compiled (`g++ -std=c++17 -Wall -Wextra`) and run against a
real rule built with libnftnl. The output in section 7 comes from that run.

---

## 0. Words used here

| Word | Meaning |
|---|---|
| **envelope / attribute / TLV** | `struct nlattr` (4 bytes: `nla_len`, `nla_type`) followed by its data |
| **label** | the 4-byte `nlattr` itself |
| **data / value** | the bytes right after the label: `attr + 4`, size `nla_len - 4` |
| **nested** | an envelope whose data is more envelopes (`NLA_F_NESTED` bit set in `nla_type`) |
| **sent** | pointer to the start of *our* message inside `m_batch` (the `nlh` returned by `nftnl_*_nlmsg_build_hdr`) |
| **offs** | the value of `NLMSGERR_ATTR_OFFS`: a byte offset from the start of `sent` |

Reading any envelope:

```cpp
mnl_attr_get_type(a)         // a->nla_type & NLA_TYPE_MASK  (strips NESTED / BYTEORDER bits)
mnl_attr_get_payload(a)      // (char *)a + 4   → where the data is
mnl_attr_get_payload_len(a)  // a->nla_len - 4  → how much data
mnl_attr_get_u32(a)          // *(uint32_t *)(a + 4)
mnl_attr_get_str(a)          // (const char *)(a + 4)
```

Nothing in the bytes says "this is a u32" or "this is a string". The
**type number plus the kernel header documentation** tells you. That's why
you call `mnl_attr_validate(a, MNL_TYPE_U32)` before `get_u32`.

> **C++ gotcha:** libmnl's `mnl_attr_for_each` / `mnl_attr_for_each_nested`
> macros **do not compile in C++**. They assign `void*` to `nlattr*`, which is
> fine in C and an error in C++. Use the `for_each_attr` helper below instead.

---

## 1. The walker everything else uses

```cpp
// Walk envelopes in [begin, end). fn returns false to stop early.
template <class Fn>
void for_each_attr(const void *begin, const void *end, Fn &&fn)
{
    const char *p = static_cast<const char *>(begin);
    const char *e = static_cast<const char *>(end);
    while (p < e)
    {
        const auto *a = reinterpret_cast<const nlattr *>(p);
        if (!mnl_attr_ok(a, static_cast<int>(e - p)))   // room for label? len sane? fits?
            break;
        if (!fn(a))
            break;
        p += MNL_ALIGN(a->nla_len);                       // label + data + padding
    }
}

// envelopes of a netfilter message: after nlmsghdr (16) + nfgenmsg (4)
const void *msg_attrs_begin(const nlmsghdr *n) { return mnl_nlmsg_get_payload_offset(n, sizeof(nfgenmsg)); }
const void *msg_attrs_end  (const nlmsghdr *n) { return mnl_nlmsg_get_payload_tail(n); }

// envelopes inside a nested envelope: its data area
const void *nest_begin(const nlattr *a) { return mnl_attr_get_payload(a); }
const void *nest_end  (const nlattr *a) { return (const char *)mnl_attr_get_payload(a) + mnl_attr_get_payload_len(a); }

uint32_t offset_of(const nlmsghdr *sent, const nlattr *a)
{
    return (const char *)a - (const char *)sent;
}
```

One loop works for every level. Only `begin` and `end` change:

| Walking... | begin | end |
|---|---|---|
| top level of our message | `msg_attrs_begin(sent)` | `msg_attrs_end(sent)` |
| inside a nested envelope `a` | `nest_begin(a)` | `nest_end(a)` |
| TLVs of an error reply | `mnl_nlmsg_get_payload_offset(nlh, off)` | `mnl_nlmsg_get_payload_tail(nlh)` |

---

## 2. Step 1: get `offs` out of the reply

```cpp
struct ExtAck {
    int error = 0;                 // 0 or -errno
    std::optional<uint32_t> offs;  // NLMSGERR_ATTR_OFFS
    std::string msg;               // NLMSGERR_ATTR_MSG
};

ExtAck parse_error(const nlmsghdr *nlh)            // nlh = one NLMSG_ERROR reply
{
    ExtAck r;
    if (mnl_nlmsg_get_payload_len(nlh) < sizeof(nlmsgerr))
        return r;

    const auto *err = static_cast<const nlmsgerr *>(mnl_nlmsg_get_payload(nlh));
    r.error = err->error;

    if (!(nlh->nlmsg_flags & NLM_F_ACK_TLVS))        // flag is in the REPLY header
        return r;

    size_t off = sizeof(nlmsgerr);                    // 20 = error + copy of our header
    if (!(nlh->nlmsg_flags & NLM_F_CAPPED))
        off += mnl_nlmsg_get_payload_len(&err->msg);  // skip echoed payload

    for_each_attr(mnl_nlmsg_get_payload_offset(nlh, off),   // nlh + 16 + off
                  mnl_nlmsg_get_payload_tail(nlh),          // nlh + nlmsg_len
                  [&](const nlattr *a) {
        switch (mnl_attr_get_type(a)) {
        case NLMSGERR_ATTR_MSG:
            if (mnl_attr_validate(a, MNL_TYPE_NUL_STRING) == 0) r.msg = mnl_attr_get_str(a);
            break;
        case NLMSGERR_ATTR_OFFS:
            if (mnl_attr_validate(a, MNL_TYPE_U32) == 0) r.offs = mnl_attr_get_u32(a);
            break;
        default: break;                               // unknown kinds: ignore
        }
        return true;
    });
    return r;
}
```

Reply layout (capped):

```
0   reply nlmsghdr (16)   flags = CAPPED | ACK_TLVS, seq = which msg failed
16  nlmsgerr (20)         error, copy of our header
36  TLVs ...              until nlh->nlmsg_len
```

---

## 3. Step 2: turn `offs` into an envelope in our message

`offs` counts from the **start of our message** (`sent`). It doesn't count from
the reply, and it doesn't count from the batch.

```cpp
const nlattr *bad_attr(const nlmsghdr *sent, uint32_t offs)
{
    const uint32_t fixed = MNL_NLMSG_HDRLEN + MNL_ALIGN(sizeof(nfgenmsg));  // 20
    if (offs < fixed || offs + sizeof(nlattr) > sent->nlmsg_len)
        return nullptr;                                   // bogus offset
    const auto *a = (const nlattr *)((const char *)sent + offs);
    if (a->nla_len < sizeof(nlattr) || offs + a->nla_len > sent->nlmsg_len)
        return nullptr;                                   // bogus envelope
    return a;
}
```

This only works if you **kept `sent`**. Store it in `Origin` when you build
each message in `commit()`:

```cpp
nlmsghdr *nlh = nftnl_rule_nlmsg_build_hdr(buf, NFT_MSG_NEWRULE, ...);
nftnl_rule_nlmsg_build_payload(nlh, r.native_handle());
origins.push_back({ObjectKind::Rule, ci, ri, nlh});      // nlh == sent
```

`m_batch` must still be alive and not reset when you read the replies. That holds
inside `commit()`, which reads replies right after `sendmsg`. Existing
messages don't move when nftnl adds a new batch page.

---

## 4. Step 3: why the envelope alone isn't enough

Once you have `bad`, you can read `type`, `len` and the value. But **the type
number means different things at different depths**. From the test run:

| offs | what `bad` really is | `mnl_attr_get_type(bad)` |
|---|---|---|
| 32 | `NFTA_RULE_CHAIN` (top level of a rule) | **2** |
| 84 | `NFTA_LIST_ELEM` (expression #1, inside EXPRESSIONS) | **1** |
| 88 | `NFTA_EXPR_NAME` (inside expression #1) | **1** |

Type `1` at the top level of a rule would be `NFTA_RULE_TABLE`. On its own,
"type 1" tells you nothing. You need to know which envelopes contain it.
That chain of containers is the **path**.

---

## 5. Step 4: walk the path (nested envelopes)

Start at the top level. Find the envelope whose byte range contains `offs`.
If it's nested and doesn't start exactly at `offs`, go inside and repeat.

```
our NEWRULE, offs = 88
├─ [20..31]  type 1  NFTA_RULE_TABLE "filter"        88 not in range
├─ [32..43]  type 2  NFTA_RULE_CHAIN "inptu"         88 not in range
└─ [44..  ]  type 4  NFTA_RULE_EXPRESSIONS (nested)  88 in range → go in      path: (4,#2)
     ├─ [48..83]  type 1  LIST_ELEM #0 "meta"        not in range
     └─ [84..  ]  type 1  LIST_ELEM #1 "cmp"         in range, 84≠88 → go in   path: (1,#1)
          └─ [88..95] type 1 NFTA_EXPR_NAME "cmp"    starts at 88 → stop      path: (1,#0)
```

`#n` is the position among siblings. For a `LIST_ELEM`, that's the expression
index.

```cpp
struct PathStep {
    uint16_t type;       // nla_type without flag bits
    size_t   index;      // position among siblings
    const nlattr *attr;  // the envelope itself (read its value if you want)
};

std::vector<PathStep> locate(const nlmsghdr *sent, uint32_t offs)
{
    std::vector<PathStep> path;
    const char *target = (const char *)sent + offs;
    const void *begin = msg_attrs_begin(sent);
    const void *end   = msg_attrs_end(sent);

    bool descend = true;
    while (descend)
    {
        descend = false;
        size_t index = 0;
        for_each_attr(begin, end, [&](const nlattr *a) {
            const char *p = (const char *)a;
            if (target >= p && target < p + a->nla_len)        // target inside this one
            {
                path.push_back({mnl_attr_get_type(a), index, a});
                if (p != target && (a->nla_type & NLA_F_NESTED))
                {
                    begin = nest_begin(a);                     // one level deeper
                    end   = nest_end(a);
                    descend = true;
                }
                return false;                                  // done with this level
            }
            ++index;
            return true;
        });
    }
    return path;
}
```

This relies on `NLA_F_NESTED` being set on nested envelopes. libmnl's
`mnl_attr_nest_start` (which libnftnl uses) sets it. The test confirms that.

Interpreting a path:

| path[0].type (for NEWRULE) | meaning |
|---|---|
| `NFTA_RULE_TABLE` | bad table reference |
| `NFTA_RULE_CHAIN` | bad chain reference |
| `NFTA_RULE_EXPRESSIONS` + `path[1].index = i` | expression #i failed |

Which enum to use for `path[0]` comes from `NFNL_MSG_TYPE(sent->nlmsg_type)`
(`NEWTABLE` → `NFTA_TABLE_*`, `NEWCHAIN` → `NFTA_CHAIN_*`, `NEWRULE` → `NFTA_RULE_*`).

---

## 6. Step 5: the carets

### How nft does it

nft starts with **text** typed by the user, so it knows which characters
produced each part. While building each message, right before it adds an
attribute, it records the current message length (the offset where that attribute
is about to start) together with the parser location of the text it came from
(`cmd_add_loc()` in nftables' `src/mnl.c`). On error, it looks up the
recorded entry whose offset equals `OFFS` and prints that text location with
carets.

### Why nftpp can't copy that exactly

1. There's no source text, because the user built C++ objects.
2. `nftnl_*_nlmsg_build_payload` writes all attributes in one call, so we
   can't note offsets one attribute at a time while building.

### What we do instead

It's the same idea in reverse:

1. **Render** the sent message as a line of text by walking its envelopes.
2. For each envelope that produced some text, record a **span**:
   `{offset, nla_len, column, width}`.
3. On error, choose the **innermost span whose `[offset, offset + nla_len)`
   contains `offs`**, and print carets at its column.

Matching by containment instead of equality means that if the kernel
points *inside* an expression (offs 88), you still underline that expression.

```cpp
struct Span { uint32_t offset; uint16_t len; size_t col; size_t width; };
struct Line { std::string text; std::vector<Span> spans; };

// append "label value", remembering which envelope produced `value`
void put(Line &l, const nlmsghdr *sent, const nlattr *a, const char *label, const std::string &value)
{
    if (!l.text.empty()) l.text += ' ';
    if (*label) { l.text += label; l.text += ' '; }
    l.spans.push_back({offset_of(sent, a), a->nla_len, l.text.size(), value.size()});
    l.text += value;
}

std::string expr_name(const nlattr *elem)               // NFTA_EXPR_NAME inside a LIST_ELEM
{
    std::string name = "?";
    for_each_attr(nest_begin(elem), nest_end(elem), [&](const nlattr *a) {
        if (mnl_attr_get_type(a) == NFTA_EXPR_NAME) { name = str_of(a); return false; }
        return true;
    });
    return name;
}

Line render(const nlmsghdr *sent)
{
    Line l;
    const uint16_t cmd = NFNL_MSG_TYPE(sent->nlmsg_type);
    const auto *nfg = static_cast<const nfgenmsg *>(mnl_nlmsg_get_payload(sent));

    l.text = cmd == NFT_MSG_NEWTABLE ? "table" : cmd == NFT_MSG_NEWCHAIN ? "chain"
           : cmd == NFT_MSG_NEWRULE  ? "rule"  : "msg";
    l.text += ' ';
    l.text += family_name(nfg->nfgen_family);           // fixed header, not an envelope: no span

    for_each_attr(msg_attrs_begin(sent), msg_attrs_end(sent), [&](const nlattr *a) {
        const uint16_t t = mnl_attr_get_type(a);
        switch (cmd) {
        case NFT_MSG_NEWTABLE:
            if (t == NFTA_TABLE_NAME) put(l, sent, a, "", str_of(a));
            break;
        case NFT_MSG_NEWCHAIN:
            if      (t == NFTA_CHAIN_TABLE) put(l, sent, a, "", str_of(a));
            else if (t == NFTA_CHAIN_NAME)  put(l, sent, a, "", str_of(a));
            else if (t == NFTA_CHAIN_TYPE)  put(l, sent, a, "type", str_of(a));
            break;
        case NFT_MSG_NEWRULE:
            if      (t == NFTA_RULE_TABLE) put(l, sent, a, "", str_of(a));
            else if (t == NFTA_RULE_CHAIN) put(l, sent, a, "", str_of(a));
            else if (t == NFTA_RULE_EXPRESSIONS) {
                const size_t first_col = l.text.size() + 1;
                for_each_attr(nest_begin(a), nest_end(a), [&](const nlattr *elem) {
                    put(l, sent, elem, "", expr_name(elem));
                    return true;
                });
                // whole-list span, in case the kernel blames the container itself
                l.spans.push_back({offset_of(sent, a), a->nla_len, first_col, l.text.size() - first_col});
            }
            break;
        }
        return true;
    });
    return l;
}

std::string carets(const Line &l, uint32_t offs)
{
    const Span *best = nullptr;
    for (const auto &s : l.spans)
        if (offs >= s.offset && offs < s.offset + s.len && (!best || s.len < best->len))
            best = &s;                                   // smallest containing span = innermost
    if (!best) return {};
    return std::string(best->col, ' ') + std::string(std::max<size_t>(best->width, 1), '^');
}
```

(`str_of(a)` = `mnl_attr_validate(a, MNL_TYPE_NUL_STRING) == 0 ? mnl_attr_get_str(a) : "?"`.
`family_name` maps `NFPROTO_INET → "inet"`, `NFPROTO_IPV4 → "ip"`, and so on.)

---

## 7. What it prints (real run)

The rule is `table filter`, chain `inptu` (typo), expressions `meta l4proto` and `cmp == 6`.
The error replies were built by hand with `OFFS` set to each case:

```
offs=32   path: (type 2, #1)
Error: No such file or directory
rule inet filter inptu meta cmp
                 ^^^^^

offs=84   path: (type 4, #2) (type 1, #1)
Error: No such file or directory
rule inet filter inptu meta cmp
                            ^^^

offs=88   path: (type 4, #2) (type 1, #1) (type 1, #0)
Error: No such file or directory
rule inet filter inptu meta cmp
                            ^^^
```

---

## 8. Wiring it into `Batch::commit`

```cpp
for (const nlmsghdr *nlh = ...; mnl_nlmsg_ok(nlh, len); nlh = mnl_nlmsg_next(nlh, &len))
{
    if (nlh->nlmsg_type != NLMSG_ERROR) continue;

    ExtAck x = parse_error(nlh);
    if (x.error == 0) continue;

    const uint32_t idx = nlh->nlmsg_seq - first_seq;
    if (idx >= origins.size()) continue;                 // batch begin/end or unknown
    const Origin &o = origins[idx];

    std::string where;
    if (x.offs && bad_attr(o.sent, *x.offs)) {
        Line l = render(o.sent);
        where = l.text + "\n" + carets(l, *x.offs);
        // or: auto path = locate(o.sent, *x.offs);  for programmatic info
    }
    // throw / collect: strerror(-x.error), x.msg, o.kind(), o.chain_idx, o.rule_idx, where
}
```

---

## 9. Caveats

- **How deep `OFFS` points depends on the kernel code.** For expression failures
  in `nf_tables_newrule`, it usually points at the `LIST_ELEM` (the whole
  expression). For lookups, it points at `NFTA_RULE_CHAIN` / `NFTA_RULE_TABLE`. Some
  paths set nothing, and then you only have errno + `Origin`.
- **No `OFFS` doesn't mean no information.** `Origin` still tells you which
  table, chain or rule failed.
- **Unknown TLV types:** ignore them. New kinds get added
  (`POLICY` 5.10+, `MISS_TYPE`/`MISS_NEST` 6.0+).
- **Always validate before reading** (`bad_attr` bounds checks,
  `mnl_attr_validate`). Everything comes from the kernel, but a bug or a bad
  offset shouldn't make you read outside your buffer.
- `alignas(nlmsghdr) char rbuf[...]` makes the receive buffer's alignment explicit.
