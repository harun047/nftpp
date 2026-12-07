// SPDX-License-Identifier: GPL-2.0-or-later

#include "nftpp/batch.hpp"
#include "attr_walk.hpp"
#include <libmnl/libmnl.h>
#include <libnftnl/chain.h>
#include <libnftnl/rule.h>
#include <libnftnl/table.h>
#include <linux/netfilter/nfnetlink.h>
#include <system_error>
#include <poll.h>
#include <algorithm>
#include <cstring>
#include <optional>
#include <string>
#include <vector>
#include <memory>

static const size_t BATCH_PAGE_SIZE = getpagesize() * 32;            // 128 KB pages
static const size_t BATCH_OVERRUN_SIZE = UINT16_MAX + getpagesize(); // covers max_msg_size

namespace
{

    using nftpp::ObjectKind;

    // which of our objects a message in the batch came from
    struct Origin
    {
        nftpp::ErrorLocation where;
        const nftpp::Rule *rule = nullptr; // NEWRULE: for its text in errors, and its echoed handle
        const nlmsghdr *hdr = nullptr;     // the message inside the batch buffer: only valid during the transaction
    };

    // step 7: the kernel's offset points into one of our messages. For a rule, walk down to
    // the expression it lands in: NFTA_RULE_EXPRESSIONS -> NFTA_LIST_ELEM #i -> ...
    void locate_expression(nftpp::BatchFailure &f, const nlmsghdr *msg)
    {
        using namespace nftpp::detail;

        const std::vector<PathStep> path = locate(msg, *f.bad_attr_offset);
        if (path.size() < 2 || path[0].type != NFTA_RULE_EXPRESSIONS || path[1].type != NFTA_LIST_ELEM)
            return; // not inside an expression (e.g. the rule's table or chain name)

        f.expr_index = path[1].index;

        // the element holds NFTA_EXPR_NAME ("nat") and NFTA_EXPR_DATA
        const AttrRange inside = nested_attrs(path[1].attr);
        for (const nlattr *a = first_attr(inside); a; a = next_attr(inside, a))
        {
            if (mnl_attr_get_type(a) == NFTA_EXPR_NAME && mnl_attr_validate(a, MNL_TYPE_NUL_STRING) == 0)
                f.expr_name = mnl_attr_get_str(a);
        }
    }

    // "chain 't/bad'", "rule #1 in chain 't/bad'", "table 't'", "batch"
    std::string where_text(const nftpp::ErrorLocation &w)
    {
        switch (w.kind)
        {
        case ObjectKind::Table:
            return "table '" + w.table + "'";
        case ObjectKind::Chain:
            return "chain '" + w.table + "/" + w.chain + "'";
        case ObjectKind::Rule:
        {
            std::string s = "rule";
            if (w.rule_index)
                s += " #" + std::to_string(*w.rule_index);
            if (w.rule_handle)
                s += " (handle " + std::to_string(*w.rule_handle) + ")";
            return s + " in chain '" + w.table + "/" + w.chain + "'";
        }
        case ObjectKind::Unknown:
            break;
        }
        return "batch";
    }

    // failures.front(), but checks the "not empty" rule first. Both helpers below use it:
    // they are arguments of one call, and C++ does not fix which argument runs first.
    const nftpp::BatchFailure &first(const std::vector<nftpp::BatchFailure> &failures)
    {
        if (failures.empty())
            throw std::logic_error("BatchError needs at least one failure");
        return failures.front();
    }

    std::error_code first_code(const std::vector<nftpp::BatchFailure> &failures)
    {
        return first(failures).code;
    }

    // what_arg for system_error. It appends ": <error text>" itself, so leave that out here.
    std::string summary(const std::vector<nftpp::BatchFailure> &failures)
    {
        std::string s = "batch rejected";
        if (failures.size() > 1)
            s += " (" + std::to_string(failures.size()) + " errors, first shown)";
        return s + ": " + where_text(first(failures).where);
    }

    // what the kernel told us about one failed message
    struct KernelError
    {
        int code = 0;                       // positive errno, 0 = no error
        uint32_t seq = 0;                   // seq of the message that failed
        std::optional<uint32_t> bad_offset; // NLMSGERR_ATTR_OFFS: byte offset into that message
        std::optional<std::string> message; // NLMSGERR_ATTR_MSG: free text from the kernel
    };

    // read the error code and the optional extended-ack TLVs out of one NLMSG_ERROR reply
    KernelError read_error(const nlmsghdr *nlh)
    {
        using namespace nftpp::detail;

        const auto *msg_err = static_cast<const nlmsgerr *>(mnl_nlmsg_get_payload(nlh));

        KernelError err;
        err.code = -msg_err->error;
        err.seq = msg_err->msg.nlmsg_seq; // echoed header of the message that failed

        // the flag lives in the reply header, not in the echoed one
        if (!(nlh->nlmsg_flags & NLM_F_ACK_TLVS))
            return err;

        // TLVs start right after nlmsgerr (error + copy of our header)
        size_t offset = sizeof(nlmsgerr);

        // defensive check. batch.hpp does not check if setsockopt(NETLINK_CAP_ACK) succeeded
        if (!(nlh->nlmsg_flags & NLM_F_CAPPED))
            offset += mnl_nlmsg_get_payload_len(&msg_err->msg);

        AttrRange tlvs = message_attrs(nlh, offset);
        for (const nlattr *attr = first_attr(tlvs); attr; attr = next_attr(tlvs, attr))
        {
            switch (mnl_attr_get_type(attr))
            {
            case NLMSGERR_ATTR_OFFS:
                if (mnl_attr_validate(attr, MNL_TYPE_U32) == 0)
                    err.bad_offset = mnl_attr_get_u32(attr);
                break;

            case NLMSGERR_ATTR_MSG:
                if (mnl_attr_validate(attr, MNL_TYPE_NUL_STRING) == 0)
                    err.message = mnl_attr_get_str(attr); // copied: rbuf gets reused
                break;

            default: // newer kernels may send more kinds: ignore them
                break;
            }
        }

        return err;
    }
};

namespace
{

    void ensure_sndbuf(int fd, size_t needed)
    {

        int current = 0;
        socklen_t len = sizeof(current);
        if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &current, &len) < 0) // grab the current send-buffer size
        {
            int err = errno;
            throw std::system_error(err, std::generic_category(), "getsockopt(SO_SNDBUF) failed");
        }

        if (static_cast<size_t>(current) > needed)
            return; // send buffer can hold batch

        int want = static_cast<int>(needed);
        // try to raise the send buffer size (kernel doubles it as much times as is required to meet want size)
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &want, sizeof(want)) == 0)
            return;

        // if SNDBUFFORCE did not succeed, fallback to the /proc/sys/net/core/wmem_max size
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &want, sizeof(want));

        // check if this SO_SNDBUF succeeded
        if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &current, &len) < 0)
        {
            int err = errno;
            throw std::system_error(err, std::generic_category(), "getsockopt(SO_SNDBUF) failed");
        }

        // if still less than needed, throw!
        if (static_cast<size_t>(current) < needed)
        {
            throw std::system_error(EMSGSIZE, std::generic_category(),
                                    "batch is " + std::to_string(needed) +
                                        " bytes but socket send buffer is only " + std::to_string(current));
        }
    }
}

namespace
{
    using nftpp::Rule;

    // a unique_ptr deleter that calls a libnftnl *_free function
    template <auto Free>
    struct Deleter
    {
        template <class T>
        void operator()(T *p) const { Free(p); }
    };
    using TablePtr = std::unique_ptr<nftnl_table, Deleter<nftnl_table_free>>;
    using ChainPtr = std::unique_ptr<nftnl_chain, Deleter<nftnl_chain_free>>;
    using RulePtr = std::unique_ptr<nftnl_rule, Deleter<nftnl_rule_free>>;

    template <class Ptr>
    Ptr checked(Ptr p, const char *what)
    {
        if (!p)
            throw std::runtime_error(std::string(what) + " failed");
        return p;
    }

    // Deletes only need the object's names. A chain's hook, for instance, must not be
    // sent: on newer kernels a DELCHAIN with a hook means "remove these devices".
    TablePtr bare_table(const std::string &name)
    {
        TablePtr t = checked(TablePtr(nftnl_table_alloc()), "nftnl_table_alloc()");
        nftnl_table_set_str(t.get(), NFTNL_TABLE_NAME, name.c_str());
        return t;
    }

    ChainPtr bare_chain(const std::string &table, const std::string &name)
    {
        ChainPtr c = checked(ChainPtr(nftnl_chain_alloc()), "nftnl_chain_alloc()");
        nftnl_chain_set_str(c.get(), NFTNL_CHAIN_TABLE, table.c_str());
        nftnl_chain_set_str(c.get(), NFTNL_CHAIN_NAME, name.c_str());
        return c;
    }

    // without a handle, a DELRULE deletes every rule in the chain
    RulePtr bare_rule(const std::string &table, const std::string &chain, std::optional<uint64_t> handle)
    {
        RulePtr r = checked(RulePtr(nftnl_rule_alloc()), "nftnl_rule_alloc()");
        nftnl_rule_set_str(r.get(), NFTNL_RULE_TABLE, table.c_str());
        nftnl_rule_set_str(r.get(), NFTNL_RULE_CHAIN, chain.c_str());
        if (handle)
            nftnl_rule_set_u64(r.get(), NFTNL_RULE_HANDLE, *handle);
        return r;
    }

    nftpp::ErrorLocation table_at(const std::string &table)
    {
        nftpp::ErrorLocation w;
        w.kind = ObjectKind::Table;
        w.table = table;
        return w;
    }

    nftpp::ErrorLocation chain_at(const std::string &table, const std::string &chain)
    {
        nftpp::ErrorLocation w = table_at(table);
        w.kind = ObjectKind::Chain;
        w.chain = chain;
        return w;
    }

    // best effort: room for every echoed rule, so none is dropped. nft does the same.
    void ensure_rcvbuf(int fd, size_t needed)
    {
        int want = static_cast<int>(std::min<size_t>(needed, INT32_MAX));
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &want, sizeof(want)) != 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want)); // capped by net.core.rmem_max
    }

    // One batch: BEGIN, our messages, END. Sent and answered in finish().
    class Transaction
    {
    public:
        explicit Transaction(uint32_t &seq)
            : m_seq(seq), m_batch(nftnl_batch_alloc(BATCH_PAGE_SIZE, BATCH_OVERRUN_SIZE), &nftnl_batch_free)
        {
            if (!m_batch)
                throw std::runtime_error("nftnl_batch_alloc() failed! Could not allocate batch");

            nftnl_batch_begin(buffer(), m_seq++);
            nftnl_batch_update(m_batch.get());
            m_first_seq = m_seq;
        }

        // one message. build(buf, seq) writes it at buf and returns its header.
        template <class Build>
        void add(Origin origin, Build build)
        {
            origin.hdr = build(buffer(), m_seq++);
            m_origins.push_back(std::move(origin));
            nftnl_batch_update(m_batch.get()); // may start a new page: buffer() moves on
        }

        void new_table(const nftpp::Table &t)
        {
            add({table_at(t.name())}, [&](char *buf, uint32_t seq)
                {
                nlmsghdr *nlh = nftnl_table_nlmsg_build_hdr(buf, NFT_MSG_NEWTABLE, family(t.family()), NLM_F_CREATE, seq);
                nftnl_table_nlmsg_build_payload(nlh, t.native_handle());
                return nlh; });
        }

        void del_table(const nftpp::Table &t)
        {
            TablePtr bare = bare_table(t.name());
            add({table_at(t.name())}, [&](char *buf, uint32_t seq)
                {
                nlmsghdr *nlh = nftnl_table_nlmsg_build_hdr(buf, NFT_MSG_DELTABLE, family(t.family()), 0, seq);
                nftnl_table_nlmsg_build_payload(nlh, bare.get());
                return nlh; });
        }

        // the table, its chains and their rules
        void add_table(const nftpp::Table &t, bool echo)
        {
            new_table(t);
            for (const nftpp::Chain &c : t.chains())
            {
                add({chain_at(t.name(), c.name())}, [&](char *buf, uint32_t seq)
                    {
                    nlmsghdr *nlh = nftnl_chain_nlmsg_build_hdr(buf, NFT_MSG_NEWCHAIN, family(t.family()), NLM_F_CREATE, seq);
                    nftnl_chain_nlmsg_build_payload(nlh, c.native_handle());
                    return nlh; });

                const uint16_t flags = NLM_F_CREATE | NLM_F_APPEND | (echo ? NLM_F_ECHO : 0);
                for (size_t ri = 0; const Rule &r : c.rules())
                {
                    nftpp::ErrorLocation w = chain_at(t.name(), c.name());
                    w.kind = ObjectKind::Rule;
                    w.rule_index = ri++;
                    add({std::move(w), &r}, [&](char *buf, uint32_t seq)
                        {
                        nlmsghdr *nlh = nftnl_rule_nlmsg_build_hdr(buf, NFT_MSG_NEWRULE, family(t.family()), flags, seq);
                        nftnl_rule_nlmsg_build_payload(nlh, r.native_handle());
                        return nlh; });
                }
            }
        }

        // all rules of the chain (no handle), or one rule
        void del_rules(const std::string &table, const std::string &chain, nftpp::Family fam,
                       std::optional<uint64_t> handle)
        {
            RulePtr bare = bare_rule(table, chain, handle);
            nftpp::ErrorLocation w = chain_at(table, chain);
            if (handle)
            {
                w.kind = ObjectKind::Rule;
                w.rule_handle = handle;
            }
            add({std::move(w)}, [&](char *buf, uint32_t seq)
                {
                nlmsghdr *nlh = nftnl_rule_nlmsg_build_hdr(buf, NFT_MSG_DELRULE, family(fam), 0, seq);
                nftnl_rule_nlmsg_build_payload(nlh, bare.get());
                return nlh; });
        }

        void del_chain(const nftpp::Chain &c)
        {
            ChainPtr bare = bare_chain(c.table(), c.name());
            add({chain_at(c.table(), c.name())}, [&](char *buf, uint32_t seq)
                {
                nlmsghdr *nlh = nftnl_chain_nlmsg_build_hdr(buf, NFT_MSG_DELCHAIN, family(c.family()), 0, seq);
                nftnl_chain_nlmsg_build_payload(nlh, bare.get());
                return nlh; });
        }

        // Sends the batch and reads every reply. Throws BatchError if anything was rejected.
        // With echo, returns the handle the kernel gave each rule.
        std::vector<std::pair<const Rule *, uint64_t>> finish(int fd, mnl_socket *sock, bool echo);

    private:
        static uint16_t family(nftpp::Family f) { return static_cast<uint16_t>(f); }
        char *buffer() { return static_cast<char *>(nftnl_batch_buffer(m_batch.get())); }

        uint32_t &m_seq;
        uint32_t m_first_seq = 0;
        std::unique_ptr<nftnl_batch, decltype(&nftnl_batch_free)> m_batch;
        std::vector<Origin> m_origins;
    };

    std::vector<std::pair<const Rule *, uint64_t>> Transaction::finish(int fd, mnl_socket *sock, bool echo)
    {
        nftnl_batch_end(buffer(), m_seq++);
        nftnl_batch_update(m_batch.get());

        size_t iov_count = static_cast<size_t>(nftnl_batch_iovec_len(m_batch.get()));
        size_t iov_max = static_cast<size_t>(sysconf(_SC_IOV_MAX)); // the system's max iov count

        if (iov_count > iov_max) // the kernel would return EMSGSIZE
        {
            throw std::system_error(EMSGSIZE, std::generic_category(),
                                    "batch too large: " + std::to_string(iov_count) +
                                        " pages, max " + std::to_string(iov_max));
        }

        std::vector<iovec> iov(iov_count);
        nftnl_batch_iovec(m_batch.get(), iov.data(), static_cast<uint32_t>(iov_count));

        msghdr msg{};
        msg.msg_iovlen = iov_count;
        msg.msg_iov = iov.data();

        size_t total = 0;
        for (const auto &v : iov)
            total += v.iov_len;

        ensure_sndbuf(fd, total); // throws if the send buffer can't hold the batch
        if (echo)
            ensure_rcvbuf(fd, 2 * total + 65536); // an echoed rule is about the size we sent

        if (sendmsg(fd, &msg, 0) < 0)
        {
            int err = errno;
            throw std::system_error(err, std::generic_category(), "sendmsg() failed");
        }

        // big enough for any datagram the kernel sends us (merged echoes are a few KB)
        std::vector<char> rbuf(64 * 1024);

        std::vector<nftpp::BatchFailure> failures; // every rejected message
        std::vector<std::pair<const Rule *, uint64_t>> handles;
        size_t echoes_wanted = 0;
        if (echo)
            for (const Origin &o : m_origins)
                echoes_wanted += o.rule != nullptr;

        // The kernel processes the whole batch inside sendmsg(): every reply is already
        // queued. Read until the queue is empty (poll with zero timeout).
        while (true)
        {
            pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;

            int ready = poll(&pfd, 1, 0);
            if (ready < 0)
            {
                if (errno == EINTR) // a signal interrupted us
                    continue;
                int err = errno;
                throw std::system_error(err, std::generic_category(), "poll() failed");
            }

            if (ready == 0) // queue empty: no more replies
                break;

            int ret = static_cast<int>(mnl_socket_recvfrom(sock, rbuf.data(), rbuf.size()));
            if (ret < 0)
            {
                int err = errno;
                if (err == ENOBUFS && echo) // the receive queue overflowed
                    throw std::system_error(err, std::generic_category(),
                                            "the batch was applied, but some rule handles were lost: "
                                            "the socket receive buffer is too small (net.core.rmem_max)");
                throw std::system_error(err, std::generic_category(), "recvfrom() failed");
            }

            // one datagram can hold several messages
            int len = ret;
            for (const nlmsghdr *nlh = reinterpret_cast<const nlmsghdr *>(rbuf.data());
                 mnl_nlmsg_ok(nlh, len); nlh = mnl_nlmsg_next(nlh, &len))
            {
                const size_t idx = static_cast<uint32_t>(nlh->nlmsg_seq - m_first_seq);

                // an echoed rule: same seq as the NEWRULE we sent, now with its handle
                if (echo && nlh->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE))
                {
                    if (idx >= m_origins.size() || !m_origins[idx].rule)
                        continue;
                    RulePtr parsed(nftnl_rule_alloc());
                    if (parsed && nftnl_rule_nlmsg_parse(nlh, parsed.get()) == 0 &&
                        nftnl_rule_is_set(parsed.get(), NFTNL_RULE_HANDLE))
                        handles.emplace_back(m_origins[idx].rule, nftnl_rule_get_u64(parsed.get(), NFTNL_RULE_HANDLE));
                    continue;
                }

                if (nlh->nlmsg_type != NLMSG_ERROR || mnl_nlmsg_get_payload_len(nlh) < sizeof(nlmsgerr))
                    continue;

                KernelError err = read_error(nlh);
                if (err.code == 0) // plain ack, nothing failed
                    continue;

                nftpp::BatchFailure f;
                f.seq = err.seq;
                f.code = std::error_code(err.code, std::generic_category());
                f.kernel_msg = err.message;
                f.bad_attr_offset = err.bad_offset;

                // which of our messages failed? batch begin/end have no slot in m_origins
                const size_t err_idx = static_cast<uint32_t>(err.seq - m_first_seq);
                if (err_idx < m_origins.size())
                {
                    const Origin &o = m_origins[err_idx];
                    f.where = o.where;

                    // capture the rule's text and the rejected expression now: the message
                    // bytes (o.hdr) are freed when the transaction ends
                    if (o.rule)
                    {
                        f.rule_text = o.rule->to_string();
                        if (f.bad_attr_offset)
                            locate_expression(f, o.hdr);
                    }
                }
                else if (!m_origins.empty())
                    f.where.table = m_origins.front().where.table; // kind stays Unknown: the batch itself

                failures.push_back(std::move(f));
            }
        }

        if (!failures.empty())
        {
            // lowest slot first: the earliest failure is the most likely cause, later ones
            // often just follow from it. Slots (seq - first_seq) survive m_seq wrapping.
            const uint32_t first = m_first_seq;
            std::stable_sort(failures.begin(), failures.end(),
                             [first](const nftpp::BatchFailure &a, const nftpp::BatchFailure &b)
                             { return a.seq - first < b.seq - first; });
            throw nftpp::BatchError(std::move(failures));
        }

        if (handles.size() != echoes_wanted)
            throw std::runtime_error("the batch was applied, but only " + std::to_string(handles.size()) +
                                     " of " + std::to_string(echoes_wanted) + " rule handles came back");
        return handles;
    }
}

namespace nftpp
{
    std::string describe(const BatchFailure &f)
    {
        std::string s = where_text(f.where);
        if (f.expr_index)
        {
            s += ", expression #" + std::to_string(*f.expr_index);
            if (!f.expr_name.empty())
                s += " (" + f.expr_name + ")";
        }
        s += ": " + f.code.message();
        if (f.kernel_msg)
            s += " (kernel: " + *f.kernel_msg + ")";

        if (!f.rule_text)
            return s;

        // the rule's text: a header line ("inet t pre"), then one line per expression.
        // Mark the rejected expression's line.
        size_t line_no = 0;
        size_t start = 0;
        while (start <= f.rule_text->size())
        {
            size_t end = f.rule_text->find('\n', start);
            if (end == std::string::npos)
                end = f.rule_text->size();

            s += "\n  " + f.rule_text->substr(start, end - start);
            if (f.expr_index && line_no == *f.expr_index + 1) // line 0 is the header
                s += "   <-- rejected";

            line_no++;
            start = end + 1;
        }
        return s;
    }

    // the base (system_error) is built first, from `failures`, and only then is
    // `failures` moved into m_failures: bases are always initialized before members
    BatchError::BatchError(std::vector<BatchFailure> failures)
        : std::system_error(first_code(failures), summary(failures)),
          m_failures(std::move(failures))
    {
    }

    namespace
    {
        // calls f(rule) for every rule of the table
        template <class F>
        void for_each_rule(const Table &t, F f)
        {
            for (const Chain &c : t.chains())
                for (const Rule &r : c.rules())
                    f(r);
        }
    }

    void Batch::commit(const Table &table, Echo echo)
    {
        const bool want = echo == Echo::Handles;
        Transaction tx(m_seq);
        tx.add_table(table, want);
        auto handles = tx.finish(fd, m_socket, want);

        // these Rule objects now stand for the new kernel rules: old handles no longer apply
        for_each_rule(table, [](const Rule &r)
                      { r.m_handle.reset(); });
        for (const auto &[rule, handle] : handles)
            rule->m_handle = handle;
    }

    void Batch::replace(const Table &table, Echo echo)
    {
        const bool want = echo == Echo::Handles;
        Transaction tx(m_seq);
        tx.new_table(table); // so the delete can't fail when the table doesn't exist yet
        tx.del_table(table);
        tx.add_table(table, want);
        auto handles = tx.finish(fd, m_socket, want);

        for_each_rule(table, [](const Rule &r)
                      { r.m_handle.reset(); });
        for (const auto &[rule, handle] : handles)
            rule->m_handle = handle;
    }

    void Batch::remove(const Table &table)
    {
        Transaction tx(m_seq);
        tx.del_table(table);
        tx.finish(fd, m_socket, false);

        // the kernel restarts handle numbers when the table is created again: an old handle
        // could then delete a different rule
        for_each_rule(table, [](const Rule &r)
                      { r.m_handle.reset(); });
    }

    void Batch::remove(const Chain &chain)
    {
        Transaction tx(m_seq);
        tx.del_rules(chain.table(), chain.name(), chain.family(), std::nullopt); // older kernels refuse to delete a chain with rules
        tx.del_chain(chain);
        tx.finish(fd, m_socket, false);

        for (const Rule &r : chain.rules())
            r.m_handle.reset();
    }

    void Batch::flush(const Chain &chain)
    {
        Transaction tx(m_seq);
        tx.del_rules(chain.table(), chain.name(), chain.family(), std::nullopt);
        tx.finish(fd, m_socket, false);

        for (const Rule &r : chain.rules())
            r.m_handle.reset();
    }

    void Batch::remove(const Rule &rule)
    {
        if (!rule.m_handle)
            throw std::logic_error("Batch::remove(rule): the rule has no handle. Commit its table with "
                                   "Echo::Handles, e.g. batch.commit(table, Echo::Handles), before "
                                   "removing single rules");

        Transaction tx(m_seq);
        tx.del_rules(rule.table(), rule.chain(), rule.family(), rule.m_handle);
        tx.finish(fd, m_socket, false);

        rule.m_handle.reset();
    }
}
