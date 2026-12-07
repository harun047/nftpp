// SPDX-License-Identifier: GPL-2.0-or-later

#include "nftpp/batch.hpp"
#include "attr_walk.hpp"
#include <libmnl/libmnl.h>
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
        ObjectKind object_kind = ObjectKind::Unknown;
        size_t chain_idx = 0;
        size_t rule_idx = 0;
        const nlmsghdr *hdr; // the message inside the batch buffer: only valid during commit()
    };

    // turn an Origin (indexes) into an ErrorLocation (names), while the table is at hand
    nftpp::ErrorLocation locate_origin(const Origin &o, const nftpp::Table &table)
    {
        nftpp::ErrorLocation where;
        where.kind = o.object_kind;
        where.table = table.name();

        if (o.object_kind == ObjectKind::Chain || o.object_kind == ObjectKind::Rule)
            where.chain = table.chains()[o.chain_idx].name();
        if (o.object_kind == ObjectKind::Rule)
            where.rule_index = o.rule_idx;

        return where;
    }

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
            return "rule #" + std::to_string(w.rule_index.value_or(0)) +
                   " in chain '" + w.table + "/" + w.chain + "'";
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

    void Batch::commit(const Table &table)
    {

        std::unique_ptr<nftnl_batch, decltype(&nftnl_batch_free)> batch_ptr(
            nftnl_batch_alloc(BATCH_PAGE_SIZE, BATCH_OVERRUN_SIZE), &nftnl_batch_free);

        nftnl_batch *batch = batch_ptr.get();
        if (!batch)
            throw std::runtime_error("nftnl_batch_alloc() failed! Could not allocate batch");

        std::vector<Origin> origins{};
        char *buf = static_cast<char *>(nftnl_batch_buffer(batch)); // grab the current pointer
        uint32_t seq = m_seq++;
        nftnl_batch_begin(buf, seq);
        nftnl_batch_update(batch);

        buf = static_cast<char *>(nftnl_batch_buffer(batch));

        // serialize the table... the function internally ORs our flag with NLM_F_REQUEST
        seq = m_seq++;
        const uint32_t first_seq = seq;
        nlmsghdr *nlh = nftnl_table_nlmsg_build_hdr(buf, NFT_MSG_NEWTABLE, static_cast<uint16_t>(table.family()), NLM_F_CREATE, seq);
        nftnl_table_nlmsg_build_payload(nlh, table.native_handle());
        origins.push_back(Origin{ObjectKind::Table, 0, 0, nlh});
        nftnl_batch_update(batch);

        // update the internal current pointer
        buf = static_cast<char *>(nftnl_batch_buffer(batch));

        for (size_t ci = 0; const Chain &c : table.chains())
        {
            seq = m_seq++;
            nlmsghdr *nlh = nftnl_chain_nlmsg_build_hdr(buf, NFT_MSG_NEWCHAIN, static_cast<uint16_t>(table.family()), NLM_F_CREATE, seq);
            nftnl_chain_nlmsg_build_payload(nlh, c.native_handle());
            origins.push_back(Origin{ObjectKind::Chain, ci, 0, nlh});

            nftnl_batch_update(batch);
            buf = static_cast<char *>(nftnl_batch_buffer(batch));

            for (size_t ri = 0; const Rule &r : c.rules())
            {
                seq = m_seq++;
                nlmsghdr *nlh = nftnl_rule_nlmsg_build_hdr(buf, NFT_MSG_NEWRULE, static_cast<uint16_t>(table.family()), NLM_F_CREATE | NLM_F_APPEND, seq);
                nftnl_rule_nlmsg_build_payload(nlh, r.native_handle());
                origins.push_back({ObjectKind::Rule, ci, ri, nlh});
                nftnl_batch_update(batch);
                buf = static_cast<char *>(nftnl_batch_buffer(batch));
                ri++;
            }

            ci++;
        }

        seq = m_seq++;
        nftnl_batch_end(buf, seq);
        nftnl_batch_update(batch);

        // get the iov len
        size_t iov_count = static_cast<size_t>(nftnl_batch_iovec_len(batch));
        size_t iov_max = static_cast<size_t>(sysconf(_SC_IOV_MAX)); // check system's max iov count

        if (iov_count > iov_max) // throw if pages count exceed the sys max. Kernel returns the EMSGSIZE error
        {
            throw std::system_error(EMSGSIZE, std::generic_category(),
                                    "batch too large: " + std::to_string(iov_count) +
                                        " pages, max " + std::to_string(iov_max));
        }

        std::vector<iovec> iov(iov_count);

        nftnl_batch_iovec(batch, iov.data(), static_cast<uint32_t>(iov_count));

        // build iovec msg
        msghdr msg{};
        msg.msg_iovlen = iov_count;
        msg.msg_iov = iov.data();

        // ensure the kernel send buffer size can hold our total buffer size
        size_t total = 0;
        for (const auto &v : iov)
        {
            total += v.iov_len;
        }

        // throws if total batch size is still greater than send buffer size
        ensure_sndbuf(fd, total);

        if (sendmsg(fd, &msg, 0) < 0)
        {
            int err = errno;
            throw std::system_error(err, std::generic_category(), "sendmsg() failed");
        }

        alignas(nlmsghdr) char rbuf[MNL_SOCKET_BUFFER_SIZE]; // receive buffer (4-byte alignment)

        // every rejected message, resolved to names while the table is still at hand
        std::vector<BatchFailure> failures;

        // poll the socket with zero timeout (checks and returns immediately)
        // the kernel runs the nftables instructions inside the sendmsg sys call... by the time it returns, if there are errors, they should already be in the queue.

        while (true)
        {

            pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;

            int ready = poll(&pfd, 1, 0);

            if (ready < 0)
            {
                if (errno == EINTR) // e.g SIGINT, SIGTERM ... a signal interrupt
                    continue;
                int err = errno;
                throw std::system_error(err, std::generic_category(), "poll() failed");
            }

            // timeout expired. receive queue is empty (POLLIN). No more replies. Implied success
            if (ready == 0)
                break;

            // something is in the queue at this point
            int ret = mnl_socket_recvfrom(m_socket, rbuf, sizeof(rbuf)); // ret is the size of bytes in the receive queue
            if (ret < 0)
            {
                int err = errno;
                throw std::system_error(err, std::generic_category(), "recvfrom() failed");
            }

            // walk the datagram... there could be several messages in one datagram
            int len = ret;
            for (const nlmsghdr *nlh = reinterpret_cast<const nlmsghdr *>(rbuf);
                 mnl_nlmsg_ok(nlh, len); nlh = mnl_nlmsg_next(nlh, &len))
            {
                if (nlh->nlmsg_type != NLMSG_ERROR)
                    continue;

                if (mnl_nlmsg_get_payload_len(nlh) < sizeof(nlmsgerr))
                    continue;

                KernelError err = read_error(nlh);
                if (err.code == 0) // plain ack, nothing failed
                    continue;

                // which of our messages failed? batch begin/end have no slot in origins
                BatchFailure f;
                f.seq = err.seq;
                f.code = std::error_code(err.code, std::generic_category());
                f.kernel_msg = err.message;
                f.bad_attr_offset = err.bad_offset;

                const size_t idx = static_cast<uint32_t>(err.seq - first_seq);
                if (idx < origins.size())
                {
                    const Origin &o = origins[idx];
                    f.where = locate_origin(o, table);

                    // capture the rule's text and the rejected expression now: the message
                    // bytes (o.hdr) are freed when commit() returns
                    if (o.object_kind == ObjectKind::Rule)
                    {
                        f.rule_text = table.chains()[o.chain_idx].rules()[o.rule_idx].to_string();
                        if (f.bad_attr_offset)
                            locate_expression(f, o.hdr);
                    }
                }
                else
                    f.where.table = table.name(); // kind stays Unknown: the batch itself

                failures.push_back(std::move(f));
            }
        }

        if (!failures.empty())
        {
            // lowest slot first: the earliest failure is the most likely cause, later ones
            // often just follow from it. Slots (seq - first_seq) survive m_seq wrapping.
            std::stable_sort(failures.begin(), failures.end(),
                             [first_seq](const BatchFailure &a, const BatchFailure &b)
                             { return a.seq - first_seq < b.seq - first_seq; });
            throw BatchError(std::move(failures));
        }
    }
};