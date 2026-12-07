// SPDX-License-Identifier: GPL-2.0-or-later

#include "attr_walk.hpp"
#include <linux/netfilter/nfnetlink.h>

namespace
{

    // the envelope at `pos` if a valid one fits before range.end, otherwise nullptr
    const nlattr *attr_at(const nftpp::detail::AttrRange &range, const char *pos)
    {
        if (pos >= range.end)
            return nullptr;

        const auto *attr = reinterpret_cast<const nlattr *>(pos);
        int bytes_left = static_cast<int>(range.end - pos);

        // room for a label? label claims at least itself? envelope fits?
        if (!mnl_attr_ok(attr, bytes_left))
            return nullptr;

        return attr;
    }

    // does `attr` cover the byte at `target`?
    bool contains(const nlattr *attr, const char *target)
    {
        const char *start = reinterpret_cast<const char *>(attr);
        return target >= start && target < start + attr->nla_len;
    }

    // does `attr` hold more envelopes?
    bool is_nested(const nlattr *attr)
    {
        return (attr->nla_type & NLA_F_NESTED) != 0;
    }

}

namespace nftpp::detail
{

    AttrRange message_attrs(const nlmsghdr *nlh, size_t offset)
    {
        // payload_offset = nlh + 16 (header) + offset, rounded up to 4
        // payload_tail   = nlh + nlmsg_len
        const auto *begin = static_cast<const char *>(mnl_nlmsg_get_payload_offset(nlh, offset));
        const auto *end = static_cast<const char *>(mnl_nlmsg_get_payload_tail(nlh));
        return AttrRange{begin, end};
    }

    AttrRange nested_attrs(const nlattr *nest)
    {
        // the data of a nested envelope is just more envelopes
        const auto *begin = static_cast<const char *>(mnl_attr_get_payload(nest));
        const auto *end = begin + mnl_attr_get_payload_len(nest);
        return AttrRange{begin, end};
    }

    const nlattr *first_attr(const AttrRange &range)
    {
        return attr_at(range, range.begin);
    }

    const nlattr *next_attr(const AttrRange &range, const nlattr *attr)
    {
        // jump over label + data + padding
        const char *next = reinterpret_cast<const char *>(attr) + MNL_ALIGN(attr->nla_len);
        return attr_at(range, next);
    }

    std::vector<PathStep> locate(const nlmsghdr *msg, uint32_t offset)
    {
        std::vector<PathStep> path;
        const char *target = reinterpret_cast<const char *>(msg) + offset;

        // start at the top level: the envelopes right after nfgenmsg
        AttrRange range = message_attrs(msg, sizeof(nfgenmsg));

        while (true)
        {
            // find the envelope at this level that covers the target
            const nlattr *found = nullptr;
            size_t index = 0;

            for (const nlattr *attr = first_attr(range); attr; attr = next_attr(range, attr))
            {
                if (contains(attr, target))
                {
                    found = attr;
                    break;
                }
                index++;
            }

            // target is not in any envelope at this level
            if (!found)
                break;

            path.push_back(PathStep{mnl_attr_get_type(found), index, found});

            // target is the start of this envelope: this is the one the kernel meant
            if (reinterpret_cast<const char *>(found) == target)
                break;

            // target is somewhere inside this envelope: go one level deeper if it has children
            if (!is_nested(found))
                break;

            range = nested_attrs(found);
        }

        return path;
    }

}
