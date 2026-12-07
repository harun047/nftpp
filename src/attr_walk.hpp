// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <libmnl/libmnl.h>
#include <cstddef>
#include <cstdint>
#include <vector>

// libmnl's mnl_attr_for_each* macros do not compile in C++ (they assign void* to nlattr*).
// These helpers do the same job as plain functions.
//
// Usage:
//     AttrRange range = message_attrs(nlh, sizeof(nfgenmsg));
//     for (const nlattr *attr = first_attr(range); attr; attr = next_attr(range, attr))
//     {
//         ...
//     }

namespace nftpp::detail
{

    // a run of envelopes laid out back to back: [begin, end)
    struct AttrRange
    {
        const char *begin;
        const char *end;
    };

    // envelopes of a message, starting `offset` bytes into its payload
    // our nftables messages: offset = sizeof(nfgenmsg)
    // error reply TLVs:      offset = sizeof(nlmsgerr) (+ echoed payload if not capped)
    AttrRange message_attrs(const nlmsghdr *nlh, size_t offset);

    // envelopes inside a nested envelope
    AttrRange nested_attrs(const nlattr *nest);

    // first envelope in the range, or nullptr if there is none
    const nlattr *first_attr(const AttrRange &range);

    // envelope after `attr`, or nullptr if `attr` was the last one
    const nlattr *next_attr(const AttrRange &range, const nlattr *attr);

    // one step on the way from the top of a message down to an envelope
    struct PathStep
    {
        uint16_t type;      // envelope kind (flag bits stripped)
        size_t index;       // position among its siblings, e.g. expression #1
        const nlattr *attr; // the envelope itself
    };

    // walk `msg` from the top and return every envelope containing byte `offset`, outermost first.
    // `offset` counts from the start of `msg` (this is what NLMSGERR_ATTR_OFFS gives us).
    // returns an empty path if the offset does not land in any envelope.
    std::vector<PathStep> locate(const nlmsghdr *msg, uint32_t offset);

}
