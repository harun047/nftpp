// SPDX-License-Identifier: GPL-2.0-or-later

#include "addr.hpp"

#include <arpa/inet.h>
#include <charconv>
#include <stdexcept>
#include <string>

namespace nftpp::detail
{
    std::optional<IpAddr> try_parse_addr(std::string_view s)
    {
        const std::string str(s); // inet_pton needs a NUL-terminated string
        IpAddr a{};

        if (inet_pton(AF_INET, str.c_str(), a.bytes.data()) == 1)
        {
            a.family = NFPROTO_IPV4;
            return a;
        }
        if (inet_pton(AF_INET6, str.c_str(), a.bytes.data()) == 1)
        {
            a.family = NFPROTO_IPV6;
            return a;
        }
        return std::nullopt;
    }

    IpAddr parse_addr(std::string_view s)
    {
        if (auto a = try_parse_addr(s))
            return *a;
        throw std::invalid_argument("Bad address '" + std::string(s) + "': not an IPv4 or IPv6 address");
    }

    Cidr parse_cidr(std::string_view s)
    {
        const size_t slash = s.find('/');
        Cidr c{parse_addr(s.substr(0, slash)), 0};
        const unsigned max = c.addr.len() * 8;

        if (slash == std::string_view::npos)
        {
            c.prefix = static_cast<uint8_t>(max);
            return c;
        }

        const std::string_view p = s.substr(slash + 1);
        const char *last = p.data() + p.size();
        unsigned prefix = 0;
        auto [end, ec] = std::from_chars(p.data(), last, prefix);

        if (p.empty() || ec != std::errc{} || end != last || prefix > max)
            throw std::invalid_argument("Bad prefix in '" + std::string(s) + "': must be 0-" + std::to_string(max));

        c.prefix = static_cast<uint8_t>(prefix);
        return c;
    }

    std::array<uint8_t, 16> prefix_mask(uint8_t prefix)
    {
        if (prefix > 128)
            throw std::invalid_argument("prefix_mask: prefix " + std::to_string(prefix) + " > 128");

        std::array<uint8_t, 16> mask{};
        const unsigned full = prefix / 8; // at most 16
        const unsigned rem = prefix % 8;  // if rem != 0, full is at most 15

        for (unsigned i = 0; i < full; ++i)
            mask[i] = 0xff;
        if (rem)
            mask[full] = static_cast<uint8_t>(0xff << (8 - rem));

        return mask;
    }
}
