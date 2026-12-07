// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

#include <netinet/in.h>      // glibc net headers must precede the <linux/...> ones
#include <linux/netfilter.h> // NFPROTO_IPV4 / NFPROTO_IPV6

// Internal: the one place that turns address strings into bytes.
namespace nftpp::detail
{
    struct IpAddr
    {
        uint8_t family = 0;              // NFPROTO_IPV4 / NFPROTO_IPV6
        std::array<uint8_t, 16> bytes{}; // network byte order; IPv4 uses the first 4, IPv6 uses all 16

        uint32_t len() const { return family == NFPROTO_IPV4 ? 4 : 16; }
        const uint8_t *data() const { return bytes.data(); }
    };

    struct Cidr
    {
        IpAddr addr;
        uint8_t prefix; // 32 / 128 when the string has no "/"
    };

    // The family is whatever inet_pton accepts: IPv4 first, then IPv6.
    // nullopt if it is neither.
    std::optional<IpAddr> try_parse_addr(std::string_view s);

    // Same, but throws std::invalid_argument on a bad address.
    IpAddr parse_addr(std::string_view s);

    // "10.0.0.0/8", "fd00::/64" or a bare address (full-length prefix).
    // Throws std::invalid_argument on a bad address or a prefix over 32 / 128.
    Cidr parse_cidr(std::string_view s);

    // The first `prefix` bits set, the rest clear: 24 -> ff ff ff 00 00 ...
    std::array<uint8_t, 16> prefix_mask(uint8_t prefix);
}
