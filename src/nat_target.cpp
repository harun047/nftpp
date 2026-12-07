#include "nftpp/types.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>

#include <linux/netfilter.h>
#include "helpers.hpp"
#include "addr.hpp"

#include "nftpp/rule.hpp"

namespace nftpp
{
    using detail::parse_num;
    using detail::split;
    using detail::trim;

    namespace
    {
        uint16_t parse_port(std::string_view port, std::string_view spec)
        {
            if (port.empty())
            {
                throw std::invalid_argument("Bad address '" + std::string(spec) + "': missing port");
            }

            try
            {
                return parse_num<uint16_t>(port);
            }
            catch (const std::invalid_argument &)
            {
                throw std::invalid_argument("Bad port '" + std::string(port) + "' in '" + std::string(spec) + "'");
            }
        }

        // Without brackets, an IPv6 target is all address ("fd00::5", "fd00::5-fd00::9"):
        // a port would need [..]. So if the part before any '-' is an IPv6 address,
        // the whole thing is.
        bool is_bare_ip6(std::string_view addr)
        {
            auto a = detail::try_parse_addr(addr.substr(0, addr.find('-')));
            return a && a->family == NFPROTO_IPV6;
        }

        // Every address half of the IPv4 form must be IPv4, so "fd00::zz" fails here
        // as a bad address instead of later as a bad port ":zz".
        void require_ip(std::string_view addr, std::string_view spec)
        {
            auto a = detail::try_parse_addr(addr);
            if (!a || a->family != NFPROTO_IPV4)
                throw std::invalid_argument("Bad address '" + std::string(spec) + "': not an IPv4 or IPv6 address");
        }

        // "PORT" or "PORT-PORT" (the part after ':')
        PortRange parse_ports(std::string_view port, std::string_view spec)
        {
            if (port.empty())
                throw std::invalid_argument("Bad address '" + std::string(spec) + "': missing port");

            const size_t dash = port.find('-');
            if (dash == std::string_view::npos)
                return PortRange{parse_port(port, spec)};
            return PortRange{parse_port(port.substr(0, dash), spec), parse_port(port.substr(dash + 1), spec)};
        }

        // random and fully-random contradict each other
        void check_flags(NatFlag flags)
        {
            const auto random = NatFlag::Random | NatFlag::FullyRandom;
            if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(random)) == static_cast<uint32_t>(random))
                throw std::invalid_argument("Use either random or fully-random, not both");
        }

        // "persistent,random": comma separated, as in nft
        NatFlag parse_flags(std::string_view flag_str, std::string_view spec)
        {
            NatFlag flags = NatFlag::None;
            if (flag_str.empty())
                return flags;

            for (auto f : split(flag_str, ','))
            {
                f = trim(f);
                if (f == "persistent")
                    flags |= NatFlag::Persistent;
                else if (f == "random")
                    flags |= NatFlag::Random;
                else if (f == "fully-random")
                    flags |= NatFlag::FullyRandom;
                else
                    throw std::invalid_argument("Unknown NAT flag '" + std::string(f) + "' in '" + std::string(spec) + "'");
            }
            check_flags(flags);
            return flags;
        }

        void check_ports(const std::optional<PortRange> &ports)
        {
            if (!ports)
                return;
            auto [min, max] = *ports;
            if (min == 0 || max == 0)
                throw std::invalid_argument("Port 0 is not valid in a NAT target");
            if (min > max)
                throw std::invalid_argument("Port range " + std::to_string(min) + "-" +
                                            std::to_string(max) + ": min cannot be greater than max");
        }
    }

    NatTarget NatTarget::parse(std::string_view spec)
    {
        spec = trim(spec);
        if (spec.empty())
            throw std::invalid_argument("Address cannot be empty!");

        // Split "ADDR[:PORT] [flags]" at the first space.
        size_t space = spec.find(' ');
        std::string_view addr = spec.substr(0, space); // whole spec if no space
        std::string_view flag_str = (space == std::string_view::npos) ? std::string_view{}
                                                                      : trim(spec.substr(space + 1));

        const NatFlag flags = parse_flags(flag_str, spec);

        // From here on, work on the address only.
        const bool bracketed = addr.front() == '[';
        NatTarget t = bracketed || is_bare_ip6(addr) ? parse_ip6(addr) : parse_ip(addr);
        t.flags = flags;
        t.validate();

        if (bracketed && t.family != Family::Ip6)
            throw std::invalid_argument("Bad address '" + std::string(addr) + "': [..] is only for IPv6");
        return t;
    }

    NatTarget NatTarget::parse_ip(std::string_view spec)
    {
        if (spec.empty())
        {
            throw std::invalid_argument("Address cannot be empty!");
        }

        constexpr size_t npos = std::string_view::npos;
        NatTarget t{};

        // "ADDR[-ADDR][:PORT[-PORT]]": the first ':' starts the port
        const size_t colon = spec.find(':');
        const std::string_view addr = spec.substr(0, colon);

        // address first, so a mistyped IPv6 address is reported as an address
        if (!addr.empty())
        {
            const size_t dash = addr.find('-');
            if (dash != npos)
            {
                if (dash == 0 || dash == addr.size() - 1)
                {
                    throw std::invalid_argument("Invalid IPv4 address string '" + std::string(addr) + "'");
                }

                t.addr_min = std::string(addr.substr(0, dash));
                t.addr_max = std::string(addr.substr(dash + 1));
                require_ip(*t.addr_min, spec);
                require_ip(*t.addr_max, spec);
            }
            else
            {
                t.addr_min = std::string(addr);
                require_ip(*t.addr_min, spec);
            }
        }

        if (colon != npos)
        {
            t.ports = parse_ports(spec.substr(colon + 1), spec);
        }

        return t;
    }

    NatTarget NatTarget::parse_ip6(std::string_view spec)
    {
        if (spec.empty())
        {
            throw std::invalid_argument("Address cannot be empty!");
        }

        NatTarget t{};

        size_t npos = std::string_view::npos;

        // Without brackets the whole spec is the address: "fd00::1" or "fd00::1-fd00::9".
        // There can be no port, because its ':' would look like part of the address.
        std::string_view addr = spec;

        size_t dash;

        // case [addr] or [addr]:port
        if (spec.front() == '[')
        {
            size_t close = spec.find(']');
            if (close == npos)
            {
                throw std::invalid_argument("Bad address '" + std::string(spec) + "': missing ']'");
            }

            addr = spec.substr(1, close - 1);               // between [ and ]
            std::string_view rest = spec.substr(close + 1); // after ]

            if (addr.empty())
            {
                throw std::invalid_argument("Bad address '" + std::string(spec) + "': nothing inside []");
            }

            // case [addr]:port
            if (!rest.empty())
            {
                if (rest.front() != ':')
                {
                    throw std::invalid_argument("Bad address '" + std::string(spec) + "': expected ':' after ']'");
                }

                t.ports = parse_ports(rest.substr(1), spec);
            }
        }

        // the address part, same as IPv4
        dash = addr.find('-');
        if (dash != npos)
        {
            if (dash == 0 || dash == addr.size() - 1)
            {
                throw std::invalid_argument("Invalid IPv6 address string '" + std::string(addr) + "'");
            }

            t.addr_min = std::string(addr.substr(0, dash));
            t.addr_max = std::string(addr.substr(dash + 1));
        }
        else
        {
            t.addr_min = std::string(addr);
        }

        return t;
    }

    void NatTarget::validate()
    {
        check_ports(ports);
        check_flags(flags);

        // case :port, keep the address
        if (!addr_min)
        {
            if (addr_max)
                throw std::invalid_argument("addr_max set without addr_min");
            family.reset();
            return;
        }

        // the family is whatever inet_pton accepts
        const detail::IpAddr lo = detail::parse_addr(*addr_min);

        if (addr_max)
        {
            const detail::IpAddr hi = detail::parse_addr(*addr_max);
            if (hi.family != lo.family)
                throw std::invalid_argument("Address range " + *addr_min + "-" + *addr_max + " mixes IPv4 and IPv6");

            // network byte order is most significant byte first, so memcmp compares
            // the addresses as numbers, for both families
            if (std::memcmp(lo.data(), hi.data(), lo.len()) > 0)
                throw std::invalid_argument("Invalid address range: " + *addr_min + " is greater than " + *addr_max);
        }

        family = static_cast<Family>(lo.family); // IpAddr holds the NFPROTO_* value
    }

    MasqOptions MasqOptions::parse(std::string_view spec)
    {
        spec = trim(spec);
        MasqOptions m;
        if (spec.empty())
            return m;

        const size_t space = spec.find(' ');
        const std::string_view first = spec.substr(0, space);

        if (first.front() == ':') // ":PORT[-PORT] [flags]"
        {
            m.ports = parse_ports(first.substr(1), spec);
            if (space != std::string_view::npos)
                m.flags = parse_flags(trim(spec.substr(space + 1)), spec);
        }
        else // flags only
        {
            const bool address = first.front() == '[' || detail::try_parse_addr(first) ||
                                 detail::try_parse_addr(first.substr(0, first.find_first_of(":-")));
            if (address)
                throw std::invalid_argument("Bad masquerade '" + std::string(spec) +
                                            "': masquerade takes no address, it uses the outgoing "
                                            "interface's. For a fixed address, use snat");
            m.flags = parse_flags(spec, spec);
        }

        m.validate();
        return m;
    }

    void MasqOptions::validate() const
    {
        check_ports(ports);
        check_flags(flags);
    }

} // namespace nftpp
