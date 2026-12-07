// SPDX-License-Identifier: GPL-2.0-or-later

#include <array>
#include <ostream>
#include <optional>

#include "nftpp/rule.hpp"
#include "expr_builders.hpp"

#include <arpa/inet.h> // glibc net headers must precede the <linux/...> ones pulled in by expr_builders.hpp
#include <net/if.h>    // IFNAMSIZ (basically 16)
#include <netinet/ip.h>  // struct iphdr, for the address offsets
#include <netinet/ip6.h> // struct ip6_hdr
#include <cstddef>       // offsetof
#include "addr.hpp"

namespace
{
    void validate_mark_mask(uint32_t mark, uint32_t mask)
    {
        if (mask == 0)
            throw std::invalid_argument("mask is 0: no bits would change");
        if (mark & ~mask)
            throw std::invalid_argument("mark has bits outside the mask");
    }

    // where the source / destination address sits in the network header
    uint32_t addr_offset(uint8_t family, bool src)
    {
        if (family == NFPROTO_IPV4)
            return src ? offsetof(iphdr, saddr) : offsetof(iphdr, daddr); // 12 / 16
        return src ? offsetof(ip6_hdr, ip6_src) : offsetof(ip6_hdr, ip6_dst); // 8 / 24
    }

}

namespace nftpp
{

    void Rule::add(Expr e)
    {
        nftnl_rule_add_expr(m_rule, e.release());
    }

    // ---- interface matches ----

    Rule &Rule::match_ifname_impl(uint32_t metaKey, const std::string &ifname)
    {
        if (ifname.empty() || ifname.size() >= IFNAMSIZ)
            throw std::invalid_argument("interface name must be 1-15 characters");

        add(detail::make_meta_load(metaKey, NFT_REG_1));

        if (ifname.back() == '*') // "ppp*" -> prefix match, no NULL TERMINATOR
            add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, ifname.data(), ifname.size() - 1));
        else // exact match: the whole name buffer, zero padded, as nft
        {
            char name[IFNAMSIZ] = {};
            ifname.copy(name, ifname.size());
            add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, name, sizeof(name)));
        }

        return *this;
    }

    Rule &Rule::match_iifname(const std::string &ifname)
    {
        return match_ifname_impl(NFT_META_IIFNAME, ifname);
    }

    Rule &Rule::match_oifname(const std::string &ifname)
    {
        return match_ifname_impl(NFT_META_OIFNAME, ifname);
    }

    // ---- conntrack matches ----

    void Rule::add_bit_match(uint32_t sreg, uint32_t mask, BitMatch match)
    {

        uint32_t xor_val = 0;
        uint32_t zero = 0;
        add(detail::make_bitwise(sreg, sreg, &mask, &xor_val, sizeof(mask))); // in place, as nft

        switch (match)
        {
        case BitMatch::Any: // at least one masked bit set
            add(detail::make_cmp(sreg, NFT_CMP_NEQ, &zero, sizeof(zero)));
            break;
        case BitMatch::All: // every masked bit set
            add(detail::make_cmp(sreg, NFT_CMP_EQ, &mask, sizeof(mask)));
            break;
        case BitMatch::None: // no masked bit set
            add(detail::make_cmp(sreg, NFT_CMP_EQ, &zero, sizeof(zero)));
            break;
        }
    }

    Rule &Rule::match_ct_state(CtState state, BitMatch match)
    {
        const uint32_t stateMask = static_cast<uint32_t>(state);
        if (stateMask == 0)
            throw std::invalid_argument("state mask is 0");
        if (match == BitMatch::All && (stateMask & (stateMask - 1)))
            throw std::invalid_argument("ct state is exclusive: All with multiple states never matches");

        add(detail::make_ct_load(NFT_CT_STATE, NFT_REG_1));
        add_bit_match(NFT_REG_1, stateMask, match);
        return *this;
    }

    Rule &Rule::match_ct_status(CtStatus status, BitMatch match)
    {
        const uint32_t statusMask = static_cast<uint32_t>(status);
        if (statusMask == 0)
            throw std::invalid_argument("status mask is 0");

        add(detail::make_ct_load(NFT_CT_STATUS, NFT_REG_1));
        add_bit_match(NFT_REG_1, statusMask, match);
        return *this;
    }

    Rule &Rule::match_ct_direction(CtDirection direction)
    {
        uint8_t dir = static_cast<uint8_t>(direction);

        add(detail::make_ct_load(NFT_CT_DIRECTION, NFT_REG_1)); // 1 byte: 0 = original, 1 = reply
        add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &dir, sizeof(dir)));

        return *this;
    }

    // ---- rate limiting ----

    Rule &Rule::match_limit(const Limit &limit)
    {
        add(detail::make_limit(limit, false));
        return *this;
    }

    Rule &Rule::match_limit_over(const Limit &limit)
    {
        add(detail::make_limit(limit, true));
        return *this;
    }

    // ---- NAT ----

    Rule &Rule::masquerade() { return masquerade(MasqOptions{}); }

    Rule &Rule::masquerade(std::string_view spec) { return masquerade(MasqOptions::parse(spec)); }

    Rule &Rule::masquerade(const MasqOptions &options)
    {
        options.validate();

        std::optional<RegRange> port; // registers holding the min and max port
        if (options.ports)
        {
            uint16_t lo = htons(options.ports->min);
            uint16_t hi = htons(options.ports->max);
            add(detail::make_immediate_data(NFT_REG_1, &lo, sizeof(lo)));
            add(detail::make_immediate_data(NFT_REG_2, &hi, sizeof(hi)));

            port = RegRange{NFT_REG_1, NFT_REG_2};
        }

        add(detail::make_masq(static_cast<uint32_t>(options.flags), port));
        return *this;
    }

    // ---- packet mark ----

    Rule &Rule::match_mark(uint32_t mark, uint32_t mask)
    {
        validate_mark_mask(mark, mask);

        add(detail::make_meta_load(NFT_META_MARK, NFT_REG_1));
        if (mask != 0xffffffff) // full mask: AND changes nothing, skip it
        {
            uint32_t xor_val = 0;
            add(detail::make_bitwise(NFT_REG_1, NFT_REG_1, &mask, &xor_val, sizeof(mask)));
        }
        add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &mark, sizeof(mark)));

        return *this;
    }

    Rule &Rule::set_mark(uint32_t mark)
    {
        add(detail::make_immediate_data(NFT_REG_1, &mark, sizeof(mark)));
        add(detail::make_meta_set(NFT_META_MARK, NFT_REG_1));
        return *this;
    }

    Rule &Rule::set_mark_bits(uint32_t mark, uint32_t mask)
    {
        validate_mark_mask(mark, mask);
        if (mask == 0xffffffff)
            return set_mark(mark); // own every bit: plain overwrite

        uint32_t keep = ~mask;
        add(detail::make_meta_load(NFT_META_MARK, NFT_REG_1));
        add(detail::make_bitwise(NFT_REG_1, NFT_REG_1, &keep, &mark, sizeof(keep)));
        add(detail::make_meta_set(NFT_META_MARK, NFT_REG_1));
        return *this;
    }

    // ---- connection mark ----

    Rule &Rule::match_ct_mark(uint32_t mark, uint32_t mask)
    {
        validate_mark_mask(mark, mask);

        add(detail::make_ct_load(NFT_CT_MARK, NFT_REG_1));
        if (mask != 0xffffffff)
        {
            uint32_t xor_val = 0;
            add(detail::make_bitwise(NFT_REG_1, NFT_REG_1, &mask, &xor_val, sizeof(mask)));
        }
        add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &mark, sizeof(mark)));

        return *this;
    }

    Rule &Rule::set_ct_mark(uint32_t mark)
    {
        add(detail::make_immediate_data(NFT_REG_1, &mark, sizeof(mark)));
        add(detail::make_ct_set(NFT_CT_MARK, NFT_REG_1));
        return *this;
    }

    Rule &Rule::set_ct_mark_bits(uint32_t mark, uint32_t mask)
    {
        validate_mark_mask(mark, mask);
        if (mask == 0xffffffff)
            return set_ct_mark(mark);

        uint32_t keep = ~mask;
        add(detail::make_ct_load(NFT_CT_MARK, NFT_REG_1));
        add(detail::make_bitwise(NFT_REG_1, NFT_REG_1, &keep, &mark, sizeof(keep)));
        add(detail::make_ct_set(NFT_CT_MARK, NFT_REG_1));
        return *this;
    }

    // ---- connmark save / restore ----

    Rule &Rule::save_mark()
    {
        add(detail::make_meta_load(NFT_META_MARK, NFT_REG_1));
        add(detail::make_ct_set(NFT_CT_MARK, NFT_REG_1));
        return *this;
    }

    Rule &Rule::restore_mark()
    {
        add(detail::make_ct_load(NFT_CT_MARK, NFT_REG_1));
        add(detail::make_meta_set(NFT_META_MARK, NFT_REG_1));
        return *this;
    }

    Rule &Rule::accept()
    {
        add(detail::make_immediate_verdict(NF_ACCEPT));
        return *this;
    }

    Rule &Rule::drop()
    {
        add(detail::make_immediate_verdict(NF_DROP));
        return *this;
    }

    Rule &Rule::reject()
    {
        // "port unreachable", as nft. The family-neutral ICMPX form only exists for inet
        // (and bridge / netdev); ip and ip6 tables need the real ICMP codes.
        constexpr uint8_t icmp_port_unreach = 3;  // ICMP_PORT_UNREACH, RFC 792
        constexpr uint8_t icmp6_port_unreach = 4; // ICMP6_DST_UNREACH_NOPORT, RFC 4443

        switch (m_family)
        {
        case Family::Ip:
            add(detail::make_reject(NFT_REJECT_ICMP_UNREACH, icmp_port_unreach));
            break;
        case Family::Ip6:
            add(detail::make_reject(NFT_REJECT_ICMP_UNREACH, icmp6_port_unreach));
            break;
        default:
            add(detail::make_reject(NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_ICMPX_PORT_UNREACH));
            break;
        }
        return *this;
    }

    Rule &Rule::reject_tcp_reset()
    {
        add(detail::make_reject(NFT_REJECT_TCP_RST, 0));
        return *this;
    }

    Rule &Rule::match_proto(L4Proto proto)
    {
        if (!detail::has_ports(proto))
            throw std::invalid_argument("match_proto: protocol has no ports");

        // compare protocols
        add(detail::make_meta_load(NFT_META_L4PROTO, NFT_REG_1));
        add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &proto, sizeof(proto)));

        return *this;
    }

    Rule &Rule::match_dport(uint16_t dport, L4Proto proto)
    {

        if (dport == 0)
            throw std::invalid_argument("match_dport: port 0 is reserved");

        match_proto(proto);
        // compare ports
        const uint16_t be_dport = htons(dport); // grab the byte order equivalent
        add(detail::make_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, NFT_REG_1));
        add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &be_dport, sizeof(be_dport)));

        return *this;
    }

    Rule &Rule::match_dport_range(uint16_t lo, uint16_t hi, L4Proto proto)
    {
        if (lo > hi)
            throw std::invalid_argument("match_dport_range: lo > hi");
        if (lo == hi)
            return match_dport(lo, proto);

        match_proto(proto);

        // the packet holds the port big-endian and range compares bytes, so the bounds must match
        const uint16_t be_lo = htons(lo);
        const uint16_t be_hi = htons(hi);
        add(detail::make_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, NFT_REG_1));
        add(detail::make_range(NFT_REG_1, NFT_RANGE_EQ, &be_lo, sizeof(be_lo), &be_hi, sizeof(be_hi)));

        return *this;
    }

    Rule &Rule::match_addr(const std::string &cidr, AddrField field, uint8_t family)
    {
        const detail::Cidr c = detail::parse_cidr(cidr);
        const detail::IpAddr &a = c.addr;

        if (family && a.family != family)
            throw std::invalid_argument("'" + cidr + "' is not an " +
                                        (family == NFPROTO_IPV4 ? "IPv4" : "IPv6") + " address");

        const uint32_t len = a.len();
        const auto mask = detail::prefix_mask(c.prefix);
        const std::array<uint8_t, 16> zero{};
        std::array<uint8_t, 16> target{};
        for (uint32_t i = 0; i < len; ++i)
            target[i] = a.bytes[i] & mask[i]; // clear the host bits: 10.1.2.3/8 matches 10.0.0.0/8

        // An ip or ip6 table only sees packets of its own family: an address of the other
        // family can never match, and the family check is redundant
        const bool one_family = m_family == Family::Ip || m_family == Family::Ip6;
        if (one_family && static_cast<uint8_t>(m_family) != a.family)
            throw std::invalid_argument("'" + cidr + "' is an " + (a.family == NFPROTO_IPV4 ? "IPv4" : "IPv6") +
                                        " address, but the table is " + (m_family == Family::Ip ? "ip" : "ip6") +
                                        ": it can never match. Use an inet table for both");

        if (!one_family) // inet: only packets of the address's family
        {
            const uint8_t nfproto = a.family;
            add(detail::make_meta_load(NFT_META_NFPROTO, NFT_REG_1));
            add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, &nfproto, sizeof(nfproto)));
        }

        if (c.prefix == 0) // 0.0.0.0/0 or ::/0: any address of this family
            return *this;

        const uint32_t offset = addr_offset(a.family, field == AddrField::Src);
        if (c.prefix % 8 == 0) // whole bytes: load and compare just those, as nft
        {
            const uint32_t bytes = c.prefix / 8;
            add(detail::make_payload(NFT_PAYLOAD_NETWORK_HEADER, offset, bytes, NFT_REG_1));
            add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, target.data(), bytes));
        }
        else // load the address, keep the prefix bits, compare
        {
            add(detail::make_payload(NFT_PAYLOAD_NETWORK_HEADER, offset, len, NFT_REG_1));
            add(detail::make_bitwise(NFT_REG_1, NFT_REG_1, mask.data(), zero.data(), len));
            add(detail::make_cmp(NFT_REG_1, NFT_CMP_EQ, target.data(), len));
        }

        return *this;
    }

    Rule &Rule::match_src_ip(const std::string &ip) { return match_addr(ip, AddrField::Src, NFPROTO_IPV4); }
    Rule &Rule::match_dst_ip(const std::string &ip) { return match_addr(ip, AddrField::Dst, NFPROTO_IPV4); }
    Rule &Rule::match_src_ip6(const std::string &ip6) { return match_addr(ip6, AddrField::Src, NFPROTO_IPV6); }
    Rule &Rule::match_dst_ip6(const std::string &ip6) { return match_addr(ip6, AddrField::Dst, NFPROTO_IPV6); }
    Rule &Rule::match_src_addr(const std::string &cidr) { return match_addr(cidr, AddrField::Src, 0); }
    Rule &Rule::match_dst_addr(const std::string &cidr) { return match_addr(cidr, AddrField::Dst, 0); }

    NatParams Rule::build_nat(const NatTarget &target, const NatType type)
    {
        NatTarget t = target; // the struct form may not have been validated yet
        t.validate();         // checks the addresses and ports, sets t.family

        // an address that can never match the table: IPv6 in an ip table, IPv4 in an ip6 table
        if (t.family && (m_family == Family::Ip || m_family == Family::Ip6) && *t.family != m_family)
            throw std::invalid_argument(std::string(*t.family == Family::Ip ? "IPv4" : "IPv6") +
                                        " NAT target in an " + (m_family == Family::Ip ? "ip" : "ip6") +
                                        " table: use the table's address family, or an inet table");

        NatParams p{};
        p.type = type == NatType::DNAT ? NFT_NAT_DNAT : NFT_NAT_SNAT;
        // the address says IPv4 or IPv6. Port only (":8080"): no address, so use the table's
        // family, as nft does ("inet" in an inet table = whichever the packet is)
        p.family = static_cast<uint32_t>(t.family ? *t.family : m_family);
        if (t.flags != NatFlag::None)
            p.flags = static_cast<uint32_t>(t.flags);

        // write an address into a register; validate() has checked both are the same family
        auto load_addr = [this](uint32_t reg, const std::string &s)
        {
            const detail::IpAddr a = detail::parse_addr(s);
            add(detail::make_immediate_data(reg, a.data(), a.len()));
        };

        if (t.addr_min)
        {
            load_addr(NFT_REG_1, *t.addr_min);
            p.addr = RegRange{NFT_REG_1, std::nullopt};

            if (t.addr_max)
            {
                load_addr(NFT_REG_2, *t.addr_max);
                p.addr->max = NFT_REG_2;
            }
        }

        if (t.ports)
        {
            // registers 1 and 2 hold the addresses (16 bytes each for IPv6); without an
            // address, the ports go there, as nft does
            const uint32_t lo_reg = t.addr_min ? NFT_REG32_08 : NFT_REG_1;
            const uint32_t hi_reg = t.addr_min ? NFT_REG32_09 : NFT_REG_2;

            uint16_t port = htons(t.ports->min);
            add(detail::make_immediate_data(lo_reg, &port, 2));
            p.port = RegRange{lo_reg, std::nullopt};

            if (t.ports->max != t.ports->min)
            {
                port = htons(t.ports->max);
                add(detail::make_immediate_data(hi_reg, &port, 2));
                p.port->max = hi_reg;
            }
        }

        return p;
    }

    Rule &Rule::nat(const NatTarget &target, NatType type)
    {
        NatParams p = build_nat(target, type);
        add(detail::make_nat(p));
        return *this;
    }

    std::string Rule::to_string() const
    {
        // libnftnl writes into a buffer we give it. Grow the buffer until the text fits,
        // so a long rule is never cut off.
        std::string out(1024, '\0');
        while (true)
        {
            const int n = nftnl_rule_snprintf(out.data(), out.size(), m_rule, NFTNL_OUTPUT_DEFAULT, 0);
            if (n < 0)
                throw std::runtime_error("nftnl_rule_snprintf() failed");
            if (static_cast<size_t>(n) + 1 < out.size()) // fitted, with room to spare
            {
                out.resize(static_cast<size_t>(n));
                break;
            }
            out.assign(out.size() * 2, '\0');
        }

        while (!out.empty() && (out.back() == '\n' || out.back() == ' '))
            out.pop_back(); // libnftnl ends with a newline: leave line endings to the caller
        return out;
    }

    std::ostream &operator<<(std::ostream &os, const Rule &rule)
    {
        return os << rule.to_string();
    }

    Rule &Rule::dnat(const NatTarget &t) { return nat(t, NatType::DNAT); }
    Rule &Rule::snat(const NatTarget &t) { return nat(t, NatType::SNAT); }
    Rule &Rule::dnat(std::string_view spec) { return dnat(NatTarget::parse(spec)); }
    Rule &Rule::snat(std::string_view spec) { return snat(NatTarget::parse(spec)); }
}