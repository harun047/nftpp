// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <stdexcept>
#include <string>

#include <libnftnl/rule.h>

#include "nftpp/expr.hpp"
#include "nftpp/types.hpp"

namespace nftpp
{
    class Batch;

    class Rule
    {
    private:
        nftnl_rule *m_rule;
        std::string m_table;
        std::string m_chain;
        Family m_family; // the table's

        // The kernel's number for this rule. Only Batch sets it, and it can change on a
        // const Rule: it describes the kernel's copy, not what the rule matches.
        mutable std::optional<uint64_t> m_handle;
        friend class Batch;

        void add(Expr e);

        // shared by match_iifname / match_oifname: exact match, or prefix match with trailing '*'
        Rule &match_ifname_impl(uint32_t metaKey, const std::string &ifname);

        void add_bit_match(uint32_t sreg, uint32_t mask, BitMatch match);

        // shared by every address match. family = NFPROTO_IPV4 / NFPROTO_IPV6 to
        // insist on one family, 0 to take whichever the string is.
        enum class AddrField
        {
            Src,
            Dst
        };
        Rule &match_addr(const std::string &cidr, AddrField field, uint8_t family);

        Rule &nat(const NatTarget &target, NatType type);
        NatParams build_nat(const NatTarget &target, NatType type);

    public:
        // normally made by Chain::rule(), which passes the table's name and family
        Rule(const std::string &table, const std::string &chain, Family family)
            : m_rule(nftnl_rule_alloc()), m_table(table), m_chain(chain), m_family(family)
        {
            if (!m_rule)
            {
                throw std::runtime_error("nftnl_rule_alloc() failed! Could not init m_rule");
            }

            nftnl_rule_set_str(m_rule, NFTNL_RULE_TABLE, m_table.c_str());
            nftnl_rule_set_str(m_rule, NFTNL_RULE_CHAIN, m_chain.c_str());
            nftnl_rule_set_u32(m_rule, NFTNL_RULE_FAMILY, static_cast<uint32_t>(m_family));
        }

        ~Rule()
        {
            if (m_rule != nullptr)
            {
                nftnl_rule_free(m_rule);
            }
        }

        Rule(const Rule &) = delete;
        Rule &operator=(const Rule &) = delete;

        Rule(Rule &&other) noexcept
            : m_rule(other.m_rule),
              m_table(std::move(other.m_table)),
              m_chain(std::move(other.m_chain)),
              m_family(other.m_family),
              m_handle(other.m_handle)
        {
            other.m_rule = nullptr;
            other.m_handle.reset();
        }

        Rule &operator=(Rule &&other) noexcept
        {
            if (this != &other)
            {
                if (m_rule != nullptr)
                {
                    nftnl_rule_free(m_rule);
                }
                m_rule = other.m_rule;
                other.m_rule = nullptr;

                m_table = std::move(other.m_table);
                m_chain = std::move(other.m_chain);
                m_family = other.m_family;
                m_handle = other.m_handle;
                other.m_handle.reset();
            }
            return *this;
        }

        nftnl_rule *native_handle() const { return m_rule; }
        const std::string &table() const { return m_table; }
        const std::string &chain() const { return m_chain; }
        Family family() const { return m_family; } // the table's family

        // The kernel's handle for this rule, which Batch::remove(rule) needs.
        // EMPTY unless the rule's table was committed with Echo::Handles:
        //     batch.commit(table, Echo::Handles);
        // Cleared again when its table is replaced or removed, or its chain flushed or removed.
        std::optional<uint64_t> handle() const { return m_handle; }

        // The rule's expressions, as libnftnl prints them: the same format as
        // `nft --debug=netlink`. For reading and comparing, not for parsing.
        std::string to_string() const;

        // ---- interface matches ----
        // "eth0" = exact match, "ppp*" = prefix match. Name must be 1-15 chars according to the #define IF_NAMESIZE 16 in net/if.h
        Rule &match_iifname(const std::string &ifname);
        Rule &match_oifname(const std::string &ifname);

        // ---- conntrack matches ----
        // matches if the given states are set or not, e.g. CtState::Established | CtState::Related, CtState::New, CtState::Invalid
        Rule &match_ct_state(CtState state, BitMatch match = BitMatch::Any);

        // matches if the given status bits are set or not, e.g. CtStatus::DNAT, CtStatus::SNAT, CtStatus::Assured
        Rule &match_ct_status(CtStatus status, BitMatch match = BitMatch::Any);
        // which way THIS packet travels: Original (client->server) or Reply(server-client). See nftpp::CtDirection in nftpp/types.hpp
        Rule &match_ct_direction(CtDirection direction);

        // ---- rate limiting ----
        // nft: limit rate 10/second         .match_limit({.rate = 10})
        // matches while traffic stays under the limit
        Rule &match_limit(const Limit &limit);

        // nft: limit rate over 10/minute    .match_limit_over({.rate = 10, .per = Per::Minute})
        // matches the traffic above the limit
        Rule &match_limit_over(const Limit &limit);

        // ---- packet mark ----
        // default mask = exact match on the whole mark (read-only, so safe as a default)
        Rule &match_mark(uint32_t mark, uint32_t mask = 0xffffffff);
        // replaces the WHOLE mark
        Rule &set_mark(uint32_t mark);
        // changes only the masked bits, keeps the rest. mask required, must be non-zero.
        Rule &set_mark_bits(uint32_t mark, uint32_t mask);

        // ---- connection mark ----
        Rule &match_ct_mark(uint32_t mark, uint32_t mask = 0xffffffff);
        // replaces the WHOLE ct mark
        Rule &set_ct_mark(uint32_t mark);
        // changes only the masked bits of the ct mark, keeps the rest
        Rule &set_ct_mark_bits(uint32_t mark, uint32_t mask);

        // ---- connmark save / restore ----
        // ct mark = packet mark
        Rule &save_mark();
        // packet mark = ct mark
        Rule &restore_mark();

        // ---- NAT ----
        // Source NAT to the outgoing interface's address (nat chain, postrouting).
        //
        //   rule.masquerade();                                   // nft: masquerade
        //   rule.masquerade(":1024-65535 fully-random");         // nft: masquerade to :1024-65535 fully-random
        //   rule.masquerade({.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom});
        Rule &masquerade();
        Rule &masquerade(std::string_view spec);
        Rule &masquerade(const MasqOptions &options);

        // Rewrite the destination of new connections (nat chain, usually prerouting
        // or output). Both forms take the same targets; see NatTarget in types.hpp.
        //
        //   rule.dnat("10.0.0.5:8080");                                    // nft-style string
        //   rule.dnat({.addr_min = "10.0.0.5", .ports = PortRange{8080}}); // struct
        //
        // The string form calls NatTarget::parse(); the struct form calls validate().
        // Both throw std::invalid_argument / std::runtime_error on a bad target.
        Rule &dnat(std::string_view spec);
        Rule &dnat(const NatTarget &target);
        Rule &snat(std::string_view spec);
        Rule &snat(const NatTarget &target);
        Rule &accept();
        Rule &reject();
        Rule &drop();

        Rule &reject_tcp_reset();

        Rule &match_proto(L4Proto proto);

        // ---- addresses ----
        // "10.0.0.1", "10.0.0.0/8", "fd00::1", "fd00::/64". No prefix = exact match.
        // The _ip / _ip6 forms throw if the address is the other family;
        // the _addr forms take either.
        Rule &match_src_ip(const std::string &ip);
        Rule &match_dst_ip(const std::string &ip);
        Rule &match_src_ip6(const std::string &ip6);
        Rule &match_dst_ip6(const std::string &ip6);
        Rule &match_dport(uint16_t dport, L4Proto proto);
        Rule &match_dport_range(uint16_t lo, uint16_t hi, L4Proto proto);

        Rule &match_src_addr(const std::string &cidr);
        Rule &match_dst_addr(const std::string &cidr);
    };

    // std::cout << rule;  prints rule.to_string()
    std::ostream &operator<<(std::ostream &os, const Rule &rule);

}