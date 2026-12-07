// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// Rules: matches and an action, built one clause at a time.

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

    /// One rule: matches, then an action, like a line of nft.
    ///
    /// Make one with Chain::rule(). Every method adds one clause and returns the rule, so a
    /// rule reads as one chain of calls:
    /// @code
    /// // nft: tcp dport 22 ct state new limit rate over 10/minute drop
    /// chain.rule().match_dport(22, L4Proto::TCP)
    ///             .match_ct_state(CtState::New)
    ///             .match_limit_over({.rate = 10, .per = Per::Minute})
    ///             .drop();
    /// @endcode
    ///
    /// Matches are ANDed, in the order you add them. Bad input throws `std::invalid_argument`
    /// as soon as you add the clause, not when the rule is sent.
    ///
    /// Owns a libnftnl rule: it can be moved but not copied.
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
        /// Normally made by Chain::rule(), which passes the table's name and family.
        /// @throws std::runtime_error  if libnftnl can't allocate the rule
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

        /// Moves the rule; `other` is left empty and must not be used.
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

        /// Moves the rule; `other` is left empty and must not be used.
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

        /// The underlying libnftnl rule, for expressions nftpp doesn't wrap.
        /// Don't free it, and don't change its table or chain.
        nftnl_rule *native_handle() const { return m_rule; }

        /// The name of the rule's table.
        const std::string &table() const { return m_table; }

        /// The name of the rule's chain.
        const std::string &chain() const { return m_chain; }

        /// The family of the rule's table.
        Family family() const { return m_family; }

        /// The kernel's handle for this rule, which Batch::remove(const Rule &) needs.
        ///
        /// @warning Empty unless the rule's table was sent with Echo::Handles:
        ///          `batch.commit(table, Echo::Handles)`. Cleared again when its table is
        ///          replaced or removed, or its chain flushed or removed.
        std::optional<uint64_t> handle() const { return m_handle; }

        /// The rule's expressions, in the format of `nft --debug=netlink`.
        ///
        /// For reading and for comparing with nft, not for parsing. `std::cout << rule`
        /// prints the same.
        /// @throws std::runtime_error  if libnftnl can't print the rule
        std::string to_string() const;

        /// @name Interfaces
        /// @{

        /// The interface the packet came in on, as nft's `iifname`.
        /// @param ifname  `"eth0"` for that interface, `"ppp*"` for every name starting with `ppp`
        /// @throws std::invalid_argument  if the name is empty or longer than 15 characters
        Rule &match_iifname(const std::string &ifname);

        /// The interface the packet goes out on, as nft's `oifname`.
        /// @param ifname  `"eth0"` for that interface, `"ppp*"` for every name starting with `ppp`
        /// @throws std::invalid_argument  if the name is empty or longer than 15 characters
        Rule &match_oifname(const std::string &ifname);

        /// @}

        /// @name Addresses
        /// An address alone (`"10.0.0.1"`) matches exactly; with a prefix (`"10.0.0.0/8"`)
        /// it matches the whole network. In an `inet` table, the rule then only applies to
        /// packets of the address's family.
        /// @{

        /// The source address, IPv4 or IPv6: `"10.0.0.0/8"`, `"fd00::/64"`.
        /// @throws std::invalid_argument  if it isn't an address, the prefix is too long, or the
        ///                                table can't have that family (IPv6 in an `ip` table)
        Rule &match_src_addr(const std::string &cidr);

        /// The destination address, IPv4 or IPv6: `"10.0.0.0/8"`, `"fd00::/64"`.
        /// @throws std::invalid_argument  if it isn't an address, the prefix is too long, or the
        ///                                table can't have that family (IPv4 in an `ip6` table)
        Rule &match_dst_addr(const std::string &cidr);

        /// Like match_src_addr(), but the address must be IPv4.
        /// @throws std::invalid_argument  if it isn't an IPv4 address or network
        Rule &match_src_ip(const std::string &ip);

        /// Like match_dst_addr(), but the address must be IPv4.
        /// @throws std::invalid_argument  if it isn't an IPv4 address or network
        Rule &match_dst_ip(const std::string &ip);

        /// Like match_src_addr(), but the address must be IPv6.
        /// @throws std::invalid_argument  if it isn't an IPv6 address or network
        Rule &match_src_ip6(const std::string &ip6);

        /// Like match_dst_addr(), but the address must be IPv6.
        /// @throws std::invalid_argument  if it isn't an IPv6 address or network
        Rule &match_dst_ip6(const std::string &ip6);

        /// @}

        /// @name Protocols and ports
        /// @{

        /// The transport protocol, as nft's `meta l4proto tcp`.
        Rule &match_proto(L4Proto proto);

        /// The destination port, as nft's `tcp dport 22`. Also matches the protocol.
        /// @throws std::invalid_argument  if the port is 0
        Rule &match_dport(uint16_t dport, L4Proto proto);

        /// A destination port range, as nft's `tcp dport 8000-8100`. Also matches the protocol.
        /// @throws std::invalid_argument  if `lo > hi`
        Rule &match_dport_range(uint16_t lo, uint16_t hi, L4Proto proto);

        /// @}

        /// @name Connection tracking
        /// @{

        /// The connection's state, as nft's `ct state established,related`.
        ///
        /// @param state  one or more states: `CtState::Established | CtState::Related`
        /// @param match  BitMatch::Any (the default) matches any of them, BitMatch::None none
        ///               of them. BitMatch::All only makes sense for one state: a packet is
        ///               in exactly one.
        /// @throws std::invalid_argument  if `state` is empty, or All is used with several states
        Rule &match_ct_state(CtState state, BitMatch match = BitMatch::Any);

        /// The connection's status bits, as nft's `ct status dnat`.
        ///
        /// @param status  one or more bits: `CtStatus::SNAT | CtStatus::DNAT`
        /// @param match   BitMatch::Any (the default), BitMatch::All or BitMatch::None
        /// @throws std::invalid_argument  if `status` is empty
        Rule &match_ct_status(CtStatus status, BitMatch match = BitMatch::Any);

        /// Which way this packet travels, as nft's `ct direction original`.
        Rule &match_ct_direction(CtDirection direction);

        /// @}

        /// @name Rate limits
        /// @{

        /// Matches while traffic stays under the limit, as nft's `limit rate 10/second`.
        /// @code
        /// rule.match_limit({.rate = 10}).accept();
        /// @endcode
        /// @throws std::invalid_argument  if the rate is 0
        Rule &match_limit(const Limit &limit);

        /// Matches the traffic above the limit, as nft's `limit rate over 10/minute`.
        /// @code
        /// rule.match_limit_over({.rate = 10, .per = Per::Minute}).drop();
        /// @endcode
        /// @throws std::invalid_argument  if the rate is 0
        Rule &match_limit_over(const Limit &limit);

        /// @}

        /// @name Packet mark
        /// The mark is a 32-bit number on each packet, for policy routing and later rules.
        /// The `mask` selects which bits count.
        /// @{

        /// The packet's mark, as nft's `meta mark 0x10` or `meta mark and 0xff == 0x10`.
        /// @param mark  the value the masked bits must have
        /// @param mask  the bits to compare; the default compares the whole mark
        /// @throws std::invalid_argument  if `mask` is 0, or `mark` has bits outside it
        Rule &match_mark(uint32_t mark, uint32_t mask = 0xffffffff);

        /// Sets the **whole** mark, as nft's `meta mark set 0x10`.
        Rule &set_mark(uint32_t mark);

        /// Sets only the masked bits of the mark and keeps the rest.
        /// @throws std::invalid_argument  if `mask` is 0, or `mark` has bits outside it
        Rule &set_mark_bits(uint32_t mark, uint32_t mask);

        /// @}

        /// @name Connection mark
        /// Like the packet mark, but stored on the connection, so every packet of the
        /// connection sees it.
        /// @{

        /// The connection's mark, as nft's `ct mark 0x10`.
        /// @param mark  the value the masked bits must have
        /// @param mask  the bits to compare; the default compares the whole mark
        /// @throws std::invalid_argument  if `mask` is 0, or `mark` has bits outside it
        Rule &match_ct_mark(uint32_t mark, uint32_t mask = 0xffffffff);

        /// Sets the **whole** connection mark, as nft's `ct mark set 0x10`.
        Rule &set_ct_mark(uint32_t mark);

        /// Sets only the masked bits of the connection mark and keeps the rest.
        /// @throws std::invalid_argument  if `mask` is 0, or `mark` has bits outside it
        Rule &set_ct_mark_bits(uint32_t mark, uint32_t mask);

        /// Copies the packet mark to the connection, as nft's `ct mark set meta mark`.
        Rule &save_mark();

        /// Copies the connection mark to the packet, as nft's `meta mark set ct mark`.
        Rule &restore_mark();

        /// @}

        /// @name NAT
        /// Only in a ChainType::Nat chain. In an `inet` table, a target with an address only
        /// applies to connections of that address's family.
        /// @{

        /// Rewrites the destination of new connections, as nft's `dnat to 10.0.0.5:8080`.
        ///
        /// Use it in Hook::Prerouting or Hook::Output.
        /// @param spec  the text after nft's `dnat to`; see NatTarget::parse()
        /// @throws std::invalid_argument  a bad target, or an address of the wrong family for
        ///                                the table (IPv6 in an `ip` table, IPv4 in `ip6`)
        Rule &dnat(std::string_view spec);

        /// Rewrites the destination of new connections.
        /// @code
        /// rule.dnat({.addr_min = "10.0.0.5", .ports = PortRange{8080}});
        /// @endcode
        /// @throws std::invalid_argument  as dnat(std::string_view)
        Rule &dnat(const NatTarget &target);

        /// Rewrites the source of new connections, as nft's `snat to 203.0.113.1`.
        ///
        /// Use it in Hook::Postrouting or Hook::Input.
        /// @param spec  the text after nft's `snat to`; see NatTarget::parse()
        /// @throws std::invalid_argument  as dnat(std::string_view)
        Rule &snat(std::string_view spec);

        /// Rewrites the source of new connections.
        /// @throws std::invalid_argument  as dnat(std::string_view)
        Rule &snat(const NatTarget &target);

        /// Source NAT to the outgoing interface's address, as nft's `masquerade`.
        ///
        /// Use it in Hook::Postrouting, for interfaces whose address changes (DHCP, PPP).
        Rule &masquerade();

        /// Masquerade with ports or flags, as nft's `masquerade to :1024-65535 fully-random`.
        /// @param spec  the text after nft's `masquerade`; see MasqOptions::parse()
        /// @throws std::invalid_argument  a bad port or flag, or an address
        Rule &masquerade(std::string_view spec);

        /// Masquerade with ports or flags.
        /// @code
        /// rule.masquerade({.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom});
        /// @endcode
        /// @throws std::invalid_argument  a bad port range, or Random with FullyRandom
        Rule &masquerade(const MasqOptions &options);

        /// @}

        /// @name Verdicts
        /// What happens to a matching packet. A verdict ends the rule.
        /// @{

        /// Lets the packet through, as nft's `accept`.
        Rule &accept();

        /// Discards the packet silently, as nft's `drop`.
        Rule &drop();

        /// Discards the packet and tells the sender (ICMP port unreachable), as nft's `reject`.
        Rule &reject();

        /// Discards the packet and answers with a TCP reset, as nft's
        /// `reject with tcp reset`. Only for TCP: match it first, e.g. with match_dport().
        Rule &reject_tcp_reset();

        /// @}
    };

    /// Prints rule.to_string().
    std::ostream &operator<<(std::ostream &os, const Rule &rule);

}