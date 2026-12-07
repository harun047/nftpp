// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// Chains: an ordered list of rules, optionally attached to a netfilter hook.

#pragma once
#include <string>
#include <stdexcept>
#include <optional>
#include <deque>
#include "rule.hpp"

#include <libnftnl/chain.h>

namespace nftpp
{

    /// An ordered list of rules in a table.
    ///
    /// Make one with Table::chain(), and add rules with rule(). A new chain is a
    /// *regular* chain; make_base() attaches it to a netfilter hook, so packets pass
    /// through it.
    ///
    /// @code
    /// Chain &input = fw.chain("input");
    /// input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop});
    /// input.rule().match_dport(22, L4Proto::TCP).accept();
    /// @endcode
    ///
    /// Owns a libnftnl chain: it can be moved but not copied.
    class Chain
    {
    public:
        /// What make_base() attaches the chain to, as in nft's
        /// `{ type filter hook input priority filter; policy drop; }`.
        ///
        /// @code
        /// {ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop}
        /// {.type = ChainType::Nat, .hook = Hook::Prerouting, .priority = Priority::DstNat}
        /// @endcode
        struct BaseConfig
        {
            ChainType type;                              ///< what the chain does: ChainType::Filter, ChainType::Nat or ChainType::Route
            Hook hook;                                   ///< where packets enter it, e.g. Hook::Input, Hook::Prerouting
            int32_t priority;                            ///< order among chains on the same hook, lowest first: Priority::Filter, `Priority::SrcNat + 10`, ...
            std::optional<Policy> policy = std::nullopt; ///< what happens to a packet no rule decided on; empty = the kernel's default, Policy::Accept
        };

        /// Normally made by Table::chain(), which passes the table's name and family.
        /// @throws std::runtime_error  if libnftnl can't allocate the chain
        Chain(const std::string &name, const std::string &table, Family family)
            : m_chain(nftnl_chain_alloc()), m_table(table), m_name(name), m_family(family)
        {
            if (!m_chain)
            {
                throw std::runtime_error("nftnl_chain_alloc() failed! Could not init m_chain");
            }

            nftnl_chain_set_str(m_chain, NFTNL_CHAIN_NAME, m_name.c_str());
            nftnl_chain_set_str(m_chain, NFTNL_CHAIN_TABLE, m_table.c_str());
            nftnl_chain_set_u32(m_chain, NFTNL_CHAIN_FAMILY, static_cast<uint32_t>(m_family));
        }

        ~Chain()
        {
            if (m_chain != nullptr)
                nftnl_chain_free(m_chain);
        }

        Chain(const Chain &) = delete;
        Chain &operator=(const Chain &other) = delete;

        /// Moves the chain; `other` is left empty and must not be used.
        Chain(Chain &&other) noexcept
            : m_chain(other.m_chain),
              m_table(std::move(other.m_table)),
              m_name(std::move(other.m_name)),
              m_family(other.m_family),
              m_base(std::move(other.m_base)),
              m_rules(std::move(other.m_rules))
        {
            other.m_chain = nullptr;
        }

        /// Moves the chain; `other` is left empty and must not be used.
        Chain &operator=(Chain &&other) noexcept
        {
            if (this != &other)
            {
                if (m_chain != nullptr)
                {
                    nftnl_chain_free(m_chain);
                }
                m_chain = other.m_chain;
                other.m_chain = nullptr;
                m_table = std::move(other.m_table);
                m_name = std::move(other.m_name);
                m_family = other.m_family;
                m_base = std::move(other.m_base);
                m_rules = std::move(other.m_rules);
            }

            return *this;
        }

        /// Turns the chain into a base chain.
        ///
        /// A base chain is attached to a netfilter hook, so packets pass through it. A chain
        /// without make_base() only runs when another chain jumps to it.
        ///
        /// @param cfg  type, hook, priority and optional policy, e.g.
        ///             `{ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop}`
        void make_base(const BaseConfig &cfg)
        {

            nftnl_chain_set_str(m_chain, NFTNL_CHAIN_TYPE, type_name(cfg.type));
            nftnl_chain_set_u32(m_chain, NFTNL_CHAIN_HOOKNUM, static_cast<uint32_t>(cfg.hook));
            nftnl_chain_set_s32(m_chain, NFTNL_CHAIN_PRIO, cfg.priority);
            if (cfg.policy)
            {
                nftnl_chain_set_u32(m_chain, NFTNL_CHAIN_POLICY, static_cast<uint32_t>(*cfg.policy));
            }

            m_base = cfg; // set m_base
        }

        /// The underlying libnftnl chain, for attributes nftpp doesn't wrap.
        /// Don't free it, and don't change the name, table, type, hook, priority or policy.
        nftnl_chain *native_handle() const { return m_chain; }

        /// The chain's name.
        const std::string &name() const { return m_name; }

        /// The name of the chain's table.
        const std::string &table() const { return m_table; }

        /// The family of the chain's table.
        Family family() const { return m_family; }

        /// The rules added so far, in order.
        const std::deque<Rule> &rules() const
        {
            return m_rules;
        }

        /// Adds an empty rule at the end of the chain.
        ///
        /// Add matches and an action to the rule it returns. The reference stays valid when
        /// more rules are added.
        ///
        /// @return the new rule
        Rule &rule()
        {
            m_rules.emplace_back(m_table, m_name, m_family);
            return m_rules.back();
        }

        /// `true` after make_base().
        bool is_base() const { return m_base.has_value(); }

    private:
        // the kernel takes the chain type as a string
        static const char *type_name(ChainType t)
        {
            switch (t)
            {
            case ChainType::Filter:
                return "filter";
            case ChainType::Nat:
                return "nat";
            case ChainType::Route:
                return "route";
            }
            throw std::logic_error("Chain: unhandled ChainType");
        }

        nftnl_chain *m_chain;
        std::string m_table;
        std::string m_name;
        Family m_family; // the table's
        std::optional<BaseConfig> m_base;
        std::deque<Rule> m_rules;
    };

}