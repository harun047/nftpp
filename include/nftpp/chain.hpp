// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <string>
#include <stdexcept>
#include <optional>
#include <deque>
#include "rule.hpp"

#include <libnftnl/chain.h>

namespace nftpp
{

    class Chain
    {
    public:
        // e.g. {ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop}
        struct BaseConfig
        {
            ChainType type;
            Hook hook;
            int32_t priority;             // Priority::Filter, Priority::SrcNat + 10, ...
            std::optional<Policy> policy = std::nullopt; // empty = kernel default (accept)
        };

        // normally made by Table::chain(), which passes the table's name and family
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
        } // Destructor

        Chain(const Chain &) = delete;                 // delete copy constructor
        Chain &operator=(const Chain &other) = delete; // delete copy assignment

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

        nftnl_chain *native_handle() const { return m_chain; }
        const std::string &name() const { return m_name; }
        const std::string &table() const { return m_table; }
        Family family() const { return m_family; } // the table's family

        const std::deque<Rule> &rules() const
        {
            return m_rules;
        }

        Rule &rule()
        {
            m_rules.emplace_back(m_table, m_name, m_family);
            return m_rules.back();
        }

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