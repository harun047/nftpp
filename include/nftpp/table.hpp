// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// Tables: the top-level container of chains.

#pragma once

#include <deque>
#include <string>
#include "chain.hpp"

#include <libnftnl/table.h>

namespace nftpp
{

    /// A table: chains of one family, under one name.
    ///
    /// Build it in memory, then send it to the kernel with Batch::replace() or
    /// Batch::commit(). A table is identified by its name **and** family: `ip fw` and
    /// `inet fw` are two different tables.
    ///
    /// @code
    /// Table fw("fw", Family::Inet);
    /// Chain &input = fw.chain("input");
    /// @endcode
    ///
    /// Owns a libnftnl table: it can be moved but not copied.
    class Table
    {

    private:
        nftnl_table *m_table;
        Family m_family;
        std::string m_name;
        std::deque<Chain> m_chains;

    public:
        /// @param name    the table's name
        /// @param family  which packets reach it: Family::Ip, Family::Ip6, or Family::Inet for both
        /// @throws std::runtime_error  if libnftnl can't allocate the table
        Table(const std::string &name, Family family)
            : m_table(nftnl_table_alloc()), m_family(family), m_name(name)
        {
            if (!m_table)
            {
                throw std::runtime_error("nftnl_table_alloc() failed! Could not init m_table.");
            }

            nftnl_table_set_u32(m_table, NFTNL_TABLE_FAMILY, static_cast<uint32_t>(m_family));
            nftnl_table_set_str(m_table, NFTNL_TABLE_NAME, m_name.c_str());
        }

        ~Table()
        {
            if (m_table != nullptr)
                nftnl_table_free(m_table);
        }

        Table(const Table &) = delete;
        Table &operator=(const Table &) = delete;

        /// Moves the table; `other` is left empty and must not be used.
        Table(Table &&other) noexcept
            : m_table(other.m_table),
              m_family(other.m_family),
              m_name(std::move(other.m_name)),
              m_chains(std::move(other.m_chains))
        {
            other.m_table = nullptr;
        }

        /// Moves the table; `other` is left empty and must not be used.
        Table &operator=(Table &&other) noexcept
        {
            if (this != &other)
            {
                if (m_table != nullptr) // nullptr after being moved from
                    nftnl_table_free(m_table);
                m_table = other.m_table;
                m_name = std::move(other.m_name);
                m_family = other.m_family;
                m_chains = std::move(other.m_chains);

                other.m_table = nullptr;
            }

            return *this;
        }

        /// The table's family.
        Family family() const { return m_family; }

        /// The underlying libnftnl table, for attributes nftpp doesn't wrap.
        /// Don't free it, and don't change its name or family.
        nftnl_table *native_handle() const { return m_table; }

        /// The table's name.
        const std::string &name() const { return m_name; }

        /// The chains added so far, in order.
        const std::deque<Chain> &chains() const { return m_chains; }

        /// Adds a chain to the table.
        ///
        /// Always adds a new Chain: calling it twice with the same name gives two objects for
        /// one kernel chain. Keep the reference from the first call instead. The reference
        /// stays valid when more chains are added.
        ///
        /// @return the new chain, a regular chain until Chain::make_base()
        Chain &chain(const std::string &name)
        {
            m_chains.emplace_back(name, m_name, m_family);
            return m_chains.back();
        }
    };

}
