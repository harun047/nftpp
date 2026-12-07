// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// Sending tables to the kernel, removing them, and the errors the kernel reports.

#pragma once
#include <time.h>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <libmnl/libmnl.h>
#include <libnftnl/batch.h>

#include "nftpp/table.hpp"

namespace nftpp
{
    /// The kind of object a BatchFailure is about.
    enum class ObjectKind
    {
        Table,
        Chain,
        Rule,
        Unknown ///< the batch itself, not one of your objects
    };

    /// Which of your objects the kernel rejected.
    struct ErrorLocation
    {
        ObjectKind kind = ObjectKind::Unknown; ///< a table, chain, rule, or the batch itself
        std::string table;                     ///< the table's name
        std::string chain;                   ///< empty for Table / Unknown
        std::optional<size_t> rule_index;    ///< a rule being added: its position in its chain, from 0
        std::optional<uint64_t> rule_handle; ///< a rule being removed: its handle
    };

    /// One rejected message.
    ///
    /// Plain data: it stays valid after the Batch call that threw has returned.
    struct BatchFailure
    {
        uint32_t seq = 0;                        ///< sequence number of the rejected message
        std::error_code code;                    ///< e.g. `std::errc::operation_not_supported`
        ErrorLocation where;                     ///< which of your objects
        std::optional<std::string> kernel_msg;   ///< the kernel's own explanation, when it gives one
        std::optional<uint32_t> bad_attr_offset; ///< byte offset of the rejected attribute in the message

        /// @name Rule failures only
        /// @{
        std::optional<std::string> rule_text; ///< the rule as Rule::to_string() prints it
        std::optional<size_t> expr_index;     ///< which expression the kernel rejected, from 0
        std::string expr_name;                ///< its kind, e.g. `"nat"`, `"payload"`
        /// @}
    };

    /// A failure as text.
    ///
    /// The first line says where and why. For a rule, the rule's expressions follow, with
    /// the rejected one marked when the kernel says which:
    /// @code{.unparsed}
    /// rule #0 in chain 't/in', expression #4 (limit): Invalid argument
    ///   inet t in
    ///     [ meta load l4proto => reg 1 ]
    ///     ...
    ///     [ limit rate 0/second burst 0 type packets flags 0x0 ]   <-- rejected
    /// @endcode
    std::string describe(const BatchFailure &failure);

    /// Thrown by Batch when the kernel rejects a transaction. **Nothing was applied.**
    ///
    /// - `what()`: one line about the first failure,
    ///   e.g. `batch rejected: chain 't/bad': Operation not supported`
    /// - `code()`: the first failure's error, comparable with `std::errc`
    /// - failures(): every rejected object, the most likely cause first
    ///
    /// @code
    /// try { batch.replace(fw); }
    /// catch (const BatchError &e) {
    ///     for (const BatchFailure &f : e.failures())
    ///         std::cerr << describe(f) << "\n";
    /// }
    /// @endcode
    class BatchError : public std::system_error
    {
    public:
        /// @param failures  must not be empty (throws `std::logic_error`)
        explicit BatchError(std::vector<BatchFailure> failures);

        /// Every rejected message, the earliest first: later ones often just follow from it.
        const std::vector<BatchFailure> &failures() const noexcept { return m_failures; }

    private:
        std::vector<BatchFailure> m_failures;
    };

    /// What Batch::commit() and Batch::replace() ask the kernel to send back about new rules.
    ///
    /// @warning With Echo::None, Batch::remove(const Rule &) can **not** remove those rules
    ///          later: they have no handle, and it throws `std::logic_error`.
    enum class Echo
    {
        /// Nothing: the default, and the fastest. Rules get no handle.
        None,

        /// A copy of every new rule, carrying the handle the kernel gave it. Each Rule
        /// stores its handle (Rule::handle()), so Batch::remove(const Rule &) works on it.
        /// Costs one small reply per rule.
        Handles
    };

    /// Sends tables, chains and rules to the kernel, and removes them.
    ///
    /// Every method is one transaction: the kernel applies all of it or none of it. They
    /// throw BatchError if the kernel rejects it, and `std::system_error` if it can't be sent.
    ///
    /// Needs `CAP_NET_ADMIN`. A Batch can be reused for any number of calls, but not copied.
    ///
    /// @code
    /// Batch batch;
    /// batch.replace(fw);   // the kernel's table "fw" is now exactly fw
    /// @endcode
    class Batch
    {
    private:
        mnl_socket *m_socket;
        uint32_t m_seq;
        int fd;

    public:
        /// Opens the netlink socket.
        /// @throws std::runtime_error  if it can't be opened
        Batch()
            : m_socket(mnl_socket_open(NETLINK_NETFILTER)),
              m_seq(time(NULL))
        {

            if (!m_socket)
                throw std::runtime_error("mnl_socket_open() failed");

            mnl_socket_bind(m_socket, 0, MNL_SOCKET_AUTOPID);
            int one = 1;
            fd = mnl_socket_get_fd(m_socket);
            setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one)); // >=kernel 4.12
            setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one)); // >= kernel 4.3
        }

        // owns a socket: copying would close it twice
        Batch(const Batch &) = delete;
        Batch &operator=(const Batch &) = delete;

        ~Batch()
        {
            mnl_socket_close(m_socket);
        }

        /// Adds the table, its chains and their rules to what the kernel has.
        ///
        /// Tables and chains that already exist are reused; rules are always appended, so
        /// committing a table twice adds its rules twice. Use replace() to update a table.
        ///
        /// @param table  the table to send
        /// @param echo   Echo::Handles to be able to remove single rules later
        /// @throws BatchError  the kernel rejected it; nothing was applied
        /// @throws std::system_error  the batch could not be sent
        void commit(const Table &table, Echo echo = Echo::None);

        /// Makes the kernel's table exactly `table`.
        ///
        /// Deletes the kernel's table of the same name and family, if there is one, and
        /// creates `table`, in one transaction: there is no moment without a firewall.
        /// Usually the method you want.
        ///
        /// @param table  the table to send
        /// @param echo   Echo::Handles to be able to remove single rules later
        /// @throws BatchError  the kernel rejected it; nothing was applied
        /// @throws std::system_error  the batch could not be sent
        void replace(const Table &table, Echo echo = Echo::None);

        /// Deletes the table, with all its chains and rules.
        ///
        /// Only its name and family are used, so this also works for a table built elsewhere:
        /// `batch.remove(Table("fw", Family::Inet));`
        /// @throws BatchError  e.g. "No such file or directory" if it doesn't exist
        void remove(const Table &table);

        /// Deletes the chain and its rules.
        /// @throws BatchError  if it doesn't exist, or another chain jumps to it
        void remove(const Chain &chain);

        /// Deletes all rules in the chain; the chain itself stays.
        /// @throws BatchError  if the chain doesn't exist
        void flush(const Chain &chain);

        /// Deletes one rule, by its handle.
        ///
        /// @pre The rule's table was sent with Echo::Handles, so `rule.handle()` is set.
        /// @throws std::logic_error  if the rule has no handle
        /// @throws BatchError  if the kernel no longer has a rule with that handle
        void remove(const Rule &rule);
    };
}
