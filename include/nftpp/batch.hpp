// SPDX-License-Identifier: GPL-2.0-or-later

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
    // ---- what Batch::commit() throws when the kernel rejects a batch ----

    enum class ObjectKind
    {
        Table,
        Chain,
        Rule,
        Unknown // the batch itself, not one of your objects
    };

    // which of your objects the kernel rejected
    struct ErrorLocation
    {
        ObjectKind kind = ObjectKind::Unknown;
        std::string table;
        std::string chain;                // empty for Table / Unknown
        std::optional<size_t> rule_index;   // Rule only: position in its chain, from 0
        std::optional<uint64_t> rule_handle; // Rule only: set when removing a rule by its handle
    };

    // one rejected message. Plain data: it stays valid after commit() returns.
    struct BatchFailure
    {
        uint32_t seq = 0;
        std::error_code code; // e.g. std::errc::operation_not_supported
        ErrorLocation where;
        std::optional<std::string> kernel_msg;   // the kernel's own explanation, when it gives one
        std::optional<uint32_t> bad_attr_offset; // byte offset of the rejected attribute in the message

        // Rule failures only:
        std::optional<std::string> rule_text; // the rule as Rule::to_string() prints it
        std::optional<size_t> expr_index;     // which expression the kernel rejected, from 0
        std::string expr_name;                // its kind, e.g. "nat", "payload"
    };

    // The failure as text. First line: where and why, e.g.
    //   rule #0 in chain 't/pre', expression #5 (nat): Operation not supported
    // For a rule, the rule's expressions follow, with the rejected one marked.
    std::string describe(const BatchFailure &failure);

    // Thrown by commit() when the kernel rejects the batch. Nothing was applied.
    //
    //   what()     one line, the first failure:  "batch rejected: chain 't/bad': Operation not supported"
    //   code()     the first failure's error, comparable with std::errc
    //   failures() every rejected object, first (most likely cause) first
    class BatchError : public std::system_error
    {
    public:
        explicit BatchError(std::vector<BatchFailure> failures); // must not be empty
        const std::vector<BatchFailure> &failures() const noexcept { return m_failures; }

    private:
        std::vector<BatchFailure> m_failures;
    };

    // What commit() and replace() ask the kernel to send back about the new rules.
    enum class Echo
    {
        // Nothing: the default, and the fastest. The rules get no handle, so
        // Batch::remove(rule) can NOT remove them later: it throws std::logic_error.
        None,

        // A copy of every new rule, carrying the handle the kernel gave it. Each Rule
        // stores its handle (Rule::handle()), and Batch::remove(rule) works on it.
        // Costs one small reply per rule.
        Handles
    };

    class Batch
    {
    private:
        mnl_socket *m_socket;
        uint32_t m_seq;
        int fd;

    public:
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

        // owns a socket and a batch buffer: copying would free both twice
        Batch(const Batch &) = delete;
        Batch &operator=(const Batch &) = delete;

        ~Batch()
        {
            mnl_socket_close(m_socket);
        }

        // Every method below is one transaction: the kernel applies all of it or none of it.
        // They throw BatchError if the kernel rejects it, std::system_error if it can't be sent.

        // Sends the table, its chains and their rules. Adds to what the kernel has:
        // committing a table twice adds its rules twice. Use replace() to avoid that.
        //
        // To remove single rules later, pass Echo::Handles. With Echo::None (the default)
        // the rules get no handle, and remove(rule) throws for them.
        void commit(const Table &table, Echo echo = Echo::None);

        // Makes the kernel's table exactly `table`: deletes the old one, if there is one, and
        // creates the new one, in one transaction. There is no moment without a firewall.
        void replace(const Table &table, Echo echo = Echo::None);

        // Deletes the table, with all its chains and rules. Fails if it doesn't exist.
        void remove(const Table &table);

        // Deletes the chain and its rules. Fails if another chain jumps to it.
        void remove(const Chain &chain);

        // Deletes all rules in the chain; the chain itself stays.
        void flush(const Chain &chain);

        // Deletes one rule, by its handle.
        // Throws std::logic_error if the rule has no handle: commit its table with
        // Echo::Handles first.
        void remove(const Rule &rule);
    };
}