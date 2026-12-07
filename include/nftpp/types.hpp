// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// The named values nftpp uses instead of kernel constants, and the option structs for
/// NAT, masquerade and rate limits.
///
/// Every value that mirrors a kernel constant is checked against the kernel headers when
/// nftpp is built (src/kernel_values.cpp), so you never need those headers yourself.

#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <linux/netfilter/nf_tables.h> // self-contained, safe to expose
#include <netinet/in.h>

#include "nftpp/flags.hpp"

namespace nftpp
{

    /// @cond INTERNAL
    // Used inside the library to build NAT expressions; not part of the public API.
    enum class NatType
    {
        SNAT,
        DNAT
    };
    /// @endcond

    /// @name Tables and chains
    /// @{

    /// Which packets reach a table, as nft names it.
    enum class Family : uint8_t
    {
        Inet = 1,   ///< `inet`: IPv4 and IPv6
        Ip = 2,     ///< `ip`: IPv4
        Arp = 3,    ///< `arp` (no hooks in nftpp yet)
        Netdev = 5, ///< `netdev` (no hooks in nftpp yet)
        Bridge = 7, ///< `bridge` (no hooks in nftpp yet)
        Ip6 = 10,   ///< `ip6`: IPv6
    };

    /// What a base chain does, as in nft's `type filter`.
    enum class ChainType
    {
        Filter, ///< accept or drop packets; any hook
        Nat,    ///< translate addresses: Hook::Prerouting, Hook::Input, Hook::Output, Hook::Postrouting
        Route,  ///< reroute locally generated packets after a mark change; Hook::Output
    };

    /// Where a base chain hooks into the packet path.
    ///
    /// These are the `ip`, `ip6` and `inet` hooks; `arp`, `bridge` and `netdev` number their
    /// hooks differently and aren't supported yet.
    enum class Hook : uint32_t
    {
        Prerouting = 0,  ///< every incoming packet, before the routing decision
        Input = 1,       ///< packets for this machine
        Forward = 2,     ///< packets routed through this machine
        Output = 3,      ///< packets this machine sends
        Postrouting = 4, ///< every outgoing packet, after routing
        Ingress = 5,     ///< as early as possible; `inet` family, kernel 5.10+
    };

    /// What a base chain does with a packet no rule decided on.
    enum class Policy : uint32_t
    {
        Drop = 0,
        Accept = 1, ///< the kernel's default
    };

    /// nft's named chain priorities. Chains on the same hook run lowest first.
    ///
    /// Plain numbers, not an enum, so offsets work: `Priority::Filter + 10` runs just after
    /// the usual filter chains.
    struct Priority
    {
        static constexpr int32_t Raw = -300;    ///< before connection tracking
        static constexpr int32_t Mangle = -150; ///< changing packets, e.g. marks
        static constexpr int32_t DstNat = -100; ///< destination NAT, in Hook::Prerouting
        static constexpr int32_t Filter = 0;    ///< ordinary filtering
        static constexpr int32_t Security = 50; ///< after filtering, for security modules such as SELinux
        static constexpr int32_t SrcNat = 100; ///< source NAT, in Hook::Postrouting
    };

    /// @}

    /// @name Conntrack
    /// @{

    /// The connection-tracking state of a packet, for Rule::match_ct_state().
    ///
    /// A bit set: combine with `|`, e.g. `CtState::Established | CtState::Related`.
    /// A packet is in exactly one state.
    enum class CtState : uint32_t
    {
        Invalid = 1u << 0,     ///< conntrack couldn't classify it
        Established = 1u << 1, ///< part of a connection that has seen traffic both ways
        Related = 1u << 2,     ///< starts a connection related to an existing one (e.g. FTP data, ICMP errors)
        New = 1u << 3,         ///< starts a new connection
        Untracked = 1u << 6,   ///< exempted from tracking
    };
    /// @cond INTERNAL
    template <>
    inline constexpr bool is_flags<CtState> = true;
    /// @endcond

    /// Status bits of a tracked connection, for Rule::match_ct_status().
    ///
    /// A bit set: combine with `|`. Unlike CtState, several bits can be set at once.
    enum class CtStatus : uint32_t
    {
        Expected = 1u << 0,  ///< created from an expectation (e.g. FTP data)
        SeenReply = 1u << 1, ///< traffic has been seen in both directions
        Assured = 1u << 2,   ///< won't be dropped early when the table is full
        Confirmed = 1u << 3, ///< the connection is in the conntrack table
        SNAT = 1u << 4,      ///< its source is translated
        DNAT = 1u << 5,      ///< its destination is translated
    };
    /// @cond INTERNAL
    template <>
    inline constexpr bool is_flags<CtStatus> = true;
    /// @endcond

    /// Which way a packet travels within its connection, for Rule::match_ct_direction().
    enum class CtDirection
    {
        Original = 0, ///< from the side that opened the connection
        Reply = 1     ///< from the other side
    };

    /// @}

    /// @name NAT and masquerade
    /// @{

    /// Options for Rule::dnat(), Rule::snat() and Rule::masquerade().
    ///
    /// A bit set: combine with `|`. In strings: `persistent`, `random`, `fully-random`.
    enum class NatFlag : uint32_t
    {
        None = 0,
        Random = 1u << 2,      ///< randomise the source port mapping
        Persistent = 1u << 3,  ///< a client always gets the same address from a range
        FullyRandom = 1u << 4, ///< fully randomise it; not together with Random
    };
    /// @cond INTERNAL
    template <>
    inline constexpr bool is_flags<NatFlag> = true;
    /// @endcond

    /// A port, or a range of ports: `PortRange{8080}`, `PortRange{8000, 8100}`.
    struct PortRange
    {
        uint16_t min; ///< the first port
        uint16_t max; ///< the last port; the same as #min for a single port
        PortRange(uint16_t lo) : min(lo), max(lo) {}                 ///< a single port
        PortRange(uint16_t lo, uint16_t hi) : min(lo), max(hi) {}    ///< the ports from `lo` to `hi`
    };

    /// Where Rule::dnat() or Rule::snat() sends a connection.
    ///
    /// An address (or a pool of addresses), a port (or a range of ports), or both. A field
    /// left empty means "don't rewrite it".
    ///
    /// Two ways to make one, which do the same checks:
    /// @code
    /// rule.dnat("10.0.0.5:8080");                                    // parse()
    /// rule.dnat({.addr_min = "10.0.0.5", .ports = PortRange{8080}}); // validate()
    /// @endcode
    struct NatTarget
    {
        std::optional<std::string> addr_min = std::nullopt; ///< the address, or the first of a pool; empty = keep the address
        std::optional<std::string> addr_max = std::nullopt; ///< the last address of a pool; empty = a single address
        std::optional<PortRange> ports = std::nullopt;      ///< empty = keep the port
        NatFlag flags = NatFlag::None;                      ///< e.g. `NatFlag::Persistent | NatFlag::Random`
        std::optional<Family> family = std::nullopt;        ///< Family::Ip or Family::Ip6, set by validate() from the address; empty for a port-only target

        /// Parses an nft-style target, the text after nft's `dnat to` / `snat to`.
        ///
        /// | IPv4                            | IPv6 (brackets needed for a port) |
        /// |---------------------------------|-----------------------------------|
        /// | `10.0.0.5`                      | `fd00::5`                         |
        /// | `10.0.0.5:8080`                 | `[fd00::5]:8080`                  |
        /// | `10.0.0.5-10.0.0.9`             | `fd00::5-fd00::9`                 |
        /// | `10.0.0.5:8000-8100`            | `[fd00::5]:8000-8100`             |
        /// | `10.0.0.5-10.0.0.9:8000-8100`   | `[fd00::5-fd00::9]:8000-8100`     |
        /// | `:8080`, `:8000-8100` (port only, keep the address) | |
        ///
        /// Without brackets an IPv6 string is all address: `fd00::5:80` is the address
        /// fd00::5:80, not fd00::5 port 80. Flags follow a space, comma-separated:
        /// `10.0.0.5 persistent,random`.
        ///
        /// @throws std::invalid_argument  a bad address, port or flag
        static NatTarget parse(std::string_view spec);

        /// Checks the fields and sets #family from the address.
        ///
        /// Addresses must parse and be of one family, a pool must not run backwards, ports
        /// must be 1-65535 with min <= max, and Random can't be combined with FullyRandom.
        /// @throws std::invalid_argument  if a check fails
        void validate();

    private:
        // Split the string into fields only; parse() calls validate() afterwards.
        static NatTarget parse_ip(std::string_view spec);
        static NatTarget parse_ip6(std::string_view spec);
    };

    /// Options for Rule::masquerade().
    ///
    /// Masquerade has no address: it always uses the outgoing interface's.
    /// @code
    /// // nft: masquerade to :1024-65535 fully-random
    /// MasqOptions{.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom}
    /// MasqOptions::parse(":1024-65535 fully-random")
    /// @endcode
    struct MasqOptions
    {
        std::optional<PortRange> ports = std::nullopt; ///< source ports to use; empty = keep the source port
        NatFlag flags = NatFlag::None;                 ///< e.g. NatFlag::FullyRandom

        /// Parses `[:PORT[-PORT]] [flags]`, e.g. `:1024-65535`, `random,persistent`.
        /// @throws std::invalid_argument  a bad port or flag, or an address (use snat for a fixed address)
        static MasqOptions parse(std::string_view spec);

        /// Checks the ports (1-65535, min <= max) and that Random and FullyRandom aren't both set.
        /// @throws std::invalid_argument  if a check fails
        void validate() const;
    };

    /// @}

    /// @cond INTERNAL
    // Registers holding a value or a range, for the NAT expression builders.
    struct RegRange
    {
        uint32_t min;
        std::optional<uint32_t> max;
    };

    struct NatParams
    {
        uint32_t type;   // NFT_NAT_SNAT / NFT_NAT_DNAT
        uint32_t family; // NFPROTO_IPV4 / NFPROTO_IPV6
        std::optional<RegRange> addr;
        std::optional<RegRange> port;
        std::optional<uint32_t> flags;
    };
    /// @endcond

    /// @name Matching
    /// @{

    /// A transport protocol with ports, for Rule::match_dport() and Rule::match_proto().
    enum class L4Proto : uint8_t
    {
        TCP = IPPROTO_TCP,
        UDP = IPPROTO_UDP,
        DCCP = IPPROTO_DCCP,
        SCTP = IPPROTO_SCTP,
        UDPLITE = IPPROTO_UDPLITE
    };

    static_assert(sizeof(L4Proto) == 1);

    /// How a bit set is matched, e.g. by Rule::match_ct_status().
    enum class BitMatch
    {
        All,  ///< every given bit is set
        Any,  ///< at least one given bit is set
        None  ///< none of the given bits is set
    };

    /// @}

    /// @name Rate limits
    /// @{

    /// What a Limit counts.
    enum class LimitType
    {
        Packets = NFT_LIMIT_PKTS,
        Bytes = NFT_LIMIT_PKT_BYTES
    };

    /// The time a Limit's rate is measured over.
    enum class Per : uint64_t
    {
        Second = 1,
        Minute = 60,
        Hour = 60 * 60,
        Day = 24 * 60 * 60,
        Week = 7 * 24 * 60 * 60
    };

    /// A rate, for Rule::match_limit() and Rule::match_limit_over().
    ///
    /// Designated initializers must follow the field order: rate, per, type, burst.
    /// @code
    /// // nft: limit rate 10/second burst 20 packets
    /// Limit{.rate = 10, .burst = 20}
    /// // nft: limit rate 1 mbytes/minute
    /// Limit{.rate = 1024 * 1024, .per = Per::Minute, .type = LimitType::Bytes}
    /// @endcode
    struct Limit
    {
        uint64_t rate;                                ///< how many packets (or bytes) are allowed; at least 1
        Per per = Per::Second;                        ///< over what time
        LimitType type = LimitType::Packets;          ///< count packets or bytes
        std::optional<uint32_t> burst = std::nullopt; ///< how far a short spike may go above the rate; empty = as nft, 5 packets or 0 bytes
    };

    /// @}
}
