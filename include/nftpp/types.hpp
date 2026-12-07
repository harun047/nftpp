// SPDX-License-Identifier: GPL-2.0-or-later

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

    enum class NatType
    {
        SNAT,
        DNAT
    };

    // ---- tables and chains ----
    // The values are the kernel's (checked in src/kernel_values.cpp), written out
    // here so users need no <linux/netfilter.h>.

    // table family, as nft names them: "ip" = IPv4, "ip6" = IPv6, "inet" = both
    enum class Family : uint8_t
    {
        Inet = 1,   // NFPROTO_INET
        Ip = 2,     // NFPROTO_IPV4
        Arp = 3,    // NFPROTO_ARP
        Netdev = 5, // NFPROTO_NETDEV
        Bridge = 7, // NFPROTO_BRIDGE
        Ip6 = 10,   // NFPROTO_IPV6
    };

    // what a base chain does: "type filter / nat / route" in nft
    enum class ChainType
    {
        Filter,
        Nat,
        Route,
    };

    // where a base chain hooks in. These are the ip / ip6 / inet hooks only;
    // arp, bridge and netdev number their hooks differently.
    enum class Hook : uint32_t
    {
        Prerouting = 0,  // NF_INET_PRE_ROUTING
        Input = 1,       // NF_INET_LOCAL_IN
        Forward = 2,     // NF_INET_FORWARD
        Output = 3,      // NF_INET_LOCAL_OUT
        Postrouting = 4, // NF_INET_POST_ROUTING
        Ingress = 5,     // NF_INET_INGRESS (inet family, kernel 5.10+)
    };

    // what a base chain does with a packet no rule decided on
    enum class Policy : uint32_t
    {
        Drop = 0,   // NF_DROP
        Accept = 1, // NF_ACCEPT
    };

    // nft's named chain priorities. Plain numbers, not an enum, so offsets work:
    // Priority::Filter + 10 runs just after the default filter chains.
    struct Priority
    {
        static constexpr int32_t Raw = -300;
        static constexpr int32_t Mangle = -150;
        static constexpr int32_t DstNat = -100;
        static constexpr int32_t Filter = 0;
        static constexpr int32_t Security = 50;
        static constexpr int32_t SrcNat = 100;
    };

    // ---- bit sets: combine with |, e.g. CtState::Established | CtState::Related ----
    // The values are the kernel's, written out here so this header does not pull in
    // <linux/netfilter/...> headers that clash with glibc's.

    // what "ct state" matches. Kernel: NF_CT_STATE_BIT(ctinfo) = 1 << (ctinfo + 1)
    enum class CtState : uint32_t
    {
        Invalid = 1u << 0,     // NF_CT_STATE_INVALID_BIT
        Established = 1u << 1, // NF_CT_STATE_BIT(IP_CT_ESTABLISHED)
        Related = 1u << 2,     // NF_CT_STATE_BIT(IP_CT_RELATED)
        New = 1u << 3,         // NF_CT_STATE_BIT(IP_CT_NEW)
        Untracked = 1u << 6,   // NF_CT_STATE_UNTRACKED_BIT
    };
    template <>
    inline constexpr bool is_flags<CtState> = true;

    // what "ct status" matches. Kernel: enum ip_conntrack_status
    enum class CtStatus : uint32_t
    {
        Expected = 1u << 0,  // IPS_EXPECTED
        SeenReply = 1u << 1, // IPS_SEEN_REPLY
        Assured = 1u << 2,   // IPS_ASSURED
        Confirmed = 1u << 3, // IPS_CONFIRMED
        SNAT = 1u << 4,      // IPS_SRC_NAT
        DNAT = 1u << 5,      // IPS_DST_NAT
    };
    template <>
    inline constexpr bool is_flags<CtStatus> = true;

    // NAT / masquerade options. Kernel: NF_NAT_RANGE_* in <linux/netfilter/nf_nat.h>
    enum class NatFlag : uint32_t
    {
        None = 0,
        Random = 1u << 2,      // NF_NAT_RANGE_PROTO_RANDOM
        Persistent = 1u << 3,  // NF_NAT_RANGE_PERSISTENT
        FullyRandom = 1u << 4, // NF_NAT_RANGE_PROTO_RANDOM_FULLY
    };
    template <>
    inline constexpr bool is_flags<NatFlag> = true;

    struct PortRange
    {
        uint16_t min;
        uint16_t max;
        PortRange(uint16_t lo) : min(lo), max(lo) {}
        PortRange(uint16_t lo, uint16_t hi) : min(lo), max(hi) {}
    };

    // Where a NAT rule sends a connection: an address (or a pool of addresses),
    // a port (or a range of ports), or both. Used for both SNAT and DNAT; the
    // rule method decides which. Each field maps onto one register of the
    // kernel's nat expression, and a field left empty means "don't rewrite it".
    //
    // Two ways to make one:
    //
    // 1. From an nft-style string, the part after "dnat to" / "snat to":
    //
    //      auto t = NatTarget::parse("10.0.0.5:8080");
    //
    // 2. By hand, then validate() for the same checks parse() runs:
    //
    //      NatTarget t{.addr_min = "10.0.0.5", .ports = PortRange{8080}};
    //      t.validate();
    struct NatTarget
    {

        std::optional<std::string> addr_min = std::nullopt; // empty = keep the address (port-only dnat)
        std::optional<std::string> addr_max = std::nullopt; // empty = single address
        std::optional<PortRange> ports = std::nullopt; // empty = keep the port
        NatFlag flags = NatFlag::None;       // e.g. NatFlag::Persistent | NatFlag::Random
        std::optional<Family> family = std::nullopt; // Family::Ip / Family::Ip6, set by validate(); empty = no address

        // Parses an nft-style target and validates it. Throws on bad input.
        //
        //   IPv4                          IPv6 (brackets needed for a port)
        //   "10.0.0.5"                    "fd00::5"
        //   "10.0.0.5:8080"               "[fd00::5]:8080"
        //   "10.0.0.5-10.0.0.9"           "fd00::5-fd00::9"
        //   "10.0.0.5:8000-8100"          "[fd00::5]:8000-8100"
        //   "10.0.0.5-10.0.0.9:8000-8100" "[fd00::5-fd00::9]:8000-8100"
        //   ":8080", ":8000-8100"         port only: keep the address, family stays empty
        //
        // A string starting with '[', or whose address (before any '-') parses as
        // IPv6, is IPv6. Without brackets an IPv6 string is all address:
        // "fd00::5:80" is the address fd00::5:80, not fd00::5 port 80.
        //
        // Flags follow a space, comma-separated: "10.0.0.5 persistent,random".
        // random and fully-random cannot be combined.
        static NatTarget parse(std::string_view spec);

        // Checks the fields and sets `family` from the address:
        // addresses must parse, a range must not run backwards (min <= max),
        // ports must be 1..65535 with min <= max.
        void validate();

    private:
        // Split the string into fields only; parse() calls validate() afterwards.
        static NatTarget parse_ip(std::string_view spec);
        static NatTarget parse_ip6(std::string_view spec);
    };

    // Options for Rule::masquerade. Masquerade has no address: it always uses the
    // outgoing interface's.
    //
    //   nft: masquerade to :1024-65535 fully-random
    //        MasqOptions{.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom}
    //        MasqOptions::parse(":1024-65535 fully-random")
    struct MasqOptions
    {
        std::optional<PortRange> ports = std::nullopt; // empty = keep the source port
        NatFlag flags = NatFlag::None;

        // "[:PORT[-PORT]] [flags]", e.g. ":1024-65535", "random,persistent".
        // Throws std::invalid_argument; an address is refused (use snat for a fixed address).
        static MasqOptions parse(std::string_view spec);

        void validate() const;
    };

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

    enum class L4Proto : uint8_t
    {
        TCP = IPPROTO_TCP,        // 6
        UDP = IPPROTO_UDP,        // 17
        DCCP = IPPROTO_DCCP,      // 33
        SCTP = IPPROTO_SCTP,      // 132
        UDPLITE = IPPROTO_UDPLITE // 136
    };

    static_assert(sizeof(L4Proto) == 1);

    enum class BitMatch
    {
        All,
        Any,
        None
    };

    // ---- rate limits: Rule::match_limit / match_limit_over ----

    // what a limit counts
    enum class LimitType
    {
        Packets = NFT_LIMIT_PKTS,
        Bytes = NFT_LIMIT_PKT_BYTES
    };

    // the time a rate is measured over. The value is its length in seconds, which is
    // what the kernel expects.
    enum class Per : uint64_t
    {
        Second = 1,
        Minute = 60,
        Hour = 60 * 60,
        Day = 24 * 60 * 60,
        Week = 7 * 24 * 60 * 60
    };

    // nft: limit rate 10/second burst 20 packets
    //      Limit{.rate = 10, .per = Per::Second, .burst = 20}
    struct Limit
    {
        uint64_t rate;                         // packets, or bytes with .type = LimitType::Bytes
        Per per = Per::Second;
        LimitType type = LimitType::Packets;
        std::optional<uint32_t> burst = std::nullopt; // how far a short spike may go above the rate.
                                               // Not set: as nft, 5 packets or 0 bytes
    };

    // IP_CT_DIR_ORIGINAL / IP_CT_DIR_REPLY from <linux/netfilter/nf_conntrack_tuple_common.h>.
    // Not included here: it drags in <linux/in.h>, which clashes with glibc's <netinet/in.h> in user code.
    // Checked against the kernel values in src/expr_builders.hpp.
    enum class CtDirection
    {
        Original = 0,
        Reply = 1
    };
}
