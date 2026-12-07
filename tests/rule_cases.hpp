// SPDX-License-Identifier: GPL-2.0-or-later
// One entry per Rule method (and variant): the nftpp code, the same rule in nft syntax, and
// the expressions nft generates for it.

#pragma once

#include <nftpp/nftpp.hpp>
#include <functional>
#include <ostream>
#include <string>
#include <vector>

namespace test
{
    using namespace nftpp;

    struct RuleCase
    {
        const char *name;   // test name: letters, digits and _ only
        Family family;      // the table's
        const char *chain;  // "c" (filter, input), "pre" (nat, prerouting), "post" (nat, postrouting)
        const char *nft;    // the same rule in nft syntax
        std::function<void(Rule &)> build;
        // nft's expressions for `nft`, normalized (see normalize()). Recorded from
        // `nft --debug=netlink`; the oracle test checks they are still what nft generates.
        const char *expected;
        // Set when nftpp deliberately generates something else than nft: why. `expected`
        // is then nftpp's output, and the oracle test doesn't compare.
        const char *differs_from_nft = nullptr;
    };

    // how GoogleTest shows a case, e.g. in the list of skipped tests
    inline void PrintTo(const RuleCase &c, std::ostream *os) { *os << c.name; }

    inline const char *family_name(Family f)
    {
        switch (f)
        {
        case Family::Ip: return "ip";
        case Family::Ip6: return "ip6";
        case Family::Inet: return "inet";
        default: return "?";
        }
    }

    inline const std::vector<RuleCase> &rule_cases()
    {
        static const std::vector<RuleCase> cases = {
            // ---- interfaces ----
            {"iifname_exact", Family::Inet, "c", R"(iifname "eth0")",
             [](Rule &r) { r.match_iifname("eth0"); },
             "[ meta load iifname => reg 1 ]\n"
             "[ cmp eq reg 1 0x30687465 0x00000000 0x00000000 0x00000000 ]\n"},
            {"iifname_prefix", Family::Inet, "c", R"(iifname "ppp*")",
             [](Rule &r) { r.match_iifname("ppp*"); },
             "[ meta load iifname => reg 1 ]\n"
             "[ cmp eq reg 1 0x00707070 ]\n"},
            {"oifname_exact", Family::Inet, "c", R"(oifname "wan0")",
             [](Rule &r) { r.match_oifname("wan0"); },
             "[ meta load oifname => reg 1 ]\n"
             "[ cmp eq reg 1 0x306e6177 0x00000000 0x00000000 0x00000000 ]\n"},

            // ---- addresses ----
            {"src_addr_ip_net_inet", Family::Inet, "c", "ip saddr 10.0.0.0/8",
             [](Rule &r) { r.match_src_addr("10.0.0.0/8"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000002 ]\n"
             "[ payload load 1b @ network header + 12 => reg 1 ]\n"
             "[ cmp eq reg 1 0x0000000a ]\n"},
            {"src_addr_ip_net16_inet", Family::Inet, "c", "ip saddr 192.168.0.0/16",
             [](Rule &r) { r.match_src_addr("192.168.0.0/16"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000002 ]\n"
             "[ payload load 2b @ network header + 12 => reg 1 ]\n"
             "[ cmp eq reg 1 0x0000a8c0 ]\n"},
            {"src_addr_ip_net_odd_prefix", Family::Inet, "c", "ip saddr 10.0.0.0/12",
             [](Rule &r) { r.match_src_addr("10.0.0.0/12"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000002 ]\n"
             "[ payload load 4b @ network header + 12 => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x0000f0ff ) ^ 0x00000000 ]\n"
             "[ cmp eq reg 1 0x0000000a ]\n"},
            {"dst_addr_ip_host_inet", Family::Inet, "c", "ip daddr 10.0.0.1",
             [](Rule &r) { r.match_dst_addr("10.0.0.1"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000002 ]\n"
             "[ payload load 4b @ network header + 16 => reg 1 ]\n"
             "[ cmp eq reg 1 0x0100000a ]\n"},
            {"src_addr_ip6_net_inet", Family::Inet, "c", "ip6 saddr fd00::/64",
             [](Rule &r) { r.match_src_addr("fd00::/64"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x0000000a ]\n"
             "[ payload load 8b @ network header + 8 => reg 1 ]\n"
             "[ cmp eq reg 1 0x000000fd 0x00000000 ]\n"},
            {"dst_ip6_host_inet", Family::Inet, "c", "ip6 daddr fd00::1",
             [](Rule &r) { r.match_dst_ip6("fd00::1"); },
             "[ meta load nfproto => reg 1 ]\n"
             "[ cmp eq reg 1 0x0000000a ]\n"
             "[ payload load 16b @ network header + 24 => reg 1 ]\n"
             "[ cmp eq reg 1 0x000000fd 0x00000000 0x00000000 0x01000000 ]\n"},
            {"src_ip_ip_table", Family::Ip, "c", "ip saddr 10.0.0.0/8",
             [](Rule &r) { r.match_src_ip("10.0.0.0/8"); },
             "[ payload load 1b @ network header + 12 => reg 1 ]\n"
             "[ cmp eq reg 1 0x0000000a ]\n"},

            // ---- protocols and ports ----
            {"proto_tcp", Family::Inet, "c", "meta l4proto tcp",
             [](Rule &r) { r.match_proto(L4Proto::TCP); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"},
            {"dport_tcp", Family::Inet, "c", "tcp dport 22",
             [](Rule &r) { r.match_dport(22, L4Proto::TCP); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ payload load 2b @ transport header + 2 => reg 1 ]\n"
             "[ cmp eq reg 1 0x00001600 ]\n"},
            {"dport_udp", Family::Inet, "c", "udp dport 53",
             [](Rule &r) { r.match_dport(53, L4Proto::UDP); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000011 ]\n"
             "[ payload load 2b @ transport header + 2 => reg 1 ]\n"
             "[ cmp eq reg 1 0x00003500 ]\n"},
            {"dport_range", Family::Inet, "c", "tcp dport 8000-8100",
             [](Rule &r) { r.match_dport_range(8000, 8100, L4Proto::TCP); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ payload load 2b @ transport header + 2 => reg 1 ]\n"
             "[ range eq reg 1 0x0000401f 0x0000a41f ]\n"},

            // ---- conntrack ----
            {"ct_state_est_rel", Family::Inet, "c", "ct state established,related",
             [](Rule &r) { r.match_ct_state(CtState::Established | CtState::Related); },
             "[ ct load state => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x00000006 ) ^ 0x00000000 ]\n"
             "[ cmp neq reg 1 0x00000000 ]\n"},
            {"ct_state_new", Family::Inet, "c", "ct state new",
             [](Rule &r) { r.match_ct_state(CtState::New); },
             "[ ct load state => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x00000008 ) ^ 0x00000000 ]\n"
             "[ cmp neq reg 1 0x00000000 ]\n"},
            {"ct_state_not_new", Family::Inet, "c", "ct state != new",
             [](Rule &r) { r.match_ct_state(CtState::New, BitMatch::None); },
             "[ ct load state => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x00000008 ) ^ 0x00000000 ]\n"
             "[ cmp eq reg 1 0x00000000 ]\n",
             "nft knows a packet has exactly one ct state, so for one state it compares directly; same result"},
            {"ct_status_dnat", Family::Inet, "c", "ct status dnat",
             [](Rule &r) { r.match_ct_status(CtStatus::DNAT); },
             "[ ct load status => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x00000020 ) ^ 0x00000000 ]\n"
             "[ cmp neq reg 1 0x00000000 ]\n"},
            {"ct_direction_original", Family::Inet, "c", "ct direction original",
             [](Rule &r) { r.match_ct_direction(CtDirection::Original); },
             "[ ct load direction => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000000 ]\n"},
            {"ct_direction_reply", Family::Inet, "c", "ct direction reply",
             [](Rule &r) { r.match_ct_direction(CtDirection::Reply); },
             "[ ct load direction => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000001 ]\n"},

            // ---- rate limits ----
            {"limit_packets", Family::Inet, "c", "limit rate 10/second",
             [](Rule &r) { r.match_limit({.rate = 10}); },
             "[ limit rate 10/second burst 5 type packets flags 0x0 ]\n"},
            {"limit_over_minute", Family::Inet, "c", "limit rate over 10/minute",
             [](Rule &r) { r.match_limit_over({.rate = 10, .per = Per::Minute}); },
             "[ limit rate 10/minute burst 5 type packets flags 0x1 ]\n"},
            {"limit_burst", Family::Inet, "c", "limit rate 10/second burst 20 packets",
             [](Rule &r) { r.match_limit({.rate = 10, .burst = 20}); },
             "[ limit rate 10/second burst 20 type packets flags 0x0 ]\n"},
            {"limit_bytes", Family::Inet, "c", "limit rate 1 mbytes/second",
             [](Rule &r) { r.match_limit({.rate = 1024 * 1024, .type = LimitType::Bytes}); },
             "[ limit rate 1048576/second burst 0 type bytes flags 0x0 ]\n"},
            {"limit_over_bytes_burst", Family::Inet, "c", "limit rate over 1 mbytes/hour burst 64 kbytes",
             [](Rule &r) { r.match_limit_over({.rate = 1024 * 1024, .per = Per::Hour, .type = LimitType::Bytes, .burst = 64 * 1024}); },
             "[ limit rate 1048576/hour burst 65536 type bytes flags 0x1 ]\n"},

            // ---- marks ----
            {"mark", Family::Inet, "c", "meta mark 0x10",
             [](Rule &r) { r.match_mark(0x10); },
             "[ meta load mark => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000010 ]\n"},
            {"mark_masked", Family::Inet, "c", "meta mark and 0xff == 0x10",
             [](Rule &r) { r.match_mark(0x10, 0xff); },
             "[ meta load mark => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x000000ff ) ^ 0x00000000 ]\n"
             "[ cmp eq reg 1 0x00000010 ]\n"},
            {"set_mark", Family::Inet, "c", "meta mark set 0x10",
             [](Rule &r) { r.set_mark(0x10); },
             "[ immediate reg 1 0x00000010 ]\n"
             "[ meta set mark with reg 1 ]\n"},
            {"set_mark_bits", Family::Inet, "c", "meta mark set meta mark and 0xffffff0f or 0x10",
             [](Rule &r) { r.set_mark_bits(0x10, 0xf0); },
             "[ meta load mark => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0xffffff0f ) ^ 0x00000010 ]\n"
             "[ meta set mark with reg 1 ]\n"},
            {"ct_mark", Family::Inet, "c", "ct mark 0x10",
             [](Rule &r) { r.match_ct_mark(0x10); },
             "[ ct load mark => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000010 ]\n"},
            {"ct_mark_masked", Family::Inet, "c", "ct mark and 0xff == 0x10",
             [](Rule &r) { r.match_ct_mark(0x10, 0xff); },
             "[ ct load mark => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x000000ff ) ^ 0x00000000 ]\n"
             "[ cmp eq reg 1 0x00000010 ]\n"},
            {"set_ct_mark", Family::Inet, "c", "ct mark set 0x10",
             [](Rule &r) { r.set_ct_mark(0x10); },
             "[ immediate reg 1 0x00000010 ]\n"
             "[ ct set mark with reg 1 ]\n"},
            {"set_ct_mark_bits", Family::Inet, "c", "ct mark set ct mark and 0xffffff0f or 0x10",
             [](Rule &r) { r.set_ct_mark_bits(0x10, 0xf0); },
             "[ ct load mark => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0xffffff0f ) ^ 0x00000010 ]\n"
             "[ ct set mark with reg 1 ]\n"},
            {"save_mark", Family::Inet, "c", "ct mark set meta mark",
             [](Rule &r) { r.save_mark(); },
             "[ meta load mark => reg 1 ]\n"
             "[ ct set mark with reg 1 ]\n"},
            {"restore_mark", Family::Inet, "c", "meta mark set ct mark",
             [](Rule &r) { r.restore_mark(); },
             "[ ct load mark => reg 1 ]\n"
             "[ meta set mark with reg 1 ]\n"},

            // ---- NAT ----
            {"dnat_addr", Family::Ip, "pre", "dnat to 10.0.0.5",
             [](Rule &r) { r.dnat("10.0.0.5"); },
             "[ immediate reg 1 0x0500000a ]\n"
             "[ nat dnat ip addr_min reg 1 ]\n"},
            {"dnat_addr_port", Family::Ip, "pre", "meta l4proto tcp dnat to 10.0.0.5:8080",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat("10.0.0.5:8080"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x0500000a ]\n"
             "[ immediate reg 2 0x0000901f ]\n"
             "[ nat dnat ip addr_min reg 1 proto_min reg 2 flags 0x2 ]\n"},
            {"dnat_pool_ports", Family::Ip, "pre", "meta l4proto tcp dnat to 10.0.0.5-10.0.0.9:8000-8100",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat("10.0.0.5-10.0.0.9:8000-8100"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x0500000a ]\n"
             "[ immediate reg 2 0x0900000a ]\n"
             "[ immediate reg 3 0x0000401f ]\n"
             "[ immediate reg 4 0x0000a41f ]\n"
             "[ nat dnat ip addr_min reg 1 addr_max reg 2 proto_min reg 3 proto_max reg 4 flags 0x2 ]\n"},
            {"dnat_port_only_ip", Family::Ip, "pre", "meta l4proto tcp dnat to :8080",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat(":8080"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x0000901f ]\n"
             "[ nat dnat ip proto_min reg 1 flags 0x2 ]\n"},
            {"dnat_port_only_inet", Family::Inet, "pre", "meta l4proto tcp dnat to :8080",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat(":8080"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x0000901f ]\n"
             "[ nat dnat inet proto_min reg 1 flags 0x2 ]\n"},
            {"dnat_ip_in_inet", Family::Inet, "pre", "meta l4proto tcp dnat ip to 10.0.0.5:8080",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat("10.0.0.5:8080"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x0500000a ]\n"
             "[ immediate reg 2 0x0000901f ]\n"
             "[ nat dnat ip addr_min reg 1 proto_min reg 2 flags 0x2 ]\n"},
            {"dnat_ip6_port", Family::Ip6, "pre", "meta l4proto tcp dnat to [fd00::5]:8080",
             [](Rule &r) { r.match_proto(L4Proto::TCP).dnat("[fd00::5]:8080"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x000000fd 0x00000000 0x00000000 0x05000000 ]\n"
             "[ immediate reg 2 0x0000901f ]\n"
             "[ nat dnat ip6 addr_min reg 1 proto_min reg 2 flags 0x2 ]\n"},
            {"snat_persistent", Family::Ip, "post", "snat to 10.0.0.1-10.0.0.9 persistent",
             [](Rule &r) { r.snat("10.0.0.1-10.0.0.9 persistent"); },
             "[ immediate reg 1 0x0100000a ]\n"
             "[ immediate reg 2 0x0900000a ]\n"
             "[ nat snat ip addr_min reg 1 addr_max reg 2 flags 0x8 ]\n"},
            {"masquerade", Family::Ip, "post", "masquerade",
             [](Rule &r) { r.masquerade(); },
             "[ masq ]\n"},
            {"masquerade_ports", Family::Ip, "post", "meta l4proto tcp masquerade to :1024-65535",
             [](Rule &r) { r.match_proto(L4Proto::TCP).masquerade(":1024-65535"); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x00000004 ]\n"
             "[ immediate reg 2 0x0000ffff ]\n"
             "[ masq proto_min reg 1 proto_max reg 2 flags 0x2 ]\n"},
            {"masquerade_ports_fully_random", Family::Ip, "post", "meta l4proto tcp masquerade to :1024-65535 fully-random",
             [](Rule &r) { r.match_proto(L4Proto::TCP).masquerade({.ports = PortRange{1024, 65535}, .flags = NatFlag::FullyRandom}); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ immediate reg 1 0x00000004 ]\n"
             "[ immediate reg 2 0x0000ffff ]\n"
             "[ masq proto_min reg 1 proto_max reg 2 flags 0x12 ]\n"},
            {"masquerade_flags", Family::Ip, "post", "masquerade random,persistent",
             [](Rule &r) { r.masquerade("random,persistent"); },
             "[ masq flags 0xc ]\n"},

            // ---- verdicts ----
            {"accept", Family::Inet, "c", "accept",
             [](Rule &r) { r.accept(); },
             "[ immediate reg 0 accept ]\n"},
            {"drop", Family::Inet, "c", "drop",
             [](Rule &r) { r.drop(); },
             "[ immediate reg 0 drop ]\n"},
            {"reject_inet", Family::Inet, "c", "reject",
             [](Rule &r) { r.reject(); },
             "[ reject type 2 code 1 ]\n"},
            {"reject_ip", Family::Ip, "c", "reject",
             [](Rule &r) { r.reject(); },
             "[ reject type 0 code 3 ]\n"},
            {"reject_ip6", Family::Ip6, "c", "reject",
             [](Rule &r) { r.reject(); },
             "[ reject type 0 code 4 ]\n"},
            {"reject_tcp_reset", Family::Inet, "c", "meta l4proto tcp reject with tcp reset",
             [](Rule &r) { r.match_proto(L4Proto::TCP).reject_tcp_reset(); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ reject type 1 code 0 ]\n"},

            // ---- a whole rule ----
            {"ssh_rate_limit", Family::Inet, "c", "tcp dport 22 ct state new limit rate over 10/minute drop",
             [](Rule &r) { r.match_dport(22, L4Proto::TCP).match_ct_state(CtState::New).match_limit_over({.rate = 10, .per = Per::Minute}).drop(); },
             "[ meta load l4proto => reg 1 ]\n"
             "[ cmp eq reg 1 0x00000006 ]\n"
             "[ payload load 2b @ transport header + 2 => reg 1 ]\n"
             "[ cmp eq reg 1 0x00001600 ]\n"
             "[ ct load state => reg 1 ]\n"
             "[ bitwise reg 1 = ( reg 1 & 0x00000008 ) ^ 0x00000000 ]\n"
             "[ cmp neq reg 1 0x00000000 ]\n"
             "[ limit rate 10/minute burst 5 type packets flags 0x1 ]\n"
             "[ immediate reg 0 drop ]\n"},
        };
        return cases;
    }
}
