// SPDX-License-Identifier: GPL-2.0-or-later
//
// One `inet` table that covers IPv4 and IPv6, with address matches for both.
// SSH is allowed from the office networks only; everyone else is dropped.
// Roughly equivalent to:
//
//   table inet office {
//     chain input {
//       type filter hook input priority filter; policy accept;
//       ct state established,related accept
//       ip  saddr 203.0.113.0/24 tcp dport 22 accept
//       ip6 saddr 2001:db8:1::/48 tcp dport 22 accept
//       tcp dport 22 drop
//     }
//   }
//
// Why policy accept? A default-drop IPv6 host must also let ICMPv6 through
// (neighbour discovery), and nftpp has no ICMP match yet. So this example
// drops only what it names. See "Limitations" in the README.
//
// In an `inet` table, an address match only applies to packets of that
// address's family, so the IPv4 rule never sees IPv6 traffic and vice versa.
//
//   unshare -rn sh -c './build/ipv6_firewall && nft list ruleset'

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

int main()
{
    Table office("office", Family::Inet);

    Chain &input = office.chain("input");
    input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Accept});

    input.rule().match_ct_state(CtState::Established | CtState::Related).accept();

    // match_src_addr() takes either family and picks the right payload match.
    input.rule().match_src_addr("203.0.113.0/24").match_dport(22, L4Proto::TCP).accept();
    input.rule().match_src_addr("2001:db8:1::/48").match_dport(22, L4Proto::TCP).accept();

    // Anyone else who tries SSH, over either protocol.
    input.rule().match_dport(22, L4Proto::TCP).drop();

    // match_src_ip() / match_src_ip6() do the same but insist on one family and
    // throw std::invalid_argument for the other, which catches typos early.

    try
    {
        Batch batch;
        batch.replace(office);
    }
    catch (const BatchError &e)
    {
        for (const BatchFailure &f : e.failures())
            std::cerr << describe(f) << "\n";
        return 1;
    }
    catch (const std::exception &e)
    {
        std::cerr << "could not apply: " << e.what() << "\n";
        return 2;
    }

    std::cout << "dual-stack ruleset applied\n";
    return 0;
}
