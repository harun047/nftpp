// SPDX-License-Identifier: GPL-2.0-or-later
//
// A home or office router: masquerade the LAN behind one public interface, forward
// a web port to an internal server, and only let LAN traffic and replies through.
// Roughly equivalent to:
//
//   table ip gateway {
//     chain prerouting {
//       type nat hook prerouting priority dstnat;
//       iifname "eth0" tcp dport 80 dnat to 192.168.1.10:8080
//     }
//     chain postrouting {
//       type nat hook postrouting priority srcnat;
//       oifname "eth0" masquerade
//     }
//     chain forward {
//       type filter hook forward priority filter; policy drop;
//       ct state established,related accept
//       ct status dnat accept
//       iifname "eth1" accept
//     }
//   }
//
// eth0 = internet side, eth1 = LAN. Try it without touching your real firewall:
//
//   unshare -rn sh -c './build/nat_gateway && nft list ruleset'

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

int main()
{
    Table gw("gateway", Family::Ip);

    // Port forward: the internet reaches the internal web server.
    Chain &pre = gw.chain("prerouting");
    pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat});
    pre.rule()
        .match_iifname("eth0")
        .match_dport(80, L4Proto::TCP)
        .dnat("192.168.1.10:8080");

    // Everything leaving through eth0 shares the router's public address.
    Chain &post = gw.chain("postrouting");
    post.make_base({ChainType::Nat, Hook::Postrouting, Priority::SrcNat});
    post.rule().match_oifname("eth0").masquerade();

    // Forwarding policy: drop by default, then allow what we mean to.
    Chain &fwd = gw.chain("forward");
    fwd.make_base({ChainType::Filter, Hook::Forward, Priority::Filter, Policy::Drop});
    fwd.rule().match_ct_state(CtState::Established | CtState::Related).accept();
    fwd.rule().match_ct_status(CtStatus::DNAT).accept(); // the port forward above
    fwd.rule().match_iifname("eth1").accept();           // LAN may go anywhere

    try
    {
        Batch batch;
        batch.replace(gw);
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

    std::cout << "gateway ruleset applied\n";
    return 0;
}
