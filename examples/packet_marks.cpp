// SPDX-License-Identifier: GPL-2.0-or-later
//
// Packet and connection marks, the building block of policy routing: tag traffic
// in one chain, then act on the tag later (here, `ip rule fwmark 0x10 ...`).
// Roughly equivalent to:
//
//   table ip mangle {
//     chain prerouting {
//       type filter hook prerouting priority mangle;
//       meta mark set ct mark           # restore the connection's mark
//       meta mark 0 tcp dport 443 meta mark set 0x10
//       ct mark set meta mark           # remember it for the whole connection
//     }
//     chain output {
//       type route hook output priority mangle;
//       tcp dport 25 meta mark set 0x20 # re-run the routing decision
//     }
//   }
//
// This example only builds and prints the rules; add `batch.replace(t)` (and
// CAP_NET_ADMIN) to apply it.

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

int main()
{
    Table mangle("mangle", Family::Ip);

    // Forwarded traffic: mark HTTPS, and keep the mark across the connection.
    Chain &pre = mangle.chain("prerouting");
    pre.make_base({ChainType::Filter, Hook::Prerouting, Priority::Mangle});
    pre.rule().restore_mark();                              // packet mark := connection mark
    pre.rule().match_mark(0).match_dport(443, L4Proto::TCP) // not marked yet, and HTTPS
        .set_mark(0x10);
    pre.rule().save_mark(); // connection mark := packet mark

    // Locally generated traffic needs a `route` chain: after a mark change it
    // makes the kernel look the route up again.
    Chain &out = mangle.chain("output");
    out.make_base({ChainType::Route, Hook::Output, Priority::Mangle});
    out.rule().match_dport(25, L4Proto::TCP).set_mark(0x20);

    // Masked updates change only some bits and keep the rest, so several
    // programs can share one mark field:
    //   rule.set_mark_bits(0x1, 0xff);   // low byte := 1, other bits untouched
    //   rule.match_mark(0x1, 0xff);      // match on the low byte only

    for (const Chain &chain : mangle.chains())
    {
        std::cout << "chain " << chain.name() << (chain.is_base() ? " (base)" : "") << "\n";
        for (const Rule &rule : chain.rules())
            std::cout << rule << "\n";
    }
    return 0;
}
