// SPDX-License-Identifier: GPL-2.0-or-later
//
// A small stateful host firewall plus masquerading, built and committed in one
// atomic batch. Roughly equivalent to:
//
//   table ip demo {
//     chain input {
//       type filter hook input priority 0; policy drop;
//       ct state established,related accept
//       ct state invalid drop
//       iifname "lo" accept
//       tcp dport 22 accept
//     }
//     chain postrouting {
//       type nat hook postrouting priority 100;
//       oifname "eth*" masquerade
//     }
//   }
//
// Try it without touching your real firewall:
//
//   unshare -rn sh -c './build/basic_firewall && nft list ruleset'

#include <iostream>

#include "nftpp/batch.hpp"
#include "nftpp/table.hpp"

// after the nftpp headers (see docs/batch-errors-plan.md, "Include order")
#include <linux/netfilter.h>

int main()
{
    nftpp::Table t("demo", NFPROTO_IPV4);

    nftpp::Chain &input = t.chain("input");
    input.make_base({"filter", NF_INET_LOCAL_IN, 0, NF_DROP});

    input.rule().match_ct_state(nftpp::CT_STATE_ESTABLISHED | nftpp::CT_STATE_RELATED).accept();
    input.rule().match_ct_state(nftpp::CT_STATE_INVALID).drop();
    input.rule().match_iifname("lo").accept();
    input.rule().match_dport(22, nftpp::L4Proto::TCP).accept();

    nftpp::Chain &post = t.chain("postrouting");
    post.make_base({"nat", NF_INET_POST_ROUTING, 100, std::nullopt});
    post.rule().match_oifname("eth*").masquerade();

    try
    {
        nftpp::Batch b;
        b.commit(t);
    }
    catch (const std::exception &e)
    {
        std::cerr << "commit failed: " << e.what() << "\n";
        return 1;
    }

    std::cout << "ruleset committed\n";
    return 0;
}
