// SPDX-License-Identifier: GPL-2.0-or-later
//
// A dry run: build a ruleset and print what nftpp would send, without opening a
// netlink socket. Needs no root, no namespace and no kernel support, which makes
// it handy for debugging and for comparing against nft:
//
//   ./build/print_rules
//   nft --debug=netlink add rule inet t input tcp dport 22 accept
//
// The two outputs use the same format.

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

int main()
{
    Table t("t", Family::Inet);

    Chain &input = t.chain("input");
    input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Drop});
    input.rule().match_dport(22, L4Proto::TCP).accept();
    input.rule().match_ct_state(CtState::Established | CtState::Related).accept();
    input.rule().match_src_addr("10.0.0.0/8").match_dport_range(8000, 8100, L4Proto::TCP).accept();

    Chain &pre = t.chain("prerouting");
    pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat});
    pre.rule().match_dport(80, L4Proto::TCP).dnat("10.0.0.5:8080");

    for (const Chain &chain : t.chains())
    {
        std::cout << "== chain " << chain.name()
                  << (chain.is_base() ? " (base chain)" : " (regular chain)") << "\n";

        int n = 0;
        for (const Rule &rule : chain.rules())
            std::cout << "-- rule " << n++ << "\n"
                      << rule.to_string() << "\n";
    }
    return 0;
}
