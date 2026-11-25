// SPDX-License-Identifier: GPL-2.0-or-later
//
// Deliberately broken batch, for checking that kernel errors map back to the
// right chain/rule. Run inside a throwaway network namespace:
//
//   unshare -rn ./build/broken_batch
//
// Layout:
//   table "t" (ip)
//     chain#0 "good"                      rule#0 accept      -> valid
//     chain#1 "bad"  nat @ forward hook   -> invalid (nat can't hook forward)
//                                         rule#0 accept      -> ENOENT (chain missing)
//                                         rule#1 drop        -> ENOENT (chain missing)
//
// Expected: three errors, all pointing at chain#1. Nothing at chain#0.

#include <iostream>

#include "nftpp/batch.hpp"
#include "nftpp/table.hpp"

// after nftpp headers: they pull in glibc <netinet/in.h>, which must come before
// the kernel's <linux/in.h> or the two clash
#include <linux/netfilter.h>

int main()
{
    nftpp::Table t("t", NFPROTO_IPV4);

    nftpp::Chain &good = t.chain("good");
    good.rule().accept();

    nftpp::Chain &bad = t.chain("bad");
    bad.make_base({"nat", NF_INET_FORWARD, 0, std::nullopt});
    bad.rule().accept();
    bad.rule().drop();

    try
    {
        nftpp::Batch b;
        b.commit(t);
        std::cout << "commit() returned normally\n";
    }
    catch (const std::exception &e)
    {
        std::cout << "caught: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
