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

int main()
{
    nftpp::Table t("t", nftpp::Family::Ip);

    nftpp::Chain &good = t.chain("good");
    good.rule().accept();

    nftpp::Chain &bad = t.chain("bad");
    bad.make_base({nftpp::ChainType::Nat, nftpp::Hook::Forward, 0, std::nullopt});
    bad.rule().accept();
    bad.rule().drop();

    try
    {
        nftpp::Batch b;
        b.commit(t);
        std::cout << "commit() returned normally\n";
    }
    catch (const nftpp::BatchError &e)
    {
        std::cout << "caught: " << e.what() << "\n";
        for (const nftpp::BatchFailure &f : e.failures())
            std::cout << "  " << nftpp::describe(f) << "\n";
        return 1;
    }
    catch (const std::exception &e) // could not even send the batch
    {
        std::cout << "commit failed: " << e.what() << "\n";
        return 2;
    }
    return 0;
}
