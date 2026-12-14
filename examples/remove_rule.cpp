// SPDX-License-Identifier: GPL-2.0-or-later
//
// Changing a ruleset after it was applied: remove one rule, flush a chain, and
// delete a whole table. Run it in a throwaway namespace:
//
//   unshare -rn sh -c './build/remove_rule'
//
// Removing a single rule needs its kernel handle, and the kernel only reports
// handles if you ask: pass Echo::Handles when sending the table. Without it,
// Batch::remove(rule) throws std::logic_error.

#include <cstdlib>
#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

namespace
{
    void check(const char *step, auto &&action)
    {
        try
        {
            action();
            std::cout << "ok:     " << step << "\n";
        }
        catch (const BatchError &e)
        {
            std::cout << "failed: " << step << "\n";
            for (const BatchFailure &f : e.failures())
                std::cout << "  " << describe(f) << "\n";
            std::exit(1);
        }
    }
}

int main()
{
    Table t("demo", Family::Ip);
    Chain &input = t.chain("input");
    input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Accept});

    input.rule().match_dport(22, L4Proto::TCP).accept();
    Rule &telnet = input.rule().match_dport(23, L4Proto::TCP).drop(); // keep a reference
    input.rule().match_dport(80, L4Proto::TCP).accept();

    Batch batch;

    // Echo::Handles: the kernel sends back each rule's handle, stored on the Rule.
    check("replace table (with handles)", [&] { batch.replace(t, Echo::Handles); });

    if (telnet.handle())
        std::cout << "telnet rule has kernel handle " << *telnet.handle() << "\n";

    // 1. Remove just that one rule. The other two stay.
    check("remove the telnet rule", [&] { batch.remove(telnet); });

    // 2. Empty the chain but keep it (and its hook).
    check("flush the input chain", [&] { batch.flush(input); });

    // 3. Delete the table, with everything in it. Only name and family are used,
    //    so this also works on a table that was built elsewhere.
    check("remove the table", [&] { batch.remove(Table("demo", Family::Ip)); });

    return 0;
}
