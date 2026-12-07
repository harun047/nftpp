#include <nftpp/nftpp.hpp>
#include <libnftnl/rule.h>
#include <iostream>

using namespace nftpp;

void attempt(Family family, const char *name)
{
    Table t{"t", family};
    Chain &pre = t.chain("pre");
    pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat, std::nullopt});

    Rule &r = pre.rule();
    r.match_dport(80, L4Proto::TCP)
        .dnat(":8080");
    // what nftpp built: compare with nft --debug=netlink
    std::cout << "Rule str: " << r.to_string() << std::endl;

    try
    {
        Batch b;
        b.commit(t);
        printf("committed\n\n");
    }
    catch (const BatchError &e)
    {
        for (const auto &f : e.failures())
            std::cerr << describe(f) << "\n";
    }
}

int main()
{

    attempt(Family::Ip, "ip");
    attempt(Family::Inet, "inet");
}