// SPDX-License-Identifier: GPL-2.0-or-later
//
// Every Rule method against nft.
//
// Expressions: what nftpp generates must equal what nft generates for the same rule
//              (recorded in rule_cases.hpp). Needs nothing.
// NftOracle:   the recorded output must still be what the nft on this machine generates.
//              Needs nft and unprivileged user namespaces; skipped otherwise.

#include "rule_cases.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

namespace
{
    using test::RuleCase;

    class RuleExpr : public ::testing::TestWithParam<RuleCase>
    {
    };

    std::string nftpp_output(const RuleCase &c)
    {
        nftpp::Table t("t", c.family);
        nftpp::Rule &r = t.chain(c.chain).rule();
        c.build(r);
        return test::normalize(r.to_string());
    }

    TEST_P(RuleExpr, Expressions)
    {
        const RuleCase &c = GetParam();
        EXPECT_EQ(nftpp_output(c), c.expected) << "nft: " << c.nft;
    }

    TEST_P(RuleExpr, NftOracle)
    {
        const RuleCase &c = GetParam();
        if (!test::nft_in_namespace_available())
            GTEST_SKIP() << "nft in a user namespace is not available";
        if (c.differs_from_nft)
            GTEST_SKIP() << "nftpp differs on purpose: " << c.differs_from_nft;

        const std::string nft = test::normalize(test::nft_dump(test::family_name(c.family), c.chain, c.nft));
        EXPECT_EQ(nft, c.expected) << "nft " << c.nft
                                   << "\nThe recorded expressions are no longer what this nft generates.";
    }

    INSTANTIATE_TEST_SUITE_P(AllMethods, RuleExpr, ::testing::ValuesIn(test::rule_cases()),
                             [](const ::testing::TestParamInfo<RuleCase> &info)
                             { return std::string(info.param.name); });

    // ---- details the table can't show ----

    TEST(RuleText, PrintsLikeNftDebug)
    {
        nftpp::Table t("fw", nftpp::Family::Inet);
        nftpp::Rule &r = t.chain("input").rule();
        r.match_dport(22, nftpp::L4Proto::TCP).accept();

        EXPECT_EQ(r.to_string(), "inet fw input\n"
                                 "  [ meta load l4proto => reg 1 ]\n"
                                 "  [ cmp eq reg 1 0x00000006 ]\n"
                                 "  [ payload load 2b @ transport header + 2 => reg 1 ]\n"
                                 "  [ cmp eq reg 1 0x00001600 ]\n"
                                 "  [ immediate reg 0 accept ]");
        std::ostringstream os;
        os << r;
        EXPECT_EQ(os.str(), r.to_string());
    }

    TEST(RuleText, LongRuleIsNotCutOff)
    {
        nftpp::Table t("t", nftpp::Family::Inet);
        nftpp::Rule &r = t.chain("c").rule();
        for (uint32_t i = 1; i <= 100; ++i)
            r.match_mark(i);
        r.accept();

        const std::string s = r.to_string();
        EXPECT_GT(s.size(), 4096u);
        EXPECT_TRUE(s.ends_with("[ immediate reg 0 accept ]"));
    }

    TEST(RuleAddr, HostBitsAreCleared)
    {
        nftpp::Table t("t", nftpp::Family::Inet);
        nftpp::Rule &r = t.chain("c").rule();
        r.match_src_addr("10.1.2.3/8"); // the same network as 10.0.0.0/8
        EXPECT_NE(r.to_string().find("[ cmp eq reg 1 0x0000000a ]"), std::string::npos) << r;
    }

    TEST(RuleAddr, PrefixZeroOnlyChecksTheFamily)
    {
        nftpp::Table t("t", nftpp::Family::Inet);
        nftpp::Rule &r = t.chain("c").rule();
        r.match_src_addr("0.0.0.0/0");
        EXPECT_EQ(test::normalize(r.to_string()), "[ meta load nfproto => reg 1 ]\n"
                                                  "[ cmp eq reg 1 0x00000002 ]\n");
    }
}
