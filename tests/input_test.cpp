// SPDX-License-Identifier: GPL-2.0-or-later
//
// Bad input throws std::invalid_argument while the rule is built; good input doesn't.
// Needs nothing.

#include <nftpp/nftpp.hpp>

#include <gtest/gtest.h>

namespace
{
    using namespace nftpp;

    // a fresh rule in a table of the given family
    struct Fixture
    {
        Table table;
        Rule &rule;
        explicit Fixture(Family f = Family::Inet) : table("t", f), rule(table.chain("c").rule()) {}
    };

    // ---- NatTarget::parse ----

    TEST(NatTargetParse, Accepts)
    {
        struct Good
        {
            const char *spec;
            std::optional<Family> family;
        };
        for (const Good &g : std::initializer_list<Good>{
                 {"10.0.0.5", Family::Ip},
                 {"10.0.0.5:8080", Family::Ip},
                 {"10.0.0.5-10.0.0.9", Family::Ip},
                 {"10.0.0.5:8000-8100", Family::Ip},
                 {"10.0.0.5-10.0.0.9:8000-8100", Family::Ip},
                 {"  10.0.0.5  ", Family::Ip},
                 {"10.0.0.5 persistent,random", Family::Ip},
                 {"fd00::5", Family::Ip6},
                 {"[fd00::5]", Family::Ip6},
                 {"[fd00::5]:8080", Family::Ip6},
                 {"fd00::5-fd00::9", Family::Ip6},
                 {"[fd00::5-fd00::9]:8000-8100", Family::Ip6},
                 {":8080", std::nullopt},
                 {":8000-8100", std::nullopt},
             })
        {
            SCOPED_TRACE(g.spec);
            NatTarget t;
            ASSERT_NO_THROW(t = NatTarget::parse(g.spec));
            EXPECT_EQ(t.family, g.family);
        }
    }

    TEST(NatTargetParse, Fields)
    {
        const NatTarget t = NatTarget::parse("10.0.0.5-10.0.0.9:8000-8100 persistent");
        EXPECT_EQ(t.addr_min, "10.0.0.5");
        EXPECT_EQ(t.addr_max, "10.0.0.9");
        ASSERT_TRUE(t.ports);
        EXPECT_EQ(t.ports->min, 8000);
        EXPECT_EQ(t.ports->max, 8100);
        EXPECT_EQ(t.flags, NatFlag::Persistent);
    }

    TEST(NatTargetParse, BareIp6IsAllAddress)
    {
        // without brackets, "fd00::5:80" is one IPv6 address, not fd00::5 port 80
        const NatTarget t = NatTarget::parse("fd00::5:80");
        EXPECT_EQ(t.addr_min, "fd00::5:80");
        EXPECT_FALSE(t.ports);
    }

    TEST(NatTargetParse, Rejects)
    {
        for (const char *bad : {
                 "",
                 "   ",
                 "10.0.0.256",
                 "10.0.0",
                 "10.0.0.5:",
                 "10.0.0.5:0",
                 "10.0.0.5:65536",
                 "10.0.0.5:80x",
                 "10.0.0.5:8100-8000",
                 "10.0.0.9-10.0.0.5",
                 "10.0.0.5-",
                 "-10.0.0.5",
                 "10.0.0.5-fd00::1",
                 "[10.0.0.5]",
                 "[fd00::5",
                 "[]",
                 "[fd00::5]x",
                 "[fd00::5]:",
                 "fd00::zz",
                 "fd00::9-fd00::5",
                 "10.0.0.5 bogus",
                 "10.0.0.5 random,fully-random",
                 ":",
             })
        {
            SCOPED_TRACE(bad);
            EXPECT_THROW(NatTarget::parse(bad), std::invalid_argument);
        }
    }

    TEST(NatTargetValidate, Struct)
    {
        NatTarget ok{.addr_min = "10.0.0.5", .ports = PortRange{8080}};
        EXPECT_NO_THROW(ok.validate());
        EXPECT_EQ(ok.family, Family::Ip);

        NatTarget max_only{.addr_max = "10.0.0.5"};
        EXPECT_THROW(max_only.validate(), std::invalid_argument);

        NatTarget both_random{.addr_min = "10.0.0.5", .flags = NatFlag::Random | NatFlag::FullyRandom};
        EXPECT_THROW(both_random.validate(), std::invalid_argument);

        NatTarget port0{.ports = PortRange{0}};
        EXPECT_THROW(port0.validate(), std::invalid_argument);
    }

    // ---- MasqOptions::parse ----

    TEST(MasqParse, Accepts)
    {
        EXPECT_FALSE(MasqOptions::parse("").ports);
        EXPECT_EQ(MasqOptions::parse(":1024-65535").ports->max, 65535);
        EXPECT_EQ(MasqOptions::parse("random,persistent").flags, NatFlag::Random | NatFlag::Persistent);
        const MasqOptions m = MasqOptions::parse(":80 fully-random");
        EXPECT_EQ(m.ports->min, 80);
        EXPECT_EQ(m.flags, NatFlag::FullyRandom);
    }

    TEST(MasqParse, Rejects)
    {
        for (const char *bad : {"10.0.0.1", "10.0.0.1:80", "[fd00::1]", "fd00::1", ":0", ":2000-1000",
                                "random,fully-random", "bogus", ":", ":80 bogus"})
        {
            SCOPED_TRACE(bad);
            EXPECT_THROW(MasqOptions::parse(bad), std::invalid_argument);
        }
    }

    // ---- Rule methods ----

    TEST(RuleInput, InterfaceNames)
    {
        Fixture f;
        EXPECT_NO_THROW(f.rule.match_iifname("eth0"));
        EXPECT_NO_THROW(f.rule.match_oifname("123456789012345")); // 15 characters: the limit
        EXPECT_THROW(f.rule.match_iifname(""), std::invalid_argument);
        EXPECT_THROW(f.rule.match_oifname("1234567890123456"), std::invalid_argument);
    }

    TEST(RuleInput, Addresses)
    {
        Fixture f;
        for (const char *good : {"10.0.0.1", "10.0.0.0/8", "0.0.0.0/0", "10.0.0.1/32", "fd00::1", "fd00::/64", "::/0", "fd00::1/128"})
        {
            SCOPED_TRACE(good);
            EXPECT_NO_THROW(f.rule.match_src_addr(good));
        }
        for (const char *bad : {"", "garbage", "10.0.0.0/33", "fd00::/129", "10.0.0.0/", "10.0.0.0/x", "10.0.0.0/-1", "10.0.0.256"})
        {
            SCOPED_TRACE(bad);
            EXPECT_THROW(f.rule.match_dst_addr(bad), std::invalid_argument);
        }
    }

    TEST(RuleInput, AddressFamilyOfMethod)
    {
        Fixture f;
        EXPECT_THROW(f.rule.match_src_ip("fd00::1"), std::invalid_argument);
        EXPECT_THROW(f.rule.match_dst_ip6("10.0.0.1"), std::invalid_argument);
    }

    TEST(RuleInput, AddressFamilyOfTable)
    {
        Fixture ip(Family::Ip), ip6(Family::Ip6);
        EXPECT_THROW(ip.rule.match_src_addr("fd00::1"), std::invalid_argument);
        EXPECT_THROW(ip6.rule.match_src_addr("10.0.0.1"), std::invalid_argument);
        EXPECT_THROW(ip.rule.dnat("[fd00::5]:80"), std::invalid_argument);
        EXPECT_THROW(ip6.rule.snat("10.0.0.5"), std::invalid_argument);
        EXPECT_NO_THROW(ip.rule.dnat(":8080")); // no address: takes the table's family
    }

    TEST(RuleInput, Ports)
    {
        Fixture f;
        EXPECT_THROW(f.rule.match_dport(0, L4Proto::TCP), std::invalid_argument);
        EXPECT_THROW(f.rule.match_dport_range(9000, 8000, L4Proto::TCP), std::invalid_argument);
        EXPECT_NO_THROW(f.rule.match_dport(65535, L4Proto::UDP));
        EXPECT_NO_THROW(f.rule.match_dport_range(80, 80, L4Proto::TCP));
    }

    TEST(RuleInput, Conntrack)
    {
        Fixture f;
        EXPECT_THROW(f.rule.match_ct_state(CtState{}), std::invalid_argument);
        EXPECT_THROW(f.rule.match_ct_status(CtStatus{}), std::invalid_argument);
        // a packet has one state: All with two can never match
        EXPECT_THROW(f.rule.match_ct_state(CtState::New | CtState::Established, BitMatch::All), std::invalid_argument);
        EXPECT_NO_THROW(f.rule.match_ct_state(CtState::New, BitMatch::All));
        EXPECT_NO_THROW(f.rule.match_ct_status(CtStatus::SNAT | CtStatus::DNAT, BitMatch::All));
    }

    TEST(RuleInput, Marks)
    {
        Fixture f;
        EXPECT_THROW(f.rule.match_mark(0x10, 0), std::invalid_argument);      // no bits
        EXPECT_THROW(f.rule.match_mark(0x100, 0xff), std::invalid_argument);  // outside the mask
        EXPECT_THROW(f.rule.set_mark_bits(0x10, 0), std::invalid_argument);
        EXPECT_THROW(f.rule.set_ct_mark_bits(0x100, 0xff), std::invalid_argument);
        EXPECT_THROW(f.rule.match_ct_mark(0x1, 0), std::invalid_argument);
        EXPECT_NO_THROW(f.rule.match_mark(0x10, 0xf0));
        EXPECT_NO_THROW(f.rule.set_mark(0xffffffff));
    }

    TEST(RuleInput, Limits)
    {
        Fixture f;
        EXPECT_THROW(f.rule.match_limit({.rate = 0}), std::invalid_argument);
        EXPECT_THROW(f.rule.match_limit_over({.rate = 0}), std::invalid_argument);
        EXPECT_NO_THROW(f.rule.match_limit({.rate = 1, .per = Per::Week}));
    }

    TEST(RuleInput, Nat)
    {
        Fixture f(Family::Ip);
        EXPECT_THROW(f.rule.dnat("10.0.0.5:0"), std::invalid_argument);
        EXPECT_THROW(f.rule.snat(NatTarget{.addr_min = "bogus"}), std::invalid_argument);
        EXPECT_THROW(f.rule.masquerade("10.0.0.1"), std::invalid_argument);
        EXPECT_THROW(f.rule.masquerade(MasqOptions{.ports = PortRange{2000, 1000}}), std::invalid_argument);
    }

    // ---- flags ----

    TEST(Flags, Combine)
    {
        static_assert((CtState::Established | CtState::Related) == CtState{6});
        NatFlag f = NatFlag::None;
        f |= NatFlag::Persistent;
        f |= NatFlag::Random;
        EXPECT_EQ(static_cast<uint32_t>(f), 12u);
    }

    // ---- BatchError ----

    TEST(BatchErrorType, NeedsAFailure)
    {
        EXPECT_THROW(BatchError(std::vector<BatchFailure>{}), std::logic_error);
    }
}
