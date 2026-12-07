// SPDX-License-Identifier: GPL-2.0-or-later
//
// Batch against the real kernel.
//
// main() first moves this process into a new user and network namespace, like
// `unshare -rn`: every test works on a private, empty ruleset, so the tests can never touch
// the machine's firewall, even when run as root. Where user namespaces aren't allowed, all
// tests are skipped. Some checks also read the ruleset back with nft; they're skipped when
// nft isn't installed.

#include "rule_cases.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sched.h>
#include <unistd.h>

#include <libnftnl/expr.h>
#include <regex>
#include <set>

namespace
{
    using namespace nftpp;

    bool g_in_namespace = false;

    bool write_file(const char *path, const std::string &text)
    {
        const int fd = open(path, O_WRONLY);
        if (fd < 0)
            return false;
        const bool ok = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
        close(fd);
        return ok;
    }

    // what `unshare -rn` does: a new user namespace where we are root, and a new network
    // namespace owned by it
    bool enter_namespace()
    {
        const uid_t uid = getuid();
        const gid_t gid = getgid();
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
            return false;
        write_file("/proc/self/setgroups", "deny"); // required before gid_map; absent on old kernels
        return write_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") &&
               write_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1");
    }

    bool have_nft()
    {
        static const bool ok = test::run("nft --version >/dev/null 2>&1").ok;
        return ok;
    }

    // the ruleset, as nft lists it with handles
    std::string nft_list(const std::string &what)
    {
        return test::run("nft -a list " + what + " 2>&1").out;
    }

    int count(const std::string &text, const std::string &needle)
    {
        int n = 0;
        for (size_t pos = text.find(needle); pos != std::string::npos; pos = text.find(needle, pos + 1))
            ++n;
        return n;
    }

    class Kernel : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            if (!g_in_namespace)
                GTEST_SKIP() << "no user namespace: kernel tests skipped";
            test::run("nft flush ruleset 2>/dev/null"); // our private namespace only
        }

        // fw: an inet table with a filter input chain holding three port rules
        static Table make_fw()
        {
            Table fw("fw", Family::Inet);
            Chain &in = fw.chain("input");
            in.make_base({ChainType::Filter, Hook::Input, Priority::Filter});
            in.rule().match_dport(22, L4Proto::TCP).accept();
            in.rule().match_dport(80, L4Proto::TCP).accept();
            in.rule().match_dport(443, L4Proto::TCP).accept();
            return fw;
        }

        static const Rule &rule_at(const Table &t, size_t chain, size_t rule)
        {
            return t.chains()[chain].rules()[rule];
        }
    };

    // ---- every expression the library can build is accepted by the kernel ----

    TEST_F(Kernel, EveryRuleCaseIsAccepted)
    {
        for (Family fam : {Family::Ip, Family::Ip6, Family::Inet})
        {
            SCOPED_TRACE(test::family_name(fam));
            Table t("t", fam);
            Chain &filter = t.chain("c");
            Chain &pre = t.chain("pre");
            Chain &post = t.chain("post");
            filter.make_base({ChainType::Filter, Hook::Input, Priority::Filter});
            pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat});
            post.make_base({ChainType::Nat, Hook::Postrouting, Priority::SrcNat});

            size_t added = 0;
            for (const test::RuleCase &c : test::rule_cases())
            {
                if (c.family != fam)
                    continue;
                const std::string chain = c.chain;
                Chain &target = chain == "c" ? filter : chain == "pre" ? pre : post;
                c.build(target.rule());
                ++added;
            }
            ASSERT_GT(added, 0u);

            try
            {
                Batch().replace(t);
            }
            catch (const BatchError &e)
            {
                std::string all;
                for (const BatchFailure &f : e.failures())
                    all += describe(f) + "\n";
                FAIL() << all;
            }
        }
    }

    // ---- commit and replace ----

    TEST_F(Kernel, CommitAddsAgain)
    {
        Table fw = make_fw();
        Batch b;
        b.commit(fw);
        b.commit(fw);
        if (have_nft())
        {
            EXPECT_EQ(count(nft_list("chain inet fw input"), "dport"), 6);
        }
    }

    TEST_F(Kernel, ReplaceIsIdempotent)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw); // the table doesn't exist yet
        b.replace(fw);
        b.replace(fw);
        if (have_nft())
        {
            EXPECT_EQ(count(nft_list("chain inet fw input"), "dport"), 3);
        }
    }

    TEST_F(Kernel, BatchCanBeReused)
    {
        Batch b;
        Table bad("bad", Family::Ip);
        bad.chain("c").make_base({ChainType::Nat, Hook::Forward, Priority::Filter}); // nat can't hook forward
        EXPECT_THROW(b.commit(bad), BatchError);
        Table fw = make_fw();
        EXPECT_NO_THROW(b.commit(fw));
    }

    // ---- handles ----

    TEST_F(Kernel, EchoHandlesMatchTheKernel)
    {
        Table fw = make_fw();
        Batch().replace(fw, Echo::Handles);

        std::set<uint64_t> ours;
        for (const Rule &r : fw.chains()[0].rules())
        {
            ASSERT_TRUE(r.handle());
            ours.insert(*r.handle());
        }
        EXPECT_EQ(ours.size(), 3u);

        if (!have_nft())
            return;
        std::set<uint64_t> kernel;
        const std::string listing = nft_list("chain inet fw input");
        const std::regex re(R"(dport \d+ accept # handle (\d+))");
        for (auto it = std::sregex_iterator(listing.begin(), listing.end(), re); it != std::sregex_iterator(); ++it)
            kernel.insert(std::stoull((*it)[1]));
        EXPECT_EQ(ours, kernel) << listing;
    }

    TEST_F(Kernel, NoHandlesWithoutEcho)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw);
        const Rule &web = rule_at(fw, 0, 1);
        EXPECT_FALSE(web.handle());
        try
        {
            b.remove(web);
            FAIL() << "remove(rule) without a handle must throw";
        }
        catch (const std::logic_error &e)
        {
            EXPECT_NE(std::string(e.what()).find("Echo::Handles"), std::string::npos) << e.what();
        }
    }

    TEST_F(Kernel, RemoveRuleRemovesExactlyThatRule)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw, Echo::Handles);
        const Rule &web = rule_at(fw, 0, 1);

        b.remove(web);
        EXPECT_FALSE(web.handle());
        EXPECT_THROW(b.remove(web), std::logic_error); // its handle is gone

        if (have_nft())
        {
            const std::string listing = nft_list("chain inet fw input");
            EXPECT_EQ(count(listing, "dport 80"), 0) << listing;
            EXPECT_EQ(count(listing, "dport 22"), 1) << listing;
            EXPECT_EQ(count(listing, "dport 443"), 1) << listing;
        }
    }

    TEST_F(Kernel, StaleHandleIsRejected)
    {
        if (!have_nft())
            GTEST_SKIP() << "needs nft to delete the rule behind nftpp's back";
        Table fw = make_fw();
        Batch b;
        b.replace(fw, Echo::Handles);
        const Rule &tls = rule_at(fw, 0, 2);
        test::run("nft delete rule inet fw input handle " + std::to_string(*tls.handle()));

        try
        {
            b.remove(tls);
            FAIL() << "removing a deleted rule must throw";
        }
        catch (const BatchError &e)
        {
            ASSERT_EQ(e.failures().size(), 1u);
            const BatchFailure &f = e.failures()[0];
            EXPECT_EQ(f.code, std::errc::no_such_file_or_directory);
            EXPECT_EQ(f.where.kind, ObjectKind::Rule);
            EXPECT_EQ(f.where.rule_handle, tls.handle());
        }
    }

    TEST_F(Kernel, ReplaceAndRemoveClearHandles)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw, Echo::Handles);
        b.replace(fw);
        EXPECT_FALSE(rule_at(fw, 0, 0).handle()) << "replace without echo";

        b.replace(fw, Echo::Handles);
        b.remove(fw);
        EXPECT_FALSE(rule_at(fw, 0, 0).handle()) << "remove(table)";
    }

    // ---- flush and remove ----

    TEST_F(Kernel, FlushKeepsTheChain)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw);
        b.flush(fw.chains()[0]);
        if (have_nft())
        {
            const std::string listing = nft_list("table inet fw");
            EXPECT_EQ(count(listing, "dport"), 0) << listing;
            EXPECT_EQ(count(listing, "chain input"), 1) << listing;
        }
    }

    TEST_F(Kernel, RemoveChainWithRules)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw);
        b.remove(fw.chains()[0]);
        if (have_nft())
        {
            EXPECT_EQ(count(nft_list("table inet fw"), "chain input"), 0);
        }
    }

    TEST_F(Kernel, RemoveTable)
    {
        Table fw = make_fw();
        Batch b;
        b.replace(fw);
        b.remove(Table("fw", Family::Inet)); // by name and family only

        try
        {
            b.remove(fw);
            FAIL() << "removing a missing table must throw";
        }
        catch (const BatchError &e)
        {
            EXPECT_EQ(e.code(), std::errc::no_such_file_or_directory);
            EXPECT_EQ(e.failures()[0].where.kind, ObjectKind::Table);
            EXPECT_EQ(e.failures()[0].where.table, "fw");
        }
    }

    // ---- BatchError ----

    TEST_F(Kernel, BatchErrorListsEveryFailureFirstCauseFirst)
    {
        Table t("t", Family::Ip);
        Chain &bad = t.chain("bad");
        bad.make_base({ChainType::Nat, Hook::Forward, Priority::Filter}); // nat can't hook forward
        bad.rule().accept();
        bad.rule().drop();

        try
        {
            Batch().commit(t);
            FAIL() << "must throw";
        }
        catch (const std::system_error &se) // catchable as its base
        {
            const auto *e = dynamic_cast<const BatchError *>(&se);
            ASSERT_NE(e, nullptr);
            ASSERT_EQ(e->failures().size(), 3u);

            EXPECT_EQ(e->code(), std::errc::operation_not_supported);
            EXPECT_EQ(e->failures()[0].where.kind, ObjectKind::Chain);
            EXPECT_EQ(e->failures()[0].where.chain, "bad");
            EXPECT_EQ(e->failures()[1].where.kind, ObjectKind::Rule);
            EXPECT_EQ(e->failures()[1].where.rule_index, 0u);
            EXPECT_EQ(e->failures()[2].where.rule_index, 1u);
            EXPECT_STREQ(e->what(), "batch rejected (3 errors, first shown): chain 't/bad': Operation not supported");
        }

        if (have_nft())

        {
            EXPECT_EQ(nft_list("ruleset"), "") << "nothing may be applied";

        }
    }

    TEST_F(Kernel, BatchErrorMarksTheRejectedExpression)
    {
        Table t("t", Family::Inet);
        Chain &c = t.chain("in");
        c.make_base({ChainType::Filter, Hook::Input, Priority::Filter});
        Rule &r = c.rule();
        r.match_dport(22, L4Proto::TCP); // expressions #0-#3

        // limit rate 0, which nftpp refuses to build: added through native_handle()
        nftnl_expr *limit = nftnl_expr_alloc("limit");
        nftnl_expr_set_u64(limit, NFTNL_EXPR_LIMIT_RATE, 0);
        nftnl_expr_set_u64(limit, NFTNL_EXPR_LIMIT_UNIT, 1);
        nftnl_rule_add_expr(r.native_handle(), limit); // expression #4
        r.accept();

        try
        {
            Batch().commit(t, Echo::Handles);
            FAIL() << "must throw";
        }
        catch (const BatchError &e)
        {
            ASSERT_EQ(e.failures().size(), 1u);
            const BatchFailure &f = e.failures()[0];
            EXPECT_EQ(f.code, std::errc::invalid_argument);
            EXPECT_EQ(f.expr_index, 4u);
            EXPECT_EQ(f.expr_name, "limit");
            ASSERT_TRUE(f.rule_text);

            const std::string text = describe(f);
            EXPECT_NE(text.find("rule #0 in chain 't/in', expression #4 (limit): Invalid argument"), std::string::npos) << text;
            EXPECT_NE(text.find("[ limit rate 0/second burst 0 type packets flags 0x0 ]   <-- rejected"), std::string::npos) << text;
        }
    }

    // ---- NAT family ----

    TEST_F(Kernel, PortOnlyNatInEveryFamily)
    {
        for (Family fam : {Family::Ip, Family::Ip6, Family::Inet})
        {
            SCOPED_TRACE(test::family_name(fam));
            Table t("t", fam);
            Chain &pre = t.chain("pre");
            pre.make_base({ChainType::Nat, Hook::Prerouting, Priority::DstNat});
            pre.rule().match_dport(80, L4Proto::TCP).dnat(":8080");
            EXPECT_NO_THROW(Batch().replace(t));
        }
    }
}

int main(int argc, char **argv)
{
    g_in_namespace = enter_namespace(); // before anything else: still single-threaded here
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
