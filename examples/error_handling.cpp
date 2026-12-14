// SPDX-License-Identifier: GPL-2.0-or-later
//
// The three places things can go wrong, and what each one throws:
//
//   1. building a rule   -> std::invalid_argument (nothing reached the kernel)
//   2. the kernel says no -> nftpp::BatchError    (nothing was applied)
//   3. cannot send at all -> std::system_error     (e.g. no CAP_NET_ADMIN socket)
//
// BatchError derives from std::system_error, so catch it first.
//
//   unshare -rn ./build/error_handling

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

// Each lambda builds something wrong in a different way.
static void build_time_mistakes()
{
    Table t("t", Family::Ip);
    Chain &c = t.chain("c");

    struct Case
    {
        const char *what;
        void (*run)(Chain &);
    };

    const Case cases[] = {
        {"port 0", [](Chain &c) { c.rule().match_dport(0, L4Proto::TCP); }},
        {"backwards port range", [](Chain &c) { c.rule().match_dport_range(9000, 8000, L4Proto::TCP); }},
        {"IPv6 address in an ip table", [](Chain &c) { c.rule().match_src_addr("fd00::1"); }},
        {"prefix too long", [](Chain &c) { c.rule().match_src_ip("10.0.0.0/33"); }},
        {"empty interface name", [](Chain &c) { c.rule().match_iifname(""); }},
        {"mark bits outside the mask", [](Chain &c) { c.rule().match_mark(0x100, 0xff); }},
        {"bad NAT target", [](Chain &c) { c.rule().dnat("10.0.0.5:99999"); }},
        {"limit rate 0", [](Chain &c) { c.rule().match_limit({.rate = 0}); }},
    };

    for (const Case &tc : cases)
    {
        try
        {
            tc.run(c);
            std::cout << "no error for " << tc.what << " (unexpected)\n";
        }
        catch (const std::invalid_argument &e)
        {
            std::cout << "caught while building (" << tc.what << "): " << e.what() << "\n";
        }
    }
}

static void kernel_rejection()
{
    try
    {
        Batch batch;
        batch.remove(Table("does_not_exist", Family::Ip));
    }
    catch (const BatchError &e) // must come before std::system_error
    {
        std::cout << "\nthe kernel rejected the batch: " << e.what() << "\n";
        std::cout << "error code matches ENOENT: "
                  << (e.code() == std::errc::no_such_file_or_directory ? "yes" : "no") << "\n";

        for (const BatchFailure &f : e.failures())
        {
            std::cout << describe(f) << "\n";
            if (f.kernel_msg)
                std::cout << "  kernel says: " << *f.kernel_msg << "\n";
        }
    }
    catch (const std::system_error &e)
    {
        std::cout << "\ncould not send the batch: " << e.what() << "\n";
    }
}

int main()
{
    build_time_mistakes();
    kernel_rejection();
    return 0;
}
