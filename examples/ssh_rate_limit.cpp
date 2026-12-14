// SPDX-License-Identifier: GPL-2.0-or-later
//
// Rate-limit new SSH connections so a password-guessing bot is slowed down, while
// established sessions are not affected. Roughly equivalent to:
//
//   table inet guard {
//     chain input {
//       type filter hook input priority filter; policy accept;
//       ct state established,related accept
//       tcp dport 22 ct state new limit rate over 6/minute burst 3 packets drop
//       tcp dport 22 accept
//     }
//   }
//
// "limit rate over" matches the traffic ABOVE the rate, so the drop rule only
// fires once a source has used up its allowance.
//
//   unshare -rn sh -c './build/ssh_rate_limit && nft list ruleset'

#include <iostream>

#include <nftpp/nftpp.hpp>

using namespace nftpp;

int main()
{
    Table guard("guard", Family::Inet);

    Chain &input = guard.chain("input");
    input.make_base({ChainType::Filter, Hook::Input, Priority::Filter, Policy::Accept});

    // Replies and already-accepted sessions skip the limit entirely.
    input.rule().match_ct_state(CtState::Established | CtState::Related).accept();

    // Field order matters in designated initializers: rate, per, type, burst.
    input.rule()
        .match_dport(22, L4Proto::TCP)
        .match_ct_state(CtState::New)
        .match_limit_over({.rate = 6, .per = Per::Minute, .burst = 3})
        .drop();

    input.rule().match_dport(22, L4Proto::TCP).accept();

    // A bytes-based limit works the same way, e.g. cap a UDP service at 1 MiB/s:
    //   .match_limit_over({.rate = 1024 * 1024, .per = Per::Second, .type = LimitType::Bytes})

    try
    {
        Batch batch;
        batch.replace(guard);
    }
    catch (const BatchError &e)
    {
        for (const BatchFailure &f : e.failures())
            std::cerr << describe(f) << "\n";
        return 1;
    }
    catch (const std::exception &e)
    {
        std::cerr << "could not apply: " << e.what() << "\n";
        return 2;
    }

    std::cout << "rate limit applied\n";
    return 0;
}
