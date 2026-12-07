// SPDX-License-Identifier: GPL-2.0-or-later
// Helpers shared by the tests.

#pragma once

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <unistd.h>

namespace test
{
    // Just the expressions of a rule dump, one per line, in a form that nft and nftpp
    // can be compared in:
    //   - the header line ("inet t c") and anything that isn't an expression is dropped
    //   - registers are renumbered in order of first use: nftpp may put a port in reg 16
    //     where nft uses reg 2. reg 0 (the verdict register) stays reg 0.
    inline std::string normalize(const std::string &dump)
    {
        std::istringstream in(dump);
        std::string line, out;
        std::map<std::string, int> regs;
        const std::regex reg_re(R"(reg (\d+))");

        while (std::getline(in, line))
        {
            const size_t start = line.find('[');
            if (start == std::string::npos)
                continue;
            line = line.substr(start);

            std::string renamed;
            auto it = std::sregex_iterator(line.begin(), line.end(), reg_re);
            size_t last = 0;
            for (; it != std::sregex_iterator(); ++it)
            {
                const std::string num = (*it)[1];
                std::string name = num;
                if (num != "0")
                {
                    auto [pos, added] = regs.try_emplace(num, static_cast<int>(regs.size()) + 1);
                    name = std::to_string(pos->second);
                }
                renamed += line.substr(last, it->position() - last) + "reg " + name;
                last = it->position() + it->length();
            }
            renamed += line.substr(last);
            out += renamed + "\n";
        }
        return out;
    }

    // Output of a shell command, or nullopt-like empty string with ok = false.
    struct Run
    {
        bool ok = false;
        std::string out;
    };

    inline Run run(const std::string &cmd)
    {
        Run r;
        FILE *p = popen(cmd.c_str(), "r");
        if (!p)
            return r;
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof buf, p)) > 0)
            r.out.append(buf, n);
        r.ok = pclose(p) == 0;
        return r;
    }

    // Can we run nft in a private network namespace? (Needs nft and unprivileged user
    // namespaces.) Checked once.
    inline bool nft_in_namespace_available()
    {
        static const bool ok = run("unshare -rn nft list ruleset >/dev/null 2>&1").ok;
        return ok;
    }

    // What `nft --debug=netlink` generates for `rule` in chain c (filter, input), pre (nat,
    // prerouting) or post (nat, postrouting) of table `t` of the given family. Runs in a
    // throwaway namespace. Returns the raw dump.
    inline std::string nft_dump(const std::string &family, const std::string &chain, const std::string &rule)
    {
        char path[] = "/tmp/nftpp-test-XXXXXX";
        const int fd = mkstemp(path);
        if (fd < 0)
            return {};
        close(fd);

        std::ofstream(path) << "table " << family << " t {\n"
                            << "  chain c { type filter hook input priority 0; }\n"
                            << "  chain pre { type nat hook prerouting priority -100; }\n"
                            << "  chain post { type nat hook postrouting priority 100; }\n"
                            << "}\n"
                            << "add rule " << family << " t " << chain << " " << rule << "\n";

        Run r = run(std::string("unshare -rn nft --debug=netlink -f ") + path + " 2>&1");
        std::remove(path);
        return r.out;
    }
}
