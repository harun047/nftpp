// SPDX-License-Identifier: GPL-2.0-or-later
// Small string helpers for the parsers. Private to the library.

#pragma once

#include <charconv>
#include <concepts>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace nftpp::detail
{
    // a whole decimal number, or std::invalid_argument
    template <std::integral T>
    T parse_num(std::string_view spec)
    {
        T num{};
        auto last = spec.data() + spec.size();
        auto [end, ec] = std::from_chars(spec.data(), last, num); // base 10
        if (ec != std::errc{} || end != last)
        {
            throw std::invalid_argument("Could not parse num from spec: " + std::string(spec));
        }

        return num;
    }

    // without leading and trailing whitespace
    inline std::string_view trim(std::string_view spec)
    {
        const std::string_view ws = " \t\n\r\f\v";
        auto start = spec.find_first_not_of(ws);
        if (start == std::string::npos)
        {
            return {};
        }
        auto end = spec.find_last_not_of(ws);

        return spec.substr(start, end - start + 1);
    }

    // the pieces between delimiters: "a,b" -> "a", "b"
    inline std::vector<std::string_view> split(std::string_view s, char delim)
    {
        std::vector<std::string_view> parts;

        size_t start = 0;
        size_t pos;
        while ((pos = s.find(delim, start)) != std::string_view::npos)
        {
            parts.push_back(s.substr(start, pos - start)); // piece before the delimiter
            start = pos + 1;                               // skip past it
        }
        parts.push_back(s.substr(start)); // last piece

        return parts;
    }
}
