// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once
#include <type_traits>

namespace nftpp
{
    // Opt-in list of enums that are bit sets. Off by default; turn one on with
    //   template <> inline constexpr bool is_flags<MyEnum> = true;
    // The `inline` matters: a full specialization is a plain variable, not a
    // template, so without it every .cpp that includes the header defines it again.
    template <class E>
    inline constexpr bool is_flags = false;

    // an enum that has been turned on above
    template <class E>
    concept flag_enum = std::is_enum_v<E> && is_flags<E>;

    template <flag_enum E>
    constexpr E operator|(E a, E b) noexcept
    {
        using U = std::underlying_type_t<E>;
        return static_cast<E>(static_cast<U>(a) | static_cast<U>(b));
    }

    template <flag_enum E>
    constexpr E &operator|=(E &a, E b) noexcept
    {
        return a = a | b;
    }
}
