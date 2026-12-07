// SPDX-License-Identifier: GPL-2.0-or-later

/// @file
/// Combining bit-set enums such as CtState with `|`.

#pragma once
#include <type_traits>

namespace nftpp
{
    /// Marks an enum as a bit set, so `|` and `|=` work on it. Off by default.
    ///
    /// nftpp turns it on for CtState, CtStatus and NatFlag. To turn it on for your own enum:
    /// @code
    /// template <> inline constexpr bool nftpp::is_flags<MyEnum> = true;
    /// @endcode
    /// The `inline` matters: a full specialization is a plain variable, not a template, so
    /// without it every .cpp file that includes the header defines it again.
    template <class E>
    inline constexpr bool is_flags = false;

    /// An enum marked with is_flags.
    template <class E>
    concept flag_enum = std::is_enum_v<E> && is_flags<E>;

    /// Both sets of bits: `CtState::Established | CtState::Related`.
    ///
    /// Only for enums marked with is_flags, so `L4Proto::TCP | L4Proto::UDP` doesn't compile.
    template <flag_enum E>
    constexpr E operator|(E a, E b) noexcept
    {
        using U = std::underlying_type_t<E>;
        return static_cast<E>(static_cast<U>(a) | static_cast<U>(b));
    }

    /// Adds the bits of `b` to `a`.
    template <flag_enum E>
    constexpr E &operator|=(E &a, E b) noexcept
    {
        return a = a | b;
    }
}
