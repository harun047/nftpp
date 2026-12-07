// SPDX-License-Identifier: GPL-2.0-or-later

#include <stdexcept>
#include <optional>

#include "expr_builders.hpp"
#include "nftpp/types.hpp"
#include <linux/netfilter/nf_nat.h> // NF_NAT_RANGE_PROTO_SPECIFIED

namespace nftpp::detail
{

    Expr make_payload(uint32_t base, uint32_t offset, uint32_t len, uint32_t dreg)
    {
        nftnl_expr *e = nftnl_expr_alloc("payload");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(payload) failed!");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_PAYLOAD_BASE, base);
        nftnl_expr_set_u32(e, NFTNL_EXPR_PAYLOAD_OFFSET, offset);
        nftnl_expr_set_u32(e, NFTNL_EXPR_PAYLOAD_LEN, len);
        nftnl_expr_set_u32(e, NFTNL_EXPR_PAYLOAD_DREG, dreg);

        return expr;
    }

    Expr make_cmp(uint32_t sreg, uint32_t op, const void *data, uint32_t len)
    {
        nftnl_expr *e = nftnl_expr_alloc("cmp");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(cmp) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_CMP_SREG, sreg);
        nftnl_expr_set_u32(e, NFTNL_EXPR_CMP_OP, op);
        if (nftnl_expr_set_data(e, NFTNL_EXPR_CMP_DATA, data, len) < 0)
            throw std::runtime_error("nftnl_expr_set(cmp data) failed");

        return expr;
    }

    Expr make_bitwise(uint32_t sreg, uint32_t dreg, const void *mask, const void *xor_val, uint32_t len)
    {
        nftnl_expr *e = nftnl_expr_alloc("bitwise");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(bitwise) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_BITWISE_SREG, sreg);
        nftnl_expr_set_u32(e, NFTNL_EXPR_BITWISE_DREG, dreg);
        nftnl_expr_set_u32(e, NFTNL_EXPR_BITWISE_LEN, len);
        if (nftnl_expr_set(e, NFTNL_EXPR_BITWISE_MASK, mask, len) < 0)
            throw std::runtime_error("nftnl_expr_set(bitwise mask) failed");
        if (nftnl_expr_set(e, NFTNL_EXPR_BITWISE_XOR, xor_val, len) < 0)
            throw std::runtime_error("nftnl_expr_set(bitwise xor) failed");

        return expr;
    }

    Expr make_immediate_data(uint32_t dreg, const void *data, uint32_t len)
    {
        nftnl_expr *e = nftnl_expr_alloc("immediate");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(immediate) [data] failed!");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_IMM_DREG, dreg);
        if (nftnl_expr_set_data(e, NFTNL_EXPR_IMM_DATA, data, len) < 0)
            throw std::runtime_error("nftnl_expr_set(immediate data) failed");

        return expr;
    }

    Expr make_immediate_verdict(uint32_t verdict)
    {
        nftnl_expr *e = nftnl_expr_alloc("immediate");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(immediate) [verdict] failed!");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_IMM_DREG, NFT_REG_VERDICT);
        nftnl_expr_set_u32(e, NFTNL_EXPR_IMM_VERDICT, verdict);

        return expr;
    }

    Expr make_meta_load(uint32_t key, uint32_t dreg)
    {
        nftnl_expr *e = nftnl_expr_alloc("meta");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(meta) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_META_KEY, key);
        nftnl_expr_set_u32(e, NFTNL_EXPR_META_DREG, dreg);

        return expr;
    }

    Expr make_meta_set(uint32_t key, uint32_t sreg)
    {
        nftnl_expr *e = nftnl_expr_alloc("meta");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(meta) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_META_KEY, key);
        nftnl_expr_set_u32(e, NFTNL_EXPR_META_SREG, sreg);

        return expr;
    }

    Expr make_ct_load(uint32_t key, uint32_t dreg, std::optional<CtDirection> direction)
    {

        if (key == NFT_CT_SRC || key == NFT_CT_DST)
            throw std::invalid_argument(
                "NFT_CT_SRC/DST have family-dependent length; "
                "use NFT_CT_SRC_IP/DST_IP (IPv4) or NFT_CT_SRC_IP6/DST_IP6 (IPv6)");

        switch (ct_direction_rule(key))
        {
        case CtDirectionRule::Required:
            if (!direction)
            {
                throw std::runtime_error("ct key requires a direction (Original/Reply)");
            }
            break;
        case CtDirectionRule::Forbidden:
            if (direction)
                throw std::runtime_error("ct key does not require a direction");
            break;

        case CtDirectionRule::Optional:
            break;
        }

        nftnl_expr *e = nftnl_expr_alloc("ct");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(ct) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_CT_KEY, key);
        nftnl_expr_set_u32(e, NFTNL_EXPR_CT_DREG, dreg);
        if (direction)
            nftnl_expr_set_u8(e, NFTNL_EXPR_CT_DIR, static_cast<uint8_t>(*direction));

        return expr;
    }

    Expr make_ct_set(uint32_t key, uint32_t sreg,
                     std::optional<CtDirection> dir)
    {
        if (ct_set_direction_rule(key) == CtDirectionRule::Forbidden && dir)
            throw std::invalid_argument("ct key does not take a direction");

        nftnl_expr *e = nftnl_expr_alloc("ct");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(ct) failed");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_CT_KEY, key);
        nftnl_expr_set_u32(e, NFTNL_EXPR_CT_SREG, sreg);
        if (dir)
            nftnl_expr_set_u8(e, NFTNL_EXPR_CT_DIR, static_cast<uint8_t>(*dir));

        return expr;
    }

    Expr make_nat(const NatParams &params)
    {
        const auto &[type, family, addr, port, flags] = params;

        if (!addr && !port)
            throw std::invalid_argument("make_nat: need an address and/or a port to translate");

        nftnl_expr *e = nftnl_expr_alloc("nat");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(nat) failed!");
        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_TYPE, type);
        nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_FAMILY, family);

        if (addr)
        {
            const auto &[min, max] = *addr;
            nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_REG_ADDR_MIN, min);
            if (max)
                nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_REG_ADDR_MAX, *max);
        }

        if (port)
        {
            const auto &[min, max] = *port;
            nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_REG_PROTO_MIN, min);
            if (max)
                nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_REG_PROTO_MAX, *max);
        }

        // "use the ports in the registers": nft always sets it along with a port
        // register, so do the same rather than rely on the kernel adding it
        uint32_t all_flags = flags.value_or(0);
        if (port)
            all_flags |= NF_NAT_RANGE_PROTO_SPECIFIED;
        if (all_flags)
            nftnl_expr_set_u32(e, NFTNL_EXPR_NAT_FLAGS, all_flags);

        return expr;
    }

    Expr make_masq(uint32_t flags, std::optional<RegRange> port)
    {
        nftnl_expr *e = nftnl_expr_alloc("masq");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(masq) failed");
        Expr expr(e);

        if (port)
            flags |= NF_NAT_RANGE_PROTO_SPECIFIED; // as nft, see make_nat
        if (flags)
            nftnl_expr_set_u32(e, NFTNL_EXPR_MASQ_FLAGS, flags);

        if (port)
        {
            const auto &[min, max] = *port;
            nftnl_expr_set_u32(e, NFTNL_EXPR_MASQ_REG_PROTO_MIN, min);
            if (max)
                nftnl_expr_set_u32(e, NFTNL_EXPR_MASQ_REG_PROTO_MAX, *max);
        }

        return expr;
    }

    Expr make_limit(const Limit &limit, bool over)
    {
        if (limit.rate == 0)
            throw std::invalid_argument("limit: rate must be at least 1");

        // nft's default burst: 5 packets, or none for bytes
        const uint32_t burst = limit.burst.value_or(limit.type == LimitType::Packets ? 5 : 0);

        nftnl_expr *e = nftnl_expr_alloc("limit");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(limit) failed");

        Expr expr(e);

        // rate and unit are 64-bit in the kernel (NLA_U64)
        nftnl_expr_set_u64(e, NFTNL_EXPR_LIMIT_RATE, limit.rate);
        nftnl_expr_set_u64(e, NFTNL_EXPR_LIMIT_UNIT, static_cast<uint64_t>(limit.per));
        nftnl_expr_set_u32(e, NFTNL_EXPR_LIMIT_TYPE, static_cast<uint32_t>(limit.type));
        nftnl_expr_set_u32(e, NFTNL_EXPR_LIMIT_BURST, burst);
        nftnl_expr_set_u32(e, NFTNL_EXPR_LIMIT_FLAGS, over ? NFT_LIMIT_F_INV : 0);

        return expr;
    }

    Expr make_reject(uint32_t type, uint8_t code)
    {
        nftnl_expr *e = nftnl_expr_alloc("reject");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(reject) failed");

        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_REJECT_TYPE, type);
        nftnl_expr_set_u8(e, NFTNL_EXPR_REJECT_CODE, code); // a 1-byte field: set_u32 left it unset

        return expr;
    }

    Expr make_range(uint32_t sreg, uint32_t op, const void *lo, uint32_t lo_sz, const void *hi, uint32_t hi_sz)
    {
        nftnl_expr *e = nftnl_expr_alloc("range");
        if (!e)
            throw std::runtime_error("nftnl_expr_alloc(range) failed");

        Expr expr(e);

        nftnl_expr_set_u32(e, NFTNL_EXPR_RANGE_SREG, sreg);
        nftnl_expr_set_u32(e, NFTNL_EXPR_RANGE_OP, op);
        nftnl_expr_set_data(e, NFTNL_EXPR_RANGE_FROM_DATA, lo, lo_sz);
        nftnl_expr_set_data(e, NFTNL_EXPR_RANGE_TO_DATA, hi, hi_sz);

        return expr;
    }
}