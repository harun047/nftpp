// SPDX-License-Identifier: GPL-2.0-or-later
//
// The public headers write the kernel's numbers out by hand, so user code never
// needs <linux/netfilter...> headers (some clash with glibc's). This file checks
// every one of them against the real headers: if the kernel ever disagrees, the
// build fails here instead of the firewall misbehaving.

#include <cstdint>
#include <netinet/in.h> // glibc net headers must precede the <linux/...> ones

#include "nftpp/types.hpp"

#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_nat.h>

#define NFTPP_SAME(e, k) static_assert(static_cast<uint32_t>(e) == (k), #e " != " #k)

using namespace nftpp;

// Family
NFTPP_SAME(Family::Inet, NFPROTO_INET);
NFTPP_SAME(Family::Ip, NFPROTO_IPV4);
NFTPP_SAME(Family::Arp, NFPROTO_ARP);
NFTPP_SAME(Family::Netdev, NFPROTO_NETDEV);
NFTPP_SAME(Family::Bridge, NFPROTO_BRIDGE);
NFTPP_SAME(Family::Ip6, NFPROTO_IPV6);

// Hook
NFTPP_SAME(Hook::Prerouting, NF_INET_PRE_ROUTING);
NFTPP_SAME(Hook::Input, NF_INET_LOCAL_IN);
NFTPP_SAME(Hook::Forward, NF_INET_FORWARD);
NFTPP_SAME(Hook::Output, NF_INET_LOCAL_OUT);
NFTPP_SAME(Hook::Postrouting, NF_INET_POST_ROUTING);
NFTPP_SAME(Hook::Ingress, NF_INET_INGRESS);

// Policy
NFTPP_SAME(Policy::Drop, NF_DROP);
NFTPP_SAME(Policy::Accept, NF_ACCEPT);

// CtState
NFTPP_SAME(CtState::Invalid, NF_CT_STATE_INVALID_BIT);
NFTPP_SAME(CtState::Established, NF_CT_STATE_BIT(IP_CT_ESTABLISHED));
NFTPP_SAME(CtState::Related, NF_CT_STATE_BIT(IP_CT_RELATED));
NFTPP_SAME(CtState::New, NF_CT_STATE_BIT(IP_CT_NEW));
NFTPP_SAME(CtState::Untracked, NF_CT_STATE_UNTRACKED_BIT);

// CtStatus
NFTPP_SAME(CtStatus::Expected, IPS_EXPECTED);
NFTPP_SAME(CtStatus::SeenReply, IPS_SEEN_REPLY);
NFTPP_SAME(CtStatus::Assured, IPS_ASSURED);
NFTPP_SAME(CtStatus::Confirmed, IPS_CONFIRMED);
NFTPP_SAME(CtStatus::SNAT, IPS_SRC_NAT);
NFTPP_SAME(CtStatus::DNAT, IPS_DST_NAT);

// NatFlag
NFTPP_SAME(NatFlag::Random, NF_NAT_RANGE_PROTO_RANDOM);
NFTPP_SAME(NatFlag::Persistent, NF_NAT_RANGE_PERSISTENT);
NFTPP_SAME(NatFlag::FullyRandom, NF_NAT_RANGE_PROTO_RANDOM_FULLY);
