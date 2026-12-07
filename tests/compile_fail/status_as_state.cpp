// A conntrack status where a state is expected.
#include <nftpp/nftpp.hpp>
using namespace nftpp;
void f(Rule &r) { r.match_ct_state(CtStatus::DNAT); }
