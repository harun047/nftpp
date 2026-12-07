// L4Proto isn't a bit set: | is not defined for it.
#include <nftpp/nftpp.hpp>
using namespace nftpp;
auto x = L4Proto::TCP | L4Proto::UDP;
