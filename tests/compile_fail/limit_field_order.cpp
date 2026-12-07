// Designated initializers must follow the declaration order: rate, per, type, burst.
#include <nftpp/nftpp.hpp>
using namespace nftpp;
Limit l{.per = Per::Minute, .rate = 10};
