// Must compile: the correct versions of the mistakes in this folder. If this fails, the
// other compile_fail tests prove nothing.
#include <nftpp/nftpp.hpp>
using namespace nftpp;

void control()
{
    auto state = CtState::Established | CtState::Related;
    Table t("t", Family::Inet);
    t.chain("c").rule().match_ct_state(state).match_ct_status(CtStatus::DNAT);
    Limit l{.rate = 10, .per = Per::Minute};
    (void)l;
    Table moved = std::move(t);
}
