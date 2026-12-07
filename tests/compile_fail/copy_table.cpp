// Tables own libnftnl objects: copying would free them twice.
#include <nftpp/nftpp.hpp>
using namespace nftpp;
void f(const Table &t) { Table copy = t; }
