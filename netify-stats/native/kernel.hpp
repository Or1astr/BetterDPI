#pragma once
#include "anti.hpp"
#include <string_view>

namespace bdpi {
enum class Direction { Other, Original, Reply };
Direction direction(const AntiFlow&, const AntiCT&);
bool canonical_ip(const std::string& ip);
bool unicast_mac(const std::string&);
bool decode_ct(std::string_view body, AntiCT& ct);
bool ct_lookup(const AntiFlow&, AntiCT& ct, double timeout=0.15);
bool ct_snapshot(std::vector<AntiCT>& out);
struct ForwardPath {
    std::vector<int> uplinks;
    bool supported = false;
    std::string error;
    bool direct() const {return supported && !uplinks.empty();}
    bool operator==(const ForwardPath& r) const {
        return supported==r.supported && uplinks==r.uplinks;
    }
};
using Resolve = std::function<int(const std::string&)>;
int physical_ifindex(const std::string&);
ForwardPath inspect_path(const Json& nft, const std::string& modules, const Resolve& resolve={});
bool owns_table(const Json& doc,const std::string& table,const std::string& label);
Json nft_read(std::initializer_list<const char*> args);
void nft_write(const std::string& script,bool check=false);
int direct_route(const AntiFlow& flow,const ForwardPath& path);
} // namespace bdpi
