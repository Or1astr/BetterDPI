#pragma once
#include <nlohmann/json.hpp>
#include <cstdint>
#include <string>
#include <string_view>
#include <stdexcept>
#include <vector>

namespace bdpi {
using Json = nlohmann::json;
inline constexpr char VERSION[] = "0.6.2";
struct Paths {
    std::string root;
    std::string operator()(const std::string& absolute) const {
        if (absolute.empty() || absolute[0] != '/') throw std::invalid_argument("Expected absolute path");
        return root + absolute;
    }
};
inline std::string str(const Json& j, const std::string& key, std::string fallback = {}) {
    auto it=j.find(key);
    return it!=j.end() && it->is_string() ? it->get<std::string>() : std::move(fallback);
}
inline int64_t num(const Json& j, const std::string& key, int64_t fallback = 0) {
    auto it=j.find(key);
    if (it==j.end() || !it->is_number_integer() ||
        (it->is_number_unsigned() && it->get<uint64_t>()>INT64_MAX)) return fallback;
    return it->get<int64_t>();
}
inline bool flag(const Json& j, const std::string& key, bool fallback = false) {
    auto it=j.find(key);
    return it!=j.end() && it->is_boolean() ? it->get<bool>() : fallback;
}
double monotonic();
double wall_time();
std::string read_file(const std::string& path, size_t limit=1024*1024);
Json read_json(const std::string& path, size_t limit=1024*1024);
Json optional_json(const std::string& path, size_t limit=1024*1024);
void atomic_write(const std::string& path, const std::string& data, int mode=0600);
void private_directory(const std::string& path, bool prepare=true);
void secure_database(const std::string& path, bool create);
std::string run(const std::vector<std::string>& argv,int timeout_ms=2500,size_t max_bytes=262144,const std::string& input={});
std::string blake2b(std::string_view bytes, size_t length);
inline std::string blake2b8(std::string_view bytes) {return blake2b(bytes,8);}
std::string sha256(std::string_view bytes);
std::string random_hex(size_t bytes);
Json read_settings(const Paths&);
Json control_status(const Paths&, const Json& enabled);
Json update_status(const Paths&);
Json interface_choices(const Paths&);
} // namespace bdpi
