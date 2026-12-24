#pragma once

#include "classify.hpp"
#include "db.hpp"

#include <map>
#include <set>

namespace bdpi::reporting {

using Tables = std::set<std::string>;
using Names = std::map<std::string, std::string>;
struct Filters {
    int64_t now = 0, start = 0, hours = 0;
    int app_page = 1, device_page = 1;
    std::string device, search, identification, application, sort;
    bool ascending = false, minutes = false;
    std::set<std::string> expanded;

    bool filtered() const { return !identification.empty() || !search.empty() || !application.empty(); }
    int64_t end() const { return now / 3600 * 3600; }
};

inline constexpr const char* Levels[] = {"application", "domain", "protocol", "unknown"};
struct Counts {
    int64_t upload = 0, download = 0, flows = 0;

    void add(const Counts& other);
    uint64_t metric(const std::string& sort = {}) const;
    Json json() const;
    bool any() const { return upload || download || flows; }
    bool operator==(const Counts& other) const;
};

std::string lower_ascii(std::string_view text);
void traffic(Database& db, const Tables& tables, const Filters& q, Classifier& classifier,
             const Names& names, const std::string& cache_path, Json& response);

} // namespace bdpi::reporting
