// Test-only process. No router control or update calls.
#include "classify.hpp"
#include "report.hpp"

#include <iostream>
#include <set>

namespace bdpi {
Json control_status(const Paths&, const Json& enabled) { return {{"enabled",enabled}}; }
Json update_status(const Paths&) { return Json::object(); }

static Json classify_cases(const Paths& p, const Json& rows) {
    Classifier c(p("/usr/share/netify-stats/community-rules.json"));
    Json results = Json::array(), descriptions = Json::object();
    std::set<std::string> ids;
    for (const auto& row : rows) {
        auto native = row.at(0).get<std::string>(), host = row.at(1).get<std::string>();
        auto proto = row.at(2).get<std::string>();
        auto id = c.classify(native,host,proto);
        ids.insert(id);
        results.push_back(Json::array({id, native_rank(native), protocol_rank(proto), normalized_domain(host)}));
    }
    for (const auto& id : ids) descriptions[id] = c.describe(id);
    return {{"rows",std::move(results)}, {"apps",std::move(descriptions)}, {"error",c.error}};
}
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    bdpi::Paths p{argv[1]};
    std::string line;
    while (std::getline(std::cin,line)) {
        try {
            auto request = bdpi::Json::parse(line);
            if (request.is_array())
                std::cout << bdpi::classify_cases(p, request).dump() << std::endl;
#ifndef REPORT_CLASSIFY_ONLY
            else std::cout << bdpi::summary(p, request).dump() << std::endl;
#endif
        } catch (const std::exception& e) {
            std::cout << bdpi::Json{{"error", e.what()}}.dump() << std::endl;
        }
    }
}
