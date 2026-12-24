#pragma once

#include "common.hpp"
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace bdpi {

int native_rank(std::string_view native);
int protocol_rank(std::string_view protocol);
std::string protocol_category(std::string_view protocol);
std::string normalized_domain(std::string_view name);
std::string stored_protocol(std::string_view protocol, std::string_view tunnel = {});
std::pair<std::string, std::string> protocol_path(std::string_view encoded);

// These IDs are the existing LuCI API and traffic_archive vocabulary.
std::string report_id(std::string_view app);
std::string_view identification_level(std::string_view app);

struct Match {
    std::string id, reason, section, matched, source, observed;
};

class Classifier {
    struct Impl;
    std::unique_ptr<Impl> impl;
public:
    std::string error, rules_digest, revision;
    Json sources = Json::array();

    explicit Classifier(const std::string& path, bool evidence = true);
    ~Classifier();
    Classifier(const Classifier&) = delete;
    Classifier& operator=(const Classifier&) = delete;
    std::string classify(std::string_view native, std::string_view host,
                         std::string_view protocol = {});

    // Only rows that pass the request's filters may contribute evidence.
    Match resolve(std::string_view native, std::string_view host, std::string_view protocol) const;
    void record(const Match& match);
    bool searchable_name_matches(const std::string& id, const std::string& folded_query) const;
    Json describe(const std::string& id) const;
    Json evidence_snapshot() const;
    bool restore_evidence(const Json& evidence);
};

} // namespace bdpi
