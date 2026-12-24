#pragma once

#include "common.hpp"

#include <functional>
#include <map>
#include <memory>

namespace bdpi {

// Kernel neighbour cache only. Missing, ambiguous or stale-interface evidence
// returns an empty string. This lookup never initiates neighbour discovery.
std::string neighbour_mac(const std::string& interface, const std::string& client);

namespace meter {

class Sql;
struct Tuple;
using Links = std::map<std::string,std::pair<std::string,unsigned>>;

// The fixture driver supplies these read-only observations in process.
// The daemon never exposes a setter or reads overrides from configuration.
struct KernelInputs {
    std::function<Links()> links;
    std::function<int(const std::string&, const Tuple&)> route;
    std::function<std::string(bool)> sockets;
};

class Interfaces {
public:
    Interfaces(const Paths& paths, Sql& sql, const KernelInputs& inputs);
    ~Interfaces();
    void reconnect(double now);
    void sample(int64_t wall, double now, const Json& settings);
    bool available(const std::string& interface) const;
    std::string tunnel(const std::string& interface, const Tuple& tuple, double now);
    bool local(const std::string& interface, const Tuple& tuple, double now) const;
    std::string routed_mac(const std::string& interface, const Tuple& tuple, bool snat,
                           const std::string& observed, double now);
    void report(Json& status) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

bool local_source(const std::string& address);

} // namespace meter
} // namespace bdpi

namespace bdpi::meter {
// Read native-endian, 4-byte aligned rtnetlink/nfnetlink attributes without
// casting unaligned buffers. The views never outlive the received datagram.
struct NetMessage {
    uint16_t kind, flags;
    uint32_t sequence;
    std::string_view body;
};
using NetAttributes = std::vector<std::pair<unsigned, std::string_view>>;
NetMessage next_message(std::string_view& bytes);
NetAttributes attributes(std::string_view data);
std::string_view attribute(const NetAttributes& attrs, unsigned id);
bool usable_address(const std::string& ip);
std::string numeric_address(const std::string& ip);
} // namespace bdpi::meter
