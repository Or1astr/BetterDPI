#pragma once
#include "kernel.hpp"
#include <memory>
namespace bdpi {
// Owner runs on the protection worker. Only the bounded C verdict thread
// receives packets. A failed owner or a missing listener leaves traffic open.
class PacketPath {
    struct Impl;
    std::unique_ptr<Impl> p_;
public:
    PacketPath(const Paths&, const Json& cfg, bool enabled,
               std::function<const AntiFlow*(const std::string&)> find);
    ~PacketPath();
    void metadata(const AntiFlow&, double now);
    void activity(const std::string& token,double now);
    void forget(const std::string& token);
    void support(const Json&);
    void reset(const std::string& reason);
    void tick(double now, bool healthy, const ForwardPath&);
    double due() const;
    bool active() const;
    void stop();
};
std::string packet_rules(int lan,const std::vector<int>& wan,const Json& allow,bool replace);
} // namespace bdpi
