#pragma once

#include "storage.hpp"

namespace bdpi::meter {
class Proxy;

// Independent WAN evidence. These records are never added to LAN totals.
class Wan {
public:
    Wan(Sql&,Proxy&);
    ~Wan();
    void reconnect();
    void metadata(const Key&,const Json& flow);
    void consume(const Key&,Delta,double now);
    bool missing() const;
    void wanted(std::vector<std::string>& digests) const;
    void recover(const std::string& iface,const Json& flow,I wall);
    void recovered();
    void committed();
    void rollback();
    Json status() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace bdpi::meter
