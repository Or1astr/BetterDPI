#pragma once

#include "storage.hpp"

namespace bdpi::meter {

struct KernelInputs;
struct Redirect {
    Tuple connection;
    bool translated = false, client_first = true;
};
struct Alias { Tuple original; bool snat = false; };
struct Owner { std::string process, mac; };

// Flow ownership is independent from classification. Never infer a proxy or
// a device from its port or WAN address alone.
class Proxy {
public:
    explicit Proxy(const Paths&);
    Proxy(const Paths&, const KernelInputs&);
    ~Proxy();
    void open_events();
    int event_fd() const;
    void drain(double now);
    void close_events();
    void refresh(double now);
    void request_wan(bool tcp);
    void request_owner();
    void client(const std::string& ip, const std::string& mac, double now);
    void track_tunnel(const std::string& client);
    bool candidate(const Json& flow,const std::set<std::string>& router_macs) const;
    bool listening(int port) const;
    std::optional<Redirect> lookup(const Tuple& tuple,double now);
    std::optional<Alias> tunnel_alias(const Tuple& tuple,double now);
    std::string local_service(const Tuple& tuple,double now);
    Owner egress(const Tuple& tuple,double now);
    bool router_origin(const Tuple& tuple,double now);
    void report(Json& status) const;

    void observe(const Tuple& original,const Tuple& reply,bool closed,bool created,double now);
    void events(std::string_view payload,double now);
    void sockets(const std::string& snapshot,double now,bool owners=true);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace bdpi::meter
