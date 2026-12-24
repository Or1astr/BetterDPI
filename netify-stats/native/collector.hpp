#pragma once

#include "common.hpp"

#include <memory>

namespace bdpi {

namespace meter { struct KernelInputs; }

// Sole writer of the v5 statistics database. The socket owner delivers each
// Netify message once, and shares a read-only export for metadata repair.
class Collector {
public:
    explicit Collector(const Paths& paths);
    Collector(const Paths& paths, const meter::KernelInputs& inputs);
    ~Collector();
    Collector(const Collector&) = delete;
    Collector& operator=(const Collector&) = delete;

    void connected(bool on, double now, double wall);
    void consume(const Json& message, double now, double wall);
    void tick(double now, double wall, bool force = false);
    void clear_history(double now, double wall);
    void gap(const std::string& reason, double now, double wall);
    Json status() const;

    int event_fd() const;
    void drain_events(double now);
    bool need_export(double now) const;
    std::vector<std::string> wanted_digests() const;
    void recover(const Json& snapshot, double now, double wall);
    void export_error(const std::string& reason);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace bdpi
