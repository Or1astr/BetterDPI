#pragma once
#include "io.hpp"

namespace bdpi {
class Collector;
// A synchronous request to the sole statistics writer. No job survives
// the caller, a daemon restart, or a router reboot.
class ResetListener {
    Fd socket_;
    std::string file_;
public:
    explicit ResetListener(const Paths&);
    ~ResetListener();
    bool serve(Collector&);
};
void clear_history(const Paths&);
}
