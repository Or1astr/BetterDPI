#pragma once
#include "common.hpp"

namespace bdpi {

// Only an explicit LuCI action can enqueue an update. A status poll never
// launches a process, opens a network connection or queries a package manager.
Json start_update(const Paths& paths, bool install, const std::string& requested_version = {});
bool installation_active(const Paths& paths);
int update_worker(int argc, char** argv, const Paths& paths = {});

} // namespace bdpi
