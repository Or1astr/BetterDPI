#pragma once
#include "common.hpp"
#include <unordered_set>

namespace bdpi {
Json recover_export(const std::string& file,const std::unordered_set<std::string>& wanted);
} // namespace bdpi
