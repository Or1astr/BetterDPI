#pragma once

#include "common.hpp"

namespace bdpi {

// Each request owns one read transaction spanning all chart and table data.
Json summary(const Paths& paths, const Json& params);

} // namespace bdpi
