#pragma once

#include "common.hpp"

namespace bdpi {

// Keep all scalar fields used by the collector and protection, and discard
// unrelated payloads before an event is shared with either worker. A valid
// non-flow record returns null. Malformed or ambiguous flows throw.
Json decode_netify_line(std::string_view line);
bool netify_field(std::string_view key);

} // namespace bdpi
