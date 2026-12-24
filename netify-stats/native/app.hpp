#pragma once
#include "common.hpp"

namespace bdpi {
int daemon_main();
int prerequisites(const Paths&);
int inline_control(const std::string& mode);
int rpc_main(bool anti,int argc,char** argv);
Json anti_settings(const Paths&);
Json anti_status(const Paths&);
Json service_toggle(const Paths&,bool);
Json rpc_call(const Paths&,bool anti,const std::string& method,Json params);
Json rpc_methods(bool anti);
} // namespace bdpi
