#pragma once
#include "common.hpp"
#include <cerrno>
#include <system_error>
#include <utility>
#include <unistd.h>

namespace bdpi {
[[noreturn]] inline void io_error(const std::string& what, int code=errno) {
    throw std::system_error(code, std::generic_category(), what);
}
class Fd {
    int value_ = -1;
public:
    Fd() = default;
    explicit Fd(int fd) : value_(fd) {}
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    Fd(Fd&& other) noexcept : value_(other.release()) {}
    Fd& operator=(Fd&& other) noexcept {reset(other.release()); return *this;}
    ~Fd() {reset();}
    int get() const {return value_;}
    explicit operator bool() const {return value_>=0;}
    int release() {return std::exchange(value_,-1);}
    void reset(int fd=-1) {if (value_>=0) ::close(value_);value_=fd;}
};
void nonblocking(int);
void write_all(int fd, std::string_view bytes);
void check_runtime_file(int fd, bool single_link=true);
Fd open_private(const std::string& name, int flags);
Fd history_lock(const Paths&, bool exclusive);
bool valid_interface(std::string_view name, size_t limit=64);
std::vector<std::string> router_macs(const Paths&);
Json settings_snapshot(const Json& values);
Json parse_json(std::string_view raw);
std::string json_text(const Json& obj);
} // namespace bdpi
