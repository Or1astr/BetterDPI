// Netify can export a large full snapshot. Stream through it once and retain
// only fields for missing identities. Both consumers validate the birth time
// independently and never book the export counters as additional traffic.
#include "export.hpp"
#include "stream.hpp"
#include "io.hpp"
#include <fcntl.h>
#include <istream>
#include <streambuf>
#include <sys/stat.h>

namespace bdpi {
namespace {
constexpr size_t MaxExport=16*1024*1024;
class Input : public std::streambuf {
    Fd fd;
    char buf[16384];
    size_t count=0;
public:
    explicit Input(const std::string& file) : fd(open(file.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)) {
        if(!fd) io_error(file);
        struct stat st{};
        if(fstat(fd.get(),&st) || !S_ISREG(st.st_mode) || st.st_size>off_t(MaxExport))
            throw std::runtime_error("Invalid export size or type");
    }
    int_type underflow() override {
        ssize_t n;
        do {n=read(fd.get(),buf,sizeof buf);} while(n<0 && errno==EINTR);
        if(n<0) io_error("Reading export");
        if(!n) return traits_type::eof();
        if((count+=n)>MaxExport) throw std::runtime_error("Export limit");
        setg(buf,buf,buf+n);
        return traits_type::to_int_type(*buf);
    }
};

struct Reader final : nlohmann::json_sax<Json> {
    const std::unordered_set<std::string>& wanted;
    std::string part,interface,key_name;
    int depth=0;
    bool flow=false,flows=false,interfaces=false;
    size_t kept=0;
    Json row,output={{"interfaces",Json::object()},{"flows",Json::object()}};
    explicit Reader(const std::unordered_set<std::string>& w):wanted(w) {}
    bool key(std::string& name) override {
        if(depth==1) part=name;
        if(depth==2) interface=name;
        if(depth==3 || depth==4) key_name=name;
        return true;
    }
    bool start_object(std::size_t) override {
        if(depth==1 && part=="interfaces") interfaces=true;
        if(depth==1 && part=="flows") flows=true;
        if(depth==3 && part=="flows") {flow=true;row=Json::object();}
        return ++depth<=64;
    }
    bool end_object() override {
        if(--depth==3 && flow) {
            flow=false;
            if(wanted.count(str(row,"digest")) && valid_interface(interface)) {
                if(++kept>8192) return false;
                output["flows"][interface].push_back(std::move(row));
            }
        }
        return true;
    }
    bool start_array(std::size_t) override {return ++depth<=64;}
    bool end_array() override {--depth;return true;}
    bool scalar(const Json& value) {
        if(depth==3 && part=="interfaces" && key_name=="role" && valid_interface(interface)) {
            if(output["interfaces"].size()>=512) return false;
            output["interfaces"][interface]={{"role",value}};
        }
        if(depth==4 && flow) {
            if(netify_field(key_name)) {
                if(value.is_string() && value.get_ref<const std::string&>().size()>512) return false;
                row[key_name]=value;
            }
        }
        return true;
    }
    bool null() override {return scalar(nullptr);}
    bool boolean(bool v) override {return scalar(v);}
    bool number_integer(number_integer_t v) override {return scalar(v);}
    bool number_unsigned(number_unsigned_t v) override {return scalar(v);}
    bool number_float(number_float_t v,const string_t&) override {return scalar(v);}
    bool string(string_t& v) override {return scalar(v);}
    bool binary(binary_t&) override {return false;}
    bool parse_error(size_t,const std::string&,const nlohmann::detail::exception&) override {return false;}
};
} // namespace
Json recover_export(const std::string& file,const std::unordered_set<std::string>& wanted) {
    Reader reader(wanted);
    Input buffer(file);
    std::istream in(&buffer);
    in.exceptions(std::ios::badbit);
    if(!Json::sax_parse(in,&reader) || !reader.interfaces || !reader.flows)
        throw std::runtime_error("Invalid Netify metadata export");
    return std::move(reader.output);
}
} // namespace bdpi
