#include "stream.hpp"
#include <charconv>
#include <climits>
#include <unordered_map>

namespace bdpi {
namespace {
enum class Field { Skip, Type, Interface, Internal, Flow, Digest, Text, Proto, Port, Counter, Flag };

Field flow_field(std::string_view key) {
    using F=Field;
    static const std::unordered_map<std::string_view,F> fields={
        {"digest",F::Digest}, {"first_seen_at",F::Counter}, {"last_seen_at",F::Counter},
        {"local_mac",F::Text}, {"other_mac",F::Text}, {"local_ip",F::Text}, {"other_ip",F::Text},
        {"local_port",F::Port}, {"other_port",F::Port}, {"ip_protocol",F::Proto},
        {"other_type",F::Text}, {"local_type",F::Text}, {"detected_application_name",F::Text},
        {"detected_protocol_name",F::Text}, {"host_server_name",F::Text}, {"dns_host_name",F::Text},
        {"local_bytes",F::Counter}, {"other_bytes",F::Counter}, {"total_bytes",F::Counter},
        {"local_packets",F::Counter}, {"other_packets",F::Counter}, {"proxy",F::Flag},
        {"shared_transport",F::Flag}, {"attribution",F::Text}
    };
    auto it=fields.find(key);
    return it==fields.end()?F::Skip:it->second;
}
bool decimal(std::string_view s) {
    if (s.empty()) return true;
    if (s.size()>19 || s.front()<'0' || s.front()>'9') return false;
    int64_t v=0;
    auto r=std::from_chars(s.data(),s.data()+s.size(),v);
    return r.ec==std::errc{} && r.ptr==s.data()+s.size();
}

class NetifyEvent final : public nlohmann::json_sax<Json> {
    Json::object_t root_,flow_;
    int depth_=0;
    Field field_=Field::Skip;
    std::string key_;
    bool root_object_=false, flow_object_=false, in_flow_=false, invalid_=false, typed_=false;

    bool begin(bool object) {
        if (!depth_) root_object_=object;
        if (field_!=Field::Skip) {
            if (field_==Field::Flow && object && !flow_object_) {
                flow_object_=in_flow_=true;
            } else invalid_=true;
        }
        field_=Field::Skip;
        return ++depth_<=64;
    }
    bool end() {
        if (--depth_==1) in_flow_=false;
        return true;
    }
    template<class T> bool keep(T&& value) {
        auto& record=in_flow_?flow_:root_;
        if (!record.emplace(std::move(key_),std::forward<T>(value)).second) invalid_=true;
        field_=Field::Skip;
        return true;
    }
    bool reject() { invalid_=true; field_=Field::Skip; return true; }
    template<class T> bool number(T v) {
        if (field_==Field::Skip) return true;
        const auto n=uint64_t(v);
        if ((field_==Field::Counter && n<=INT64_MAX) ||
            (field_==Field::Port && n<=65535) || (field_==Field::Proto && n<=255))
            return keep(v);
        return reject();
    }
public:
    bool key(string_t& name) override {
        if (depth_==1 && root_object_) {
            if (name=="type") {
                if (typed_) return false;
                typed_=true;
                field_=Field::Type;
            }
            else if (name=="interface") field_=Field::Interface;
            else if (name=="internal") field_=Field::Internal;
            else if (name=="flow") field_=Field::Flow;
            else field_=Field::Skip;
        } else if (depth_==2 && in_flow_) field_=flow_field(name);
        else field_=Field::Skip;
        if (field_!=Field::Skip) key_=std::move(name);
        return true;
    }
    bool start_object(std::size_t) override { return begin(true); }
    bool start_array(std::size_t) override { return begin(false); }
    bool end_object() override { return end(); }
    bool end_array() override { return end(); }
    bool null() override { return field_==Field::Skip || keep(nullptr); }
    bool boolean(bool b) override {
        if (field_==Field::Skip) return true;
        return (field_==Field::Internal || field_==Field::Flag) ? keep(b) : reject();
    }
    bool number_integer(number_integer_t v) override { return number(v); }
    bool number_unsigned(number_unsigned_t v) override { return number(v); }
    bool number_float(number_float_t,const string_t&) override { return field_==Field::Skip || reject(); }
    bool string(string_t& value) override {
        if (field_==Field::Skip) return true;
        bool valid=field_==Field::Text ? value.size()<=512 :
                   field_==Field::Digest ? !value.empty() && value.size()<=128 :
                   field_==Field::Interface ? !value.empty() && value.size()<=64 :
                   field_==Field::Type ? value.size()<=64 :
                   field_==Field::Counter && decimal(value);
        if (!valid || value.find('\0')!=std::string::npos) return reject();
        return keep(std::move(value));
    }
    bool binary(binary_t&) override { return false; }
    bool parse_error(size_t,const std::string&,const nlohmann::detail::exception&) override { return false; }
    Json finish() {
        auto type=root_.find("type");
        if (type==root_.end() || !type->second.is_string()) return nullptr;
        const auto& kind=type->second.get_ref<const std::string&>();
        if (kind!="flow" && kind!="flow_stats" && kind!="flow_purge") return nullptr;
        if (invalid_ || !flow_object_ || !root_["interface"].is_string() ||
            !root_["internal"].is_boolean() || !flow_["digest"].is_string())
            throw std::invalid_argument("Invalid Netify flow");
        root_.emplace("flow",std::move(flow_));
        return std::move(root_);
    }
};
} // namespace

bool netify_field(std::string_view key) { return flow_field(key)!=Field::Skip; }

Json decode_netify_line(std::string_view line) {
    NetifyEvent reader;
    if (line.size()>8u*1024*1024 || line.find('\0')!=std::string_view::npos ||
        !Json::sax_parse(line.begin(),line.end(),&reader))
        throw std::invalid_argument("Invalid Netify JSON line");
    return reader.finish();
}
} // namespace bdpi
