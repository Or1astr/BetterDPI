#include "classify.hpp"

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <map>
#include <set>
#include <unordered_map>

namespace bdpi {
namespace {
using std::string;
using View = std::string_view;
constexpr size_t EvidenceLimit = 5;
constexpr View Tunnel = "\x1ftunnel/";
constexpr View Spaces = " \t\n\r\v\f";

View trim(View text) {
    const auto begin = text.find_first_not_of(Spaces);
    return begin == View::npos ? View{} : text.substr(begin, text.find_last_not_of(Spaces) + 1 - begin);
}

string folded(View value) {
    string text(value);
    for (char& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}

bool starts(View text, View prefix) { return text.substr(0, prefix.size()) == prefix; }
bool ends_domain(View host, View suffix) {
    return host == suffix || (host.size() > suffix.size() && host[host.size()-1-suffix.size()] == '.' &&
                              host.substr(host.size()-suffix.size()) == suffix);
}

using Labels = std::map<View, View, std::less<>>;
struct Protocol { View name, label, aliases; };

// Each alias is a complete observed Netify protocol, never a port heuristic.
constexpr Protocol Protocols[] = {
    {"tls", "TLS / encrypted traffic", "tls|ssl|ssl/tls|tls/ssl|https|tlsv1|tlsv1.0|tlsv1.1|tlsv1.2|tlsv1.3|tls 1.0|tls 1.1|tls 1.2|tls 1.3"},
    {"quic", "QUIC", "quic|gquic|ietf quic|http/3|http3"},
    {"dns", "DNS", "dns|mdns|dnscrypt|doh|dot|doq|dns-over-https|dns over https|dns-over-tls|dns over tls|dns-over-quic|dns over quic"},
    {"http", "HTTP / web", "http|http/s|http/1.0|http/1.1|http/2|http2"},
    {"stun", "STUN / NAT traversal", "stun"},
    {"bittorrent", "BitTorrent / P2P", "bittorrent|bittorrent dht|bittorrent_dht"},
    {"ssh", "SSH / remote access", "ssh"},
    {"rtp", "RTP / RTCP", "rtp|rtcp|srtp|srtcp|rtp/rtcp|rtp/avp"},
    {"stream", "RTSP / RTMP", "rtsp|rtmp|rtmps"},
    {"icmp", "ICMP / ICMPv6", "icmp|icmpv6|icmp6"},
    {"mqtt", "MQTT", "mqtt|mqtt/s|mqtts"},
    {"sip", "SIP", "sip|sips|sip/tls"},
    {"dtls", "DTLS", "dtls|dtlsv1.2|dtlsv1.3"},
    {"proxy", "HTTP proxy / SOCKS", "http/proxy|http_proxy|http proxy|http_connect|http connect|socks|socks4|socks5"},
    {"applepush", "Apple Push", "apple/push|apple push|apns"},
    {"qq", "QQ protocol", "qq"},
    {"xiaomi", "Xiaomi protocol", "xiaomi"},
    {"skype", "Skype / Teams", "skype/teams"},
    {"remote", "RDP / VNC", "rdp|vnc"},
    {"xmpp", "XMPP", "xmpp|xmpp/s"},
    {"dhcp", "DHCP", "dhcp|dhcpv6|dhcp6"},
    {"ntp", "NTP", "ntp"},
    {"coap", "CoAP", "coap|coaps"},
    {"webrtc", "WebRTC", "webrtc|dtls/srtp"},
    {"vpn", "VPN protocol", "openvpn|wireguard|tailscale|zerotier|ipsec|ipsec ike|ipsec esp|ipsec ah|ike|ikev1|ikev2|esp|pptp|l2tp|sstp"},
    {"tcp", "TCP", "tcp"},
    {"udp", "UDP", "udp"},
};

const Labels Providers = {
    {"aws", "AWS"}, {"akamai", "Akamai"}, {"azure", "Azure"},
    {"cloudflare", "Cloudflare"}, {"fastly", "Fastly"}, {"qcloud", "Tencent Cloud"},
    {"aliyun", "Alibaba Cloud"}, {"huaweicloud", "Huawei Cloud"}, {"volcengine", "Volcengine"},
    {"cdn77", "CDN77"}, {"cloudinary", "Cloudinary"}, {"baishancloud", "BaishanCloud"},
    {"ucloud", "UCloud"}, {"qingcloud", "QingCloud"}, {"jsdelivr", "jsDelivr"},
    {"baidu", "Baidu Cloud"}, {"chinamobile", "China Mobile"}, {"google", "Google infrastructure"},
};

const Labels Translations = {
    {"douyin", "Douyin"}, {"wechat", "WeChat"}, {"tencent", "Tencent"},
    {"bilibili", "Bilibili"}, {"huawei", "Huawei"}, {"xiaomi", "Xiaomi"},
    {"jd", "JD.com"}, {"taobao", "Taobao"},
};

struct Vocabulary {
    std::unordered_map<View, View> protocols, labels;
    std::unordered_map<string, string> aliases;
    Vocabulary() {
        for (const auto& p : Protocols) {
            labels.emplace(p.name, p.label);
            View names = p.aliases;
            while (!names.empty()) {
                const auto split = names.find('|');
                protocols.emplace(names.substr(0, split), p.name);
                if (split == View::npos) break;
                names.remove_prefix(split + 1);
            }
        }
        aliases = {{"community:alibabacloud", "infrastructure:aliyun"},
                   {"community:cloudflare-cn", "infrastructure:cloudflare"},
                   {"netify.amazon-cloudfront", "infrastructure:aws"},
                   {"netify.amazon-aws", "infrastructure:aws"},
                   {"netify.tencent-cloud", "infrastructure:qcloud"},
                   {"netify.alibaba-cloud", "infrastructure:aliyun"},
                   {"netify.apple-icloud", "community:icloud"}, {"netify.apple-itunes", "community:itunes"},
                   {"netify.ntp", "protocol:ntp"}, {"netify.reverse-dns", "protocol:dns"}};
        for (const auto& [tag,label] : Providers) {
            // These providers have selected shared suffixes, not global aliases.
            if (tag == "chinamobile" || tag == "google" || tag == "baidu") continue;
            for (const char* prefix : {"netify.", "community:"})
                aliases[prefix + string(tag)] = "infrastructure:" + string(tag);
        }
        for (const char* tag : {"tencent","bytedance","apple","huawei","xiaomi","alibaba","baidu","microsoft",
                                "google","honor"})
            for (const char* prefix : {"netify.", "community:"})
                aliases[string(prefix) + tag] = string("organization:") + tag;
    }
};

const Vocabulary& vocabulary() {
    static const Vocabulary data;
    return data;
}
bool unknown(View foldedText) {
    return foldedText.empty() || foldedText == "unknown" || foldedText == "unclassified";
}

bool valid_domain(View name) {
    if (name.size() > 253 || name.find('.') == View::npos) return false;
    for (;;) {
        auto dot = name.find('.');
        View label = name.substr(0,dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        if (label.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") != View::npos) return false;
        if (dot == View::npos) return label.find_first_not_of("0123456789") != View::npos;
        name.remove_prefix(dot + 1);
    }
}

string host_problem(View input) {
    string name = folded(trim(input));
    if (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty() || name == "unknown") return "missing_host";
    unsigned char raw[16];
    if (name.size() < INET6_ADDRSTRLEN && name.find('\0') == string::npos &&
        inet_pton(name.find(':') == string::npos ? AF_INET : AF_INET6, name.c_str(), raw) == 1)
        return "ip_literal";
    return "invalid_host";
}

bool shared(View tag, View matched) {
    return (tag == "baidu" && ends_domain(matched, "bcebos.com")) ||
           (tag == "chinamobile" && (ends_domain(matched,"cmecloud.cn") || ends_domain(matched,"3gppnetwork.org"))) ||
           (tag == "google" && (ends_domain(matched,"appspot.com") || ends_domain(matched,"googleapis.com")));
}

using Key = std::array<string,5>;
struct Evidence {
    std::set<string> sources;
    std::set<Key> samples;
    bool truncated = false;

    void add(Key key) {
        if (samples.find(key) != samples.end()) return;
        if (samples.emplace(std::move(key)).second && samples.size() > EvidenceLimit) {
            truncated = true;
            samples.erase(std::prev(samples.end()));
        }
    }
};

// 24k rules are almost entirely single-target. Keep a sorted flat index and
// store a candidate vector only for the handful of ambiguous domains.
struct Rules {
    std::vector<std::pair<string,string>> entries;
    std::map<string, Json, std::less<>> ambiguous;
    void add(string host, Json& tags) {
        if (!tags.is_array() || tags.empty() ||
            std::any_of(tags.begin(), tags.end(), [](const Json& tag) {
                return !tag.is_string() || tag.get_ref<const string&>().empty();
            })) throw std::runtime_error("invalid rule candidates");
        string tag;
        if (tags.size() == 1) tag = std::move(tags[0].get_ref<string&>());
        else ambiguous.emplace(host, std::move(tags));
        entries.emplace_back(std::move(host), std::move(tag));
    }
    void sort() {
        std::sort(entries.begin(), entries.end());
        if (std::adjacent_find(entries.begin(), entries.end(), [](const auto& a,const auto& b) {
            return a.first == b.first;
        }) != entries.end()) throw std::runtime_error("duplicate rule domain");
    }
    const string* find(View key) const {
        auto it = std::lower_bound(entries.begin(), entries.end(), key,
                                   [](const auto& row, View k) { return row.first < k; });
        return it != entries.end() && it->first == key ? &it->second : nullptr;
    }
};

// Stream the two large dictionaries into their final representation. Generic
// metadata (source names, licensing and provenance) stays in its original JSON.
struct RuleReader final : nlohmann::json_sax<Json> {
    Rules& exact;
    Rules& suffix;
    Json root, current;
    std::vector<Json*> stack;
    std::string field, section, domain;
    RuleReader(Rules& e, Rules& s) : exact(e), suffix(s) {}
    Json* put(Json value) {
        if (stack.empty()) { root = std::move(value); return &root; }
        Json& parent = *stack.back();
        if (parent.is_array()) {
            parent.push_back(std::move(value));
            return &parent.back();
        }
        return &(parent[field] = std::move(value));
    }
    bool key(string_t& value) override {
        if (stack.size() == 1) section = value;
        field = std::move(value);
        return true;
    }
    bool null() override { put(nullptr); return true; }
    bool boolean(bool v) override { put(v); return true; }
    bool number_integer(number_integer_t v) override { put(v); return true; }
    bool number_unsigned(number_unsigned_t v) override { put(v); return true; }
    bool number_float(number_float_t v, const string_t&) override { put(v); return true; }
    bool string(string_t& v) override { put(std::move(v)); return true; }
    bool binary(binary_t&) override { return false; }
    bool start_object(size_t) override {
        if (stack.size() >= 16) return false;
        stack.push_back(put(Json::object()));
        return true;
    }
    bool end_object() override { stack.pop_back(); return true; }
    bool start_array(size_t) override {
        if (stack.size() >= 16) return false;
        if (stack.size() == 2 && (section == "exact" || section == "suffix")) {
            if (!stack.back()->is_object()) return false;
            domain = std::move(field);
            current = Json::array();
            stack.push_back(&current);
        } else stack.push_back(put(Json::array()));
        return true;
    }
    bool end_array() override {
        if (stack.back() == &current)
            (section == "exact" ? exact : suffix).add(std::move(domain), current);
        stack.pop_back();
        return true;
    }
    bool parse_error(size_t, const string_t&, const nlohmann::detail::exception&) override { return false; }
};
} // namespace

std::string report_id(std::string_view value) {
    const auto& ids = vocabulary().aliases;
    string key(value);
    auto it = ids.find(key);
    if (it != ids.end()) return it->second;
    return key;
}

int native_rank(std::string_view value) {
    if (unknown(folded(trim(value)))) return 0;
    auto key = report_id(value);
    return starts(key, "organization:") || starts(key, "infrastructure:") || starts(key, "protocol:") ? 1 : 2;
}

std::string protocol_category(std::string_view protocol) {
    const auto& aliases = vocabulary().protocols;
    auto it = aliases.find(folded(trim(protocol)));
    return it == aliases.end() ? string() : string(it->second);
}

int protocol_rank(std::string_view value) {
    const auto protocol = folded(trim(value));
    if (unknown(protocol)) return 0;
    if (protocol == "tcp" || protocol == "udp") return 1;
    return protocol_category(protocol) == "vpn" ? 3 : 2;
}

std::string normalized_domain(std::string_view value) {
    auto key = trim(value);
    if (!key.empty() && key.back() == '.') key.remove_suffix(1);
    if (key.size() > 253) return {};
    auto name = folded(key);
    return valid_domain(name) ? name : string();
}

std::string stored_protocol(std::string_view protocol, std::string_view tunnel) {
    string result;
    if (!tunnel.empty()) {
        result += Tunnel;
        result += tunnel;
        result.push_back('\x1f');
    }
    for (char c : protocol) if (c != '\x1f') result.push_back(c);
    return result;
}

std::pair<std::string, std::string> protocol_path(std::string_view value) {
    if (starts(value,Tunnel)) {
        const auto sep = value.find('\x1f', Tunnel.size());
        const auto link = value.substr(Tunnel.size(), sep - Tunnel.size());
        if (sep != View::npos && !link.empty() && link.size() <= 64 &&
            link.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") == View::npos)
            return {string(value.substr(sep+1)),string(link)};
    }
    return {string(value),{}};
}

std::string_view identification_level(std::string_view id) {
    if (id == "Unknown") return "unknown";
    if (id == "archive:domain" || starts(id,"domain:") || starts(id,"infrastructure:") ||
        starts(id,"organization:")) return "domain";
    return starts(id,"protocol:") ? "protocol" : "application";
}

struct Classifier::Impl {
    Rules exact, suffix;
    Json labels = Json::object(), provenance = Json::object();
    std::map<string,string> source_names;
    std::map<string,Evidence> evidence;
    string fallback = "dlc";
    bool enabled;

    explicit Impl(bool store) : enabled(store) {}

    void load(const string& raw, Classifier& classifier) {
        RuleReader in(exact, suffix);
        Json& doc = in.root;
        if (!Json::sax_parse(raw, &in) || !doc.is_object() || num(doc,"schema") != 1 ||
            !doc["exact"].is_object() || !doc["suffix"].is_object() || !doc["labels"].is_object())
            throw std::runtime_error("unsupported community rule format");
        if (!doc["exact"].empty() || !doc["suffix"].empty())
            throw std::runtime_error("invalid rule candidates");
        for (auto& label : doc["labels"])
            if (!label.is_string()) throw std::runtime_error("invalid rule labels");
        if (doc.contains("sources")) {
            if (!doc["sources"].is_array()) throw std::runtime_error("invalid rule sources");
            for (auto& source : doc["sources"]) {
                auto id = str(source,"id"), name = str(source,"name");
                if (id.empty() || name.empty()) throw std::runtime_error("invalid rule sources");
                source_names[id] = name;
            }
        }
        if (doc.contains("default_rule_source")) {
            fallback = str(doc,"default_rule_source");
            if (fallback.empty()) throw std::runtime_error("invalid default rule source");
        }
        if (doc.contains("rule_sources")) {
            provenance = std::move(doc["rule_sources"]);
            if (!provenance.is_object()) throw std::runtime_error("invalid rule provenance");
            for (const char* kind : {"exact","suffix"}) {
                if (!provenance.contains(kind)) continue;
                const auto& rows = provenance.at(kind);
                if (!rows.is_object() || std::any_of(rows.begin(), rows.end(), [](const auto& name) {
                    return !name.is_string() || name.template get_ref<const string&>().empty();
                })) throw std::runtime_error("invalid rule provenance");
            }
        }
        exact.sort();
        suffix.sort();
        labels = std::move(doc["labels"]);
        classifier.revision = str(doc,"revision");
        if (doc.contains("sources")) classifier.sources = std::move(doc["sources"]);
    }

    string source_for(const string& section, const string& domain) const {
        const auto table = provenance.find(section);
        return table == provenance.end() ? fallback : str(*table, domain, fallback);
    }

    const string& display_source(const string& source) const {
        auto it = source_names.find(source);
        return it == source_names.end() ? source : it->second;
    }

    Match domain(const string& host) const {
        Match m;
        View matched = host;
        const auto* tag = exact.find(matched);
        bool specific = tag != nullptr;
        while (!tag && matched.find('.') != View::npos) {
            tag = suffix.find(matched);
            if (tag) break;
            matched.remove_prefix(matched.find('.')+1);
        }
        if (!tag || tag->empty()) {
            m.id = "domain:" + host;
            if (tag) {
                m.reason = "ambiguous";
                m.section = specific ? "exact" : "suffix";
                m.matched = matched;
            }
            return m;
        }
        m.section = specific ? "exact" : "suffix";
        m.matched = matched;
        if (*tag == "tencent" && !specific) {
            for (View wx : {"weixin.qq.com","wx.qq.com","wechat.com","weixin.com","servicewechat.com"}) {
                if (ends_domain(wx,matched) && ends_domain(host,wx)) {
                    m.matched = wx;
                    m.source = "BetterDPI";
                    m.id = "community:wechat";
                    break;
                }
            }
        }
        if (m.id.empty()) {
            m.source = source_for(m.section,m.matched);
            m.id = shared(*tag,matched) ? "infrastructure:" + *tag : report_id("community:" + *tag);
        }
        m.reason = m.id.substr(0,m.id.find(':'));
        return m;
    }

    Json detail(const Key& key) const {
        const auto& reason = key[0];
        Json item = {{"reason",reason}};
        if (reason == "protocol") {
            item.update(Json{{"protocol",key[4]}, {"category",protocol_category(key[4])},
                             {"application_identified",false}});
        } else if (!key[1].empty()) {
            const auto src = source_for(key[1],key[2]);
            item.update(Json{{"rule_type",key[1]}, {"matched_domain",key[2]},
                             {"source_id",src}, {"source_name",display_source(src)}});
            if (reason == "ambiguous") {
                const auto& candidates = (key[1] == "exact" ? exact : suffix).ambiguous.at(key[2]);
                item["candidate_count"] = candidates.size();
                item["candidates"] = Json(candidates.begin(), candidates.begin() +
                                          std::min(candidates.size(),EvidenceLimit));
            }
        }
        return item;
    }

    string label(const string& id) const {
        if (id == "archive:domain") return "Historical domain traffic";
        const auto sep = id.find(':');
        if (sep != string::npos) {
            const auto kind = id.substr(0,sep), tag = id.substr(sep+1);
            if (kind == "community" || kind == "organization") return str(labels, tag, tag);
            if (kind == "infrastructure") {
                auto found = Providers.find(tag);
                return found == Providers.end() ? tag : string(found->second);
            }
            if (kind == "domain") return tag;
            if (kind == "protocol") {
                auto found = vocabulary().labels.find(tag);
                return found == vocabulary().labels.end() ? id : string(found->second);
            }
        }
        if (id == "Unknown") return "未识别目标";
        string name = starts(id,"netify.") ? id.substr(7) : id;
        bool next = true;
        for (char& c : name) {
            if (c == '-') c = ' ';
            if (next && c >= 'a' && c <= 'z') c -= 'a' - 'A';
            if (!next && c >= 'A' && c <= 'Z') c += 'a' - 'A';
            next = !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z');
        }
        return name;
    }
};

Classifier::Classifier(const string& path, bool evidence) : impl(std::make_unique<Impl>(evidence)) {
    try {
        auto raw = read_file(path, 4*1024*1024);
        rules_digest = sha256(raw);
        impl->load(raw, *this);
    } catch (const std::exception& exc) {
        impl = std::make_unique<Impl>(evidence);
        error = exc.what();
    }
}

Classifier::~Classifier() = default;

Match Classifier::resolve(View native, View host, View protocol) const {
    View observed = protocol.size() <= 128 ? trim(protocol) : View{};
    const auto category = protocol_category(observed);
    Match m;
    if (category == "vpn") {
        m.reason = "vpn_tunnel";
    } else if (!unknown(folded(trim(native)))) {
        m.id = report_id(native);
        const bool provider = starts(native,"netify.") && starts(m.id,"infrastructure:");
        if (provider || native == "netify.tencent") {
            auto name = normalized_domain(host);
            if (!name.empty()) {
                auto candidate = impl->domain(name);
                if ((provider && starts(candidate.id, "community:")) || candidate.id == "community:wechat")
                    return candidate;
            }
        }
        if (m.id != native && starts(native,"netify.")) {
            m.source = "Netify";
            m.reason = "native_label";
        }
        return m;
    } else {
        auto name = normalized_domain(host);
        if (!name.empty()) return impl->domain(name);
        m.reason = host_problem(host);
    }
    m.id = category.empty() ? "Unknown" : "protocol:" + category;
    if (!category.empty()) m.observed = observed;
    return m;
}

void Classifier::record(const Match& m) {
    if (!impl->enabled || m.reason.empty() || m.reason == "ambiguous") return;
    auto& samples = impl->evidence[m.id];
    if (!m.source.empty()) samples.sources.emplace(m.source);
    samples.add({m.reason, m.section, m.matched, m.section.empty() ? "" : m.source, ""});
    if (!m.observed.empty()) samples.add({"protocol","","","",m.observed});
}

string Classifier::classify(View native, View host, View protocol) {
    auto result = resolve(native,host,protocol);
    record(result);
    return result.id;
}

bool Classifier::searchable_name_matches(const string& id, const string& query) const {
    if (folded(id).find(query) != string::npos) return true;
    if (starts(id,"domain:")) return false;
    if (folded(impl->label(id)).find(query) != string::npos) return true;
    if (!starts(id, "community:") && !starts(id,"organization:") && !starts(id,"infrastructure:")) return false;
    const auto tag = id.substr(id.find(':')+1);
    auto translated = Translations.find(tag);
    if (translated != Translations.end() && folded(translated->second).find(query) != string::npos) return true;
    static const std::map<View,std::vector<View>,std::less<>> names = {
        {"tencent",{"騰訊"}}, {"huawei",{"華為"}}, {"bilibili",{"嗶哩嗶哩"}},
        {"jd",{"京東"}}, {"taobao",{"淘寶"}}, {"wechat",{"腾讯","騰訊","微信"}},
        {"icloud",{"苹果云","蘋果雲"}}, {"qcloud",{"腾讯云","騰訊雲"}},
        {"aliyun",{"阿里云","阿里雲"}}, {"bytedance",{"字节跳动","字節跳動"}},
    };
    const auto match = names.find(tag);
    if (match != names.end())
        for (auto term : match->second) if (term.find(query) != View::npos) return true;
    return false;
}

Json Classifier::describe(const string& id) const {
    auto it = impl->evidence.find(id);
    std::vector<string> names;
    Json evidence = Json::array();
    bool truncated = false;
    if (it != impl->evidence.end()) {
        for (const auto& source : it->second.sources) names.emplace_back(impl->display_source(source));
        for (const auto& key : it->second.samples) evidence.push_back(impl->detail(key));
        truncated = it->second.truncated;
    }
    const auto tag = id.substr(id.find(':') + 1);
    bool native = std::find(names.begin(),names.end(),"Netify") != names.end();
    string kind, label, source, reason;
    if (id == "archive:domain") {
        kind = "archived_domain";
        label = "Historical domain traffic";
        source = "仅识别域名（明细已归档）";
        reason = "archived_domain";
    } else if (starts(id,"community:") || starts(id,"organization:") || starts(id,"infrastructure:")) {
        kind = id.substr(0,id.find(':'));
        if (kind == "community") {
            source = native || names.empty() ? "服务归属" : "社区域名规则";
            if (!names.empty()) {
                source += "（";
                for (size_t n = 0; n < names.size(); ++n) {
                    if (n) source += " / ";
                    source += names[n];
                }
                source += "）";
            }
            if (native || (names.empty() && (tag == "icloud" || tag == "itunes"))) kind = "service";
            reason = kind == "service" ? "service_label" : "community_rule";
        } else if (kind == "infrastructure") {
            source = "基础设施归属，应用未识别";
            reason = "shared_infrastructure";
        } else {
            source = "仅识别厂商，应用未识别";
            reason = "organization_only";
        }
        auto pos = Translations.find(tag);
        if (kind != "infrastructure" && pos != Translations.end()) label = pos->second;
    } else if (starts(id,"domain:")) {
        kind = "domain";
        source = "仅识别域名";
        auto m = impl->domain(tag);
        if (m.section.empty()) reason = error.empty() ? "unmatched_domain" : "rules_unavailable";
        else reason = m.reason == "ambiguous" ? "ambiguous" : "community";
        evidence = Json::array({impl->detail({reason,m.section,m.matched,"",""})});
    } else if (starts(id,"protocol:")) {
        names.clear();  // A protocol alias is evidence, not an app rule source.
        kind = "protocol";
        auto pos = vocabulary().labels.find(tag);
        if (pos != vocabulary().labels.end()) label = pos->second;
        source = "仅识别协议，应用未识别";
        reason = "protocol_fallback";
    } else if (id == "Unknown") {
        kind = "unknown";
        label = "Unknown destination";
        source = "未识别";
        reason = "insufficient_metadata";
    } else {
        kind = "native";
        source = "Netify 原生识别";
        reason = "native_app";
        evidence = Json::array({Json{{"reason","native"}}});
    }
    const auto level = identification_level(id);
    return {{"name",impl->label(id)}, {"source",source}, {"name_i18n",label},
            {"source_type",kind}, {"source_names",std::move(names)},
            {"identification_level",string(level)}, {"application_identified",level == "application"},
            {"detection_reason",reason}, {"classification_evidence",std::move(evidence)},
            {"classification_evidence_truncated",truncated}};
}

Json Classifier::evidence_snapshot() const {
    Json rows = Json::object();
    for (const auto& [id,e] : impl->evidence)
        rows[id] = Json::array({e.sources,e.samples,e.truncated});
    return rows;
}

bool Classifier::restore_evidence(const Json& evidence) {
    if (!evidence.is_object() || evidence.size() > 4096) return false;
    std::map<string,Evidence> saved;
    for (auto it = evidence.begin(); it != evidence.end(); ++it) {
        const auto& row = it.value();
        if (!row.is_array() || row.size() != 3 || !row[0].is_array() || !row[1].is_array() ||
            row[1].size() > EvidenceLimit || !row[2].is_boolean()) return false;
        auto& e = saved[it.key()];
        for (const auto& name : row[0]) {
            if (!name.is_string()) return false;
            e.sources.emplace(name.get<string>());
        }
        for (const auto& key : row[1]) {
            if (!key.is_array() || key.size() != 5 ||
                std::any_of(key.begin(), key.end(), [](const Json& v) { return !v.is_string(); })) return false;
            auto sample = key.get<Key>();
            if (sample[0] == "ambiguous" || !(sample[1].empty() || sample[1] == "suffix" || sample[1] == "exact"))
                return false;
            e.samples.emplace(std::move(sample));
        }
        e.truncated = row[2].get<bool>();
    }
    impl->evidence = std::move(saved);
    return true;
}

} // namespace bdpi
