#include "stream.hpp"
#include "io.hpp"
#include <cstdio>
#include <ctime>
#include <iostream>

int main(int argc,char** argv) {
    std::string line;
    if (argc==2 && std::string(argv[1])=="--measure") {
        std::vector<std::string> input;
        while (std::getline(std::cin,line)) input.emplace_back(std::move(line));
        for (bool compact : {false,true}) {
            size_t count=0,bytes=0;
            auto start=std::clock();
            for (const auto& row : input) {
                auto value=compact?bdpi::decode_netify_line(row):bdpi::parse_json(row);
                if (!value.is_null()) ++count;
                if (value.contains("flow")) bytes+=bdpi::num(value.at("flow"),"local_bytes");
            }
            std::cout<<(compact?"projected ":"full ")<<count<<' '<<bytes<<' '
                     <<double(std::clock()-start)/CLOCKS_PER_SEC<<'\n';
        }
        return 0;
    }
    while (std::getline(std::cin,line)) {
        try { std::cout<<bdpi::json_text(bdpi::decode_netify_line(line))<<'\n'; }
        catch (const std::exception&) { std::cout<<"invalid\n"; }
    }
}
