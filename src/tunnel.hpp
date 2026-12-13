#pragma once
#include "protocol.hpp"
#include "traffic.hpp"
#include <asio.hpp>
#include <chrono>
#include <memory>
#include <string>

namespace ft {
struct Config
{
    bool server;
    std::string address;
    Key key;
    std::uint32_t virtual_ip = 0x0ac80001;
    std::uint32_t tun_address = 0x0ac80002;
    std::vector<std::string> lan_interfaces{};
    std::chrono::seconds udp_path_lifetime{ 60 };
    std::shared_ptr<Traffic> traffic{};
};
class Runtime
{
public:
    Runtime(asio::io_context &, Config);
    ~Runtime();
    void start();
    void stop();
    bool failed() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace ft
