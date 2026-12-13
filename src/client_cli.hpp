#pragma once

#include "forward.hpp"
#include "stream.hpp"
#include "tunnel.hpp"

#include <csignal>
#include <iostream>

namespace ft {

template <typename Char>
std::uint16_t
forward_port(const Char *text)
{
    unsigned port = 0;
    for (; *text; ++text)
    {
        if (*text < '0' || *text > '9' || (port = port * 10 + (*text - '0')) > 65535)
            throw std::runtime_error("forward ports must be in 1..65535");
    }
    if (!port)
        throw std::runtime_error("forward ports must be in 1..65535");
    return static_cast<std::uint16_t>(port);
}

inline int
run_ping(const Config &config)
{
    if (config.server)
        throw std::runtime_error("ping requires a client configuration");
    asio::io_context io;
    asio::co_spawn(io, ping(config.address, config.key), [](std::exception_ptr error, PingResult result) {
        if (error)
            throw std::runtime_error(format_stream_error(error));
        std::cout << "{\"rtt_ms\":" << result.rtt_ms << ",\"mtu\":"
                  << (result.mtu ? std::to_string(result.mtu) : "null")
                  << ",\"transport\":\"udp-over-tcp\"}" << std::endl;
    });
    io.run();
    return 0;
}

inline int
run_forward(const Config &config, std::uint16_t local, std::uint16_t target, bool supervised = false)
{
    if (config.server)
        throw std::runtime_error("forward requires a client configuration");
    asio::io_context io;
    asio::signal_set signals(io, SIGINT, SIGTERM);
    signals.async_wait([&](auto, int) { io.stop(); });
#ifndef _WIN32
    asio::posix::stream_descriptor control(io);
    if (supervised)
    {
        control.assign(STDIN_FILENO);
        control.async_wait(asio::posix::stream_descriptor::wait_read, [&](auto) { io.stop(); });
    }
#else
    (void)supervised;
#endif
    if (config.traffic)
        config.traffic->start(io);
    start_forward(io, config.address, config.key, local, target, config.traffic);
    std::cout << "client ready address=127.0.0.1:" << local << " target=" << target
              << " tcp=tcp udp=udp-over-tcp" << std::endl;
    io.run();
    return 0;
}

} // namespace ft
