#pragma once

#include "protocol.hpp"
#include "traffic.hpp"

#include <asio.hpp>
#include <exception>
#include <string>

namespace ft {

std::string
format_stream_error(std::exception_ptr failure);
asio::awaitable<void>
serve_stream(asio::ip::tcp::acceptor &listener, Key key);
asio::awaitable<void>
relay_stream(asio::ip::tcp::socket local, std::string endpoint, Key key, std::uint16_t port, bool protect = true,
             std::shared_ptr<Counters> bytes = {});

struct DatagramStream
{
    std::shared_ptr<asio::ip::tcp::socket> socket;
    std::shared_ptr<Session> session;
    std::uint64_t expected = 2;
};

asio::awaitable<DatagramStream>
connect_datagram(std::string endpoint, Key key, std::uint16_t port, std::uint16_t local_port);
asio::awaitable<void>
send_datagram(DatagramStream &stream, std::span<const std::uint8_t> payload);
asio::awaitable<Bytes>
receive_datagram(DatagramStream &stream);

struct PingResult
{
    double rtt_ms;
    unsigned mtu;
};

asio::awaitable<PingResult>
ping(std::string endpoint, Key key);

} // namespace ft
