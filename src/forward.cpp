#include "forward.hpp"
#include "stream.hpp"

#include <asio/experimental/channel.hpp>
#include <asio/experimental/parallel_group.hpp>
#include <chrono>
#include <cstdio>
#include <map>

namespace ft {
namespace {

using asio::ip::tcp;
using asio::ip::udp;
using asio::use_awaitable;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

void
report(const char *protocol, std::exception_ptr failure)
{
    if (failure)
        std::fprintf(stderr, "%s forward: %s\n", protocol, format_stream_error(failure).c_str());
}

asio::awaitable<void>
accept_tcp(tcp::acceptor listener, std::string endpoint, Key key, std::uint16_t target_port,
           std::shared_ptr<Traffic> traffic)
{
    auto active = std::make_shared<std::size_t>(0);
    for (;;)
    {
        auto socket = co_await listener.async_accept(use_awaitable);
        if (*active >= 128)
            continue;
        std::shared_ptr<Counters> bytes;
        if (traffic)
        {
            asio::error_code error;
            const auto source = socket.remote_endpoint(error);
            if (error)
                continue;
            bytes = traffic->track(source.address().to_v4(), source.port(), asio::ip::address_v4::loopback(),
                                   target_port, "tcp");
        }
        ++*active;
        asio::co_spawn(
            listener.get_executor(),
            relay_stream(std::move(socket), endpoint, key, target_port, false, std::move(bytes)),
            [active](std::exception_ptr failure) {
                --*active;
                report("TCP", failure);
            });
    }
}

struct UdpFlow
{
    asio::experimental::channel<void(asio::error_code, Bytes)> pending;
    std::shared_ptr<Counters> bytes;
    std::size_t queued_bytes = 0;
    Clock::time_point last_activity = Clock::now();

    explicit UdpFlow(asio::any_io_executor executor) : pending(executor, 64) {}

    void enqueue(std::span<const std::uint8_t> packet)
    {
        // A stalled TCP connection must not block the other UDP sources.
        if (queued_bytes + packet.size() <= 512 * 1024 &&
            pending.try_send(asio::error_code{}, Bytes(packet.begin(), packet.end())))
            queued_bytes += packet.size();
    }

    asio::awaitable<void> send(DatagramStream &stream)
    {
        for (;;)
        {
            auto packet = co_await pending.async_receive(use_awaitable);
            queued_bytes -= packet.size();
            co_await send_datagram(stream, packet);
            if (bytes)
                bytes->up += packet.size();
            last_activity = Clock::now();
        }
    }

    asio::awaitable<void> receive(DatagramStream &stream, udp::socket &socket, udp::endpoint source)
    {
        for (;;)
        {
            auto packet = co_await receive_datagram(stream);
            co_await socket.async_send_to(asio::buffer(packet), source, use_awaitable);
            if (bytes)
                bytes->down += packet.size();
            last_activity = Clock::now();
        }
    }

    asio::awaitable<void> wait_idle()
    {
        asio::steady_timer idle(co_await asio::this_coro::executor);
        do
        {
            idle.expires_at(last_activity + 120s);
            co_await idle.async_wait(use_awaitable);
        } while (Clock::now() < last_activity + 120s);
    }

    asio::awaitable<void> run(udp::socket &socket, udp::endpoint source, std::string endpoint, Key key,
                              std::uint16_t target_port)
    {
        using namespace asio::experimental;
        auto stream = co_await connect_datagram(std::move(endpoint), key, target_port, socket.local_endpoint().port());
        auto executor = socket.get_executor();
        auto [order, outgoing, incoming, idle] =
            co_await make_parallel_group(
                asio::co_spawn(executor, send(stream), asio::deferred),
                asio::co_spawn(executor, receive(stream, socket, source), asio::deferred),
                asio::co_spawn(executor, wait_idle(), asio::deferred))
                .async_wait(wait_for_one(), asio::deferred);
        report("UDP", std::array{ outgoing, incoming, idle }[order[0]]);
    }
};

asio::awaitable<void>
accept_udp(std::shared_ptr<udp::socket> socket, std::string endpoint, Key key, std::uint16_t target_port,
           std::shared_ptr<Traffic> traffic)
{
    auto flows = std::make_shared<std::map<udp::endpoint, UdpFlow>>();
    Bytes buffer(65507);
    for (;;)
    {
        udp::endpoint source;
        asio::error_code error;
        auto size = co_await socket->async_receive_from(asio::buffer(buffer), source,
                                                        asio::redirect_error(use_awaitable, error));
        // A closed local port can report an earlier ICMP error on the shared listener.
        if (error == asio::error::connection_reset || error == asio::error::connection_refused)
            continue;
        if (error)
            throw asio::system_error(error);
        auto it = flows->find(source);
        if (it != flows->end())
        {
            it->second.enqueue({ buffer.data(), size });
            continue;
        }
        if (flows->size() >= 64)
            continue;
        auto &flow = flows->try_emplace(source, socket->get_executor()).first->second;
        if (traffic)
            flow.bytes = traffic->track(source.address().to_v4(), source.port(), asio::ip::address_v4::loopback(),
                                        target_port, "udp-over-tcp");
        flow.enqueue({ buffer.data(), size });
        asio::co_spawn(
            socket->get_executor(),
            flow.run(*socket, source, endpoint, key, target_port),
            [flows, socket, source](std::exception_ptr failure) {
                flows->erase(source);
                report("UDP", failure);
            });
    }
}

void
listener_stopped(std::exception_ptr failure)
{
    if (failure)
        std::rethrow_exception(failure);
}

} // namespace

void
start_forward(asio::io_context &io, std::string endpoint, Key key, std::uint16_t local_port, std::uint16_t target_port,
           std::shared_ptr<Traffic> traffic)
{
    auto loopback = asio::ip::address_v4::loopback();
    tcp::acceptor listener(io, tcp::endpoint(loopback, local_port), false);
    auto socket = std::make_shared<udp::socket>(io, udp::endpoint(loopback, local_port));
    asio::co_spawn(io, accept_tcp(std::move(listener), endpoint, key, target_port, traffic), listener_stopped);
    asio::co_spawn(io, accept_udp(std::move(socket), std::move(endpoint), key, target_port, traffic), listener_stopped);
}

} // namespace ft
