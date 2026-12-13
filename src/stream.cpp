#include "stream.hpp"
#include "android_network.hpp"

#include <asio/experimental/parallel_group.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <exception>
#include <iostream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <unordered_set>

namespace ft {

std::string
format_stream_error(std::exception_ptr failure)
{
    if (!failure)
        return "none";
    try
    {
        std::rethrow_exception(failure);
    }
    catch (const std::system_error &error)
    {
        return "code=" + std::string(error.code().category().name()) + ':' + std::to_string(error.code().value()) +
               " message=" + error.what();
    }
    catch (const std::exception &error)
    {
        std::string description = error.what();
        if (auto nested = dynamic_cast<const std::nested_exception *>(&error); nested && nested->nested_ptr())
            description += " cause={" + format_stream_error(nested->nested_ptr()) + "}";
        return description;
    }
    catch (...)
    {
        return "non-standard exception";
    }
}

namespace {

using asio::use_awaitable;
using asio::ip::tcp;
using Socket = std::shared_ptr<tcp::socket>;
constexpr std::uint8_t DataRecord = 1;
constexpr std::uint8_t FinRecord = 2;
constexpr std::uint8_t ClientFinished = 3;
constexpr std::uint8_t ServerReady = 4;
constexpr std::uint32_t MaxRecord = 65536;
constexpr std::size_t MaxClients = 256;

bool
cancelled(std::exception_ptr failure)
{
    if (!failure)
        return true;
    try
    {
        std::rethrow_exception(failure);
    }
    catch (const asio::system_error &error)
    {
        return error.code() == asio::error::operation_aborted;
    }
    catch (const std::exception &error)
    {
        auto nested = dynamic_cast<const std::nested_exception *>(&error);
        return nested && nested->nested_ptr() && cancelled(nested->nested_ptr());
    }
    catch (...)
    {
        return false;
    }
}

std::uint64_t
load_counter(std::span<const std::uint8_t> data)
{
    std::uint64_t result{};
    for (std::size_t i = 0; i < 8; ++i)
        result = (result << 8) | data[i];
    return result;
}

std::uint32_t
load_size(const std::array<std::uint8_t, 4> &data)
{
    std::uint32_t result{};
    for (auto value : data)
        result = (result << 8) | value;
    return result;
}

void
close_socket(const Socket &socket)
{
    asio::error_code ignored;
    socket->cancel(ignored);
    socket->close(ignored);
}

class Deadline
{
    asio::steady_timer timer_;

public:
    Deadline(
        asio::any_io_executor executor,
        std::weak_ptr<tcp::socket> socket,
        std::weak_ptr<tcp::resolver> resolver = {}) :
        timer_(executor, std::chrono::seconds(5))
    {
        timer_.async_wait([socket, resolver](asio::error_code error) {
            if (!error)
            {
                if (auto pending = resolver.lock())
                    pending->cancel();
                if (auto pending = socket.lock())
                    close_socket(pending);
            }
        });
    }
    ~Deadline() { cancel(); }
    void cancel() { timer_.cancel(); }
    bool expired() const { return timer_.expiry() <= std::chrono::steady_clock::now(); }
};

asio::awaitable<void>
read_prefix(const Socket &socket, std::string_view expected)
{
    std::string received(expected.size(), '\0');
    co_await asio::async_read(*socket, asio::buffer(received), use_awaitable);
    if (received != expected)
    {
        if (expected == ResponsePrefix)
        {
            auto end = received.find_first_of("\r\n");
            std::string status = "unavailable";
            if (received.starts_with("HTTP/") && end != std::string::npos)
            {
                status.clear();
                for (std::size_t i = 0; i < std::min(end, std::size_t{ 128 }); ++i)
                {
                    auto value = static_cast<unsigned char>(received[i]);
                    status.push_back(value >= 0x20 && value <= 0x7e ? received[i] : '?');
                }
            }
            throw std::runtime_error("unexpected HTTP handshake prefix (response status: " + status + ")");
        }
        auto mismatch = std::mismatch(received.begin(), received.end(), expected.begin());
        auto offset = static_cast<std::size_t>(mismatch.first - received.begin());
        throw std::runtime_error(
            "unexpected HTTP handshake prefix (request byte offset: " + std::to_string(offset) + ")");
    }
}

asio::awaitable<void>
write_handshake(const Socket &socket, std::string_view prefix, std::span<const std::uint8_t> body)
{
    Bytes output(prefix.begin(), prefix.end());
    output.insert(output.end(), body.begin(), body.end());
    co_await asio::async_write(*socket, asio::buffer(output), use_awaitable);
}

asio::awaitable<void>
write_record(const Socket &socket, const std::shared_ptr<Session> &session, std::span<const std::uint8_t> plaintext)
{
    auto record = session->seal(plaintext);
    auto size = static_cast<std::uint32_t>(record.size());
    std::array<std::uint8_t, 4> header{ static_cast<std::uint8_t>(size >> 24),
                                        static_cast<std::uint8_t>(size >> 16),
                                        static_cast<std::uint8_t>(size >> 8),
                                        static_cast<std::uint8_t>(size) };
    std::array<asio::const_buffer, 2> buffers{ asio::buffer(header), asio::buffer(record) };
    co_await asio::async_write(*socket, buffers, use_awaitable);
}

asio::awaitable<void>
read_confirmation(const Socket &socket, const std::shared_ptr<Session> &session, std::uint8_t kind)
{
    std::array<std::uint8_t, 4> header{};
    co_await asio::async_read(*socket, asio::buffer(header), use_awaitable);
    if (load_size(header) != RecordOverhead + 1)
        throw std::runtime_error("invalid encrypted TCP confirmation length");
    Bytes record(RecordOverhead + 1);
    co_await asio::async_read(*socket, asio::buffer(record), use_awaitable);
    if (load_counter(record) != 1)
        throw std::runtime_error("invalid encrypted TCP confirmation counter");
    auto plaintext = session->open(record);
    if (plaintext != Bytes{ kind })
        throw std::runtime_error("invalid encrypted TCP confirmation kind");
}

asio::awaitable<void>
send_records(const Socket &local, const Socket &remote, const std::shared_ptr<Session> &session, Counters *bytes)
{
    Bytes buffer(32 * 1024 + 1);
    buffer[0] = DataRecord;
    std::string_view stage = "read_plain";
    try
    {
        for (;;)
        {
            stage = "read_plain";
            asio::error_code error;
            auto size = co_await local->async_read_some(
                asio::buffer(buffer.data() + 1, buffer.size() - 1), asio::redirect_error(use_awaitable, error));
            if (size != 0)
            {
                stage = "write_tunnel";
                co_await write_record(remote, session, std::span<const std::uint8_t>(buffer).first(size + 1));
                if (bytes)
                    bytes->up.fetch_add(size, std::memory_order_relaxed);
            }
            if (error == asio::error::eof)
            {
                stage = "write_tunnel_fin";
                const std::array<std::uint8_t, 1> fin{ FinRecord };
                co_await write_record(remote, session, fin);
                co_return;
            }
            if (error)
            {
                stage = "read_plain";
                throw asio::system_error(error);
            }
        }
    }
    catch (...)
    {
        std::throw_with_nested(std::runtime_error("stage=" + std::string(stage)));
    }
}

asio::awaitable<void>
receive_records(const Socket &remote, const Socket &local, const std::shared_ptr<Session> &session, Counters *bytes)
{
    std::uint64_t expected = 2;
    std::string_view stage = "read_tunnel_header";
    try
    {
        for (;;)
        {
            stage = "read_tunnel_header";
            std::array<std::uint8_t, 4> header{};
            co_await asio::async_read(*remote, asio::buffer(header), use_awaitable);
            auto size = load_size(header);
            if (size < RecordOverhead + 1 || size > MaxRecord)
                throw std::runtime_error("invalid encrypted TCP record length");
            Bytes record(size);
            stage = "read_tunnel_body";
            co_await asio::async_read(*remote, asio::buffer(record), use_awaitable);
            stage = "decrypt";
            if (load_counter(record) != expected)
                throw std::runtime_error("encrypted TCP record counter is not consecutive");
            auto plaintext = session->open(record);
            ++expected;
            if (plaintext[0] == DataRecord)
            {
                stage = "write_plain";
                co_await asio::async_write(
                    *local, asio::buffer(plaintext.data() + 1, plaintext.size() - 1), use_awaitable);
                if (bytes)
                    bytes->down.fetch_add(plaintext.size() - 1, std::memory_order_relaxed);
            }
            else if (plaintext[0] == FinRecord && plaintext.size() == 1)
            {
                stage = "shutdown_plain";
                local->shutdown(tcp::socket::shutdown_send);
                co_return;
            }
            else
            {
                throw std::runtime_error("invalid TCP record type");
            }
        }
    }
    catch (...)
    {
        std::throw_with_nested(std::runtime_error("stage=" + std::string(stage)));
    }
}

asio::awaitable<void>
bridge(const Socket &local, const Socket &remote, const std::shared_ptr<Session> &session, Counters *bytes = nullptr)
{
    using namespace asio::experimental;
    auto executor = co_await asio::this_coro::executor;
    try
    {
        auto [order, outgoing, incoming] =
            co_await make_parallel_group(
                asio::co_spawn(executor, send_records(local, remote, session, bytes), asio::deferred),
                asio::co_spawn(executor, receive_records(remote, local, session, bytes), asio::deferred))
                .async_wait(wait_for_one_error(), asio::deferred);
        if (outgoing || incoming)
        {
            if (cancelled(outgoing) && cancelled(incoming))
                throw asio::system_error(asio::error::operation_aborted);
            const std::array<std::exception_ptr, 2> failures{ outgoing, incoming };
            constexpr std::array<std::string_view, 2> directions{ "plain_to_tunnel", "tunnel_to_plain" };
            std::string description = "duplex failure";
            bool first = true;
            for (auto index : order)
            {
                if (!failures[index])
                    continue;
                description += first ? " primary={" : " secondary={";
                description +=
                    "direction=" + std::string(directions[index]) + ' ' + format_stream_error(failures[index]) + '}';
                first = false;
            }
            throw std::runtime_error(description);
        }
    }
    catch (...)
    {
        close_socket(local);
        close_socket(remote);
        throw;
    }
    close_socket(local);
    close_socket(remote);
}

using asio::ip::udp;
constexpr std::size_t MaxDatagram = 65507;

asio::awaitable<void>
serve_datagrams(DatagramStream stream, std::uint16_t port)
{
    auto executor = co_await asio::this_coro::executor;
    udp::socket target(executor);
    if (port)
        target.connect(udp::endpoint(asio::ip::address_v4::loopback(), port));
    stream.socket->set_option(tcp::no_delay(true));
    Deadline setup(executor, stream.socket);
    const std::array<std::uint8_t, 1> ready{ ServerReady };
    co_await write_record(stream.socket, stream.session, ready);
    if (!port)
    {
        // Port zero is a single authenticated echo, never a forwarding destination.
        auto probe = co_await receive_datagram(stream);
        if (probe.size() != 16)
            throw std::runtime_error("invalid ping payload");
        co_await send_datagram(stream, probe);
        co_return;
    }
    setup.cancel();

    using namespace asio::experimental;
    using Clock = std::chrono::steady_clock;
    auto activity = Clock::now();
    auto outgoing = [&]() -> asio::awaitable<void> {
        for (;;)
        {
            auto data = co_await receive_datagram(stream);
            co_await target.async_send(asio::buffer(data), use_awaitable);
            activity = Clock::now();
        }
    };
    auto incoming = [&]() -> asio::awaitable<void> {
        Bytes buffer(MaxDatagram);
        for (;;)
        {
            auto size = co_await target.async_receive(asio::buffer(buffer), use_awaitable);
            co_await send_datagram(stream, std::span(buffer).first(size));
            activity = Clock::now();
        }
    };
    auto idle = [&]() -> asio::awaitable<void> {
        asio::steady_timer timer(executor);
        while (Clock::now() < activity + std::chrono::seconds(150))
        {
            timer.expires_at(activity + std::chrono::seconds(150));
            co_await timer.async_wait(use_awaitable);
        }
    };
    auto [order, sent, received, timeout] = co_await make_parallel_group(
        asio::co_spawn(executor, outgoing(), asio::deferred),
        asio::co_spawn(executor, incoming(), asio::deferred),
        asio::co_spawn(executor, idle(), asio::deferred))
        .async_wait(wait_for_one(), asio::deferred);
    const std::array failures{ sent, received, timeout };
    if (auto failure = failures[order[0]])
        try
        {
            std::rethrow_exception(failure);
        }
        catch (const asio::system_error &error)
        {
            if (error.code() != asio::error::eof)
                throw;
        }
}

asio::awaitable<void>
serve_connection(Socket local, Key key, std::uint16_t listen_port)
{
    auto executor = co_await asio::this_coro::executor;
    auto started = std::chrono::steady_clock::now();
    std::string_view phase = "read_hello";
    std::uint16_t target_port = 0;
    try
    {
        Deadline handshake_deadline(executor, local);
        co_await read_prefix(local, RequestPrefix);
        Bytes hello(HelloSize);
        co_await asio::async_read(*local, asio::buffer(hello), use_awaitable);
        phase = "authenticate_hello";
        auto info = verify_client_hello(key, hello);
        if (info.mode == Stream && info.port == listen_port)
            throw std::runtime_error("invalid TCP forwarding destination");
        target_port = info.port;
        auto accepted = accept_client_hello(key, hello);
        phase = "write_challenge";
        co_await write_handshake(local, ResponsePrefix, accepted.response);
        phase = "read_client_finished";
        co_await read_confirmation(local, accepted.session, ClientFinished);
        handshake_deadline.cancel();
        if (info.mode == DatagramOverTcp)
        {
            phase = "datagram_over_tcp";
            DatagramStream stream{ local, accepted.session };
            co_await serve_datagrams(std::move(stream), info.port);
            co_return;
        }
        auto remote = std::make_shared<tcp::socket>(executor);
        Deadline connect_deadline(executor, remote);
        phase = "connect_target";
        co_await remote->async_connect(tcp::endpoint(asio::ip::address_v4::loopback(), info.port), use_awaitable);
        connect_deadline.cancel();
        const std::array<std::uint8_t, 1> ready{ ServerReady };
        phase = "write_server_ready";
        co_await write_record(local, accepted.session, ready);
        auto peer = local->remote_endpoint();
        std::fprintf(stdout, "TCP connected peer=%s:%u target=%u\n", peer.address().to_string().c_str(),
                     static_cast<unsigned>(peer.port()), static_cast<unsigned>(info.port));
        std::fflush(stdout);
        phase = "bridge";
        co_await bridge(remote, local, accepted.session);
    }
    catch (...)
    {
        auto age = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        std::throw_with_nested(
            std::runtime_error(
                "phase=" + std::string(phase) + " target=" + std::to_string(target_port) +
                " age_ms=" + std::to_string(age.count())));
    }
}

asio::awaitable<DatagramStream>
connect_tunnel(std::string endpoint, Key key, Mode mode, std::uint16_t port, bool protect, std::uint16_t local_port)
{
    auto executor = co_await asio::this_coro::executor;
    auto remote = std::make_shared<tcp::socket>(executor);
    auto resolver = std::make_shared<tcp::resolver>(executor);
    Deadline deadline(executor, remote, resolver);
    auto started = std::chrono::steady_clock::now();
    std::string_view phase = "resolve_endpoint";
    try
    {
        auto split = endpoint.rfind(':');
        if (split == std::string::npos || split == 0 || split + 1 == endpoint.size())
            throw std::runtime_error("endpoint requires IPv4 address or hostname and port");
        auto destinations = co_await resolver->async_resolve(
            tcp::v4(), endpoint.substr(0, split), endpoint.substr(split + 1), use_awaitable);
        phase = "connect_tunnel";
        asio::error_code connect_error = asio::error::host_not_found;
        for (const auto &destination : destinations)
        {
            if (deadline.expired())
                throw std::system_error(asio::error::timed_out);
            if (!protect && destination.endpoint().port() == local_port &&
                destination.endpoint().address() == asio::ip::address_v4::loopback())
                throw std::runtime_error("endpoint loops back to the local forwarder");
            remote->open(tcp::v4());
#ifdef __ANDROID__
            if (protect)
                protect_transport_socket(remote->native_handle());
#endif
            co_await remote->async_connect(destination.endpoint(), asio::redirect_error(use_awaitable, connect_error));
            if (!connect_error)
                break;
            close_socket(remote);
            if (connect_error == asio::error::operation_aborted)
                break;
        }
        if (connect_error)
            throw std::system_error(connect_error);
        if (mode == DatagramOverTcp)
            remote->set_option(tcp::no_delay(true));
        auto hello = new_client_hello(key, mode, port);
        phase = "write_hello";
        co_await write_handshake(remote, RequestPrefix, hello);
        phase = "read_challenge";
        co_await read_prefix(remote, ResponsePrefix);
        Bytes response(ResponseSize);
        co_await asio::async_read(*remote, asio::buffer(response), use_awaitable);
        auto session = client_session(key, hello, response);
        const std::array<std::uint8_t, 1> finished{ ClientFinished };
        phase = "write_client_finished";
        co_await write_record(remote, session, finished);
        phase = "read_server_ready";
        co_await read_confirmation(remote, session, ServerReady);
        co_return DatagramStream{ remote, session };
    }
    catch (...)
    {
        close_socket(remote);
        auto age = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        std::throw_with_nested(
            std::runtime_error("phase=" + std::string(phase) + " age_ms=" + std::to_string(age.count())));
    }
}

asio::awaitable<void>
relay_connection(tcp::socket socket, std::string endpoint, Key key, std::uint16_t port, bool protect,
             std::shared_ptr<Counters> bytes)
{
    auto local = std::make_shared<tcp::socket>(std::move(socket));
    auto tunnel = co_await connect_tunnel(std::move(endpoint), key, Stream, port, protect, local->local_endpoint().port());
    co_await bridge(local, tunnel.socket, tunnel.session, bytes.get());
}

struct ServerState
{
    std::mutex mutex;
    std::unordered_set<Socket> active;

    bool add(const Socket &socket)
    {
        std::lock_guard lock(mutex);
        if (active.size() >= MaxClients)
            return false;
        active.insert(socket);
        return true;
    }

    void remove(const Socket &socket)
    {
        std::lock_guard lock(mutex);
        active.erase(socket);
    }

    void close()
    {
        std::lock_guard lock(mutex);
        for (const auto &socket : active)
            asio::dispatch(socket->get_executor(), [socket] { close_socket(socket); });
    }
};

void
report(std::exception_ptr failure, std::string_view peer)
{
    if (!failure || cancelled(failure))
        return;
    std::fprintf(stderr, "TCP session peer=%.*s: %s\n", static_cast<int>(peer.size()), peer.data(),
                 format_stream_error(failure).c_str());
    std::fflush(stderr);
}

} // namespace

asio::awaitable<void>
serve_stream(tcp::acceptor &listener, Key key)
{
    auto state = std::make_shared<ServerState>();
    auto listen_port = listener.local_endpoint().port();
    auto &io = static_cast<asio::io_context &>(listener.get_executor().context());
    try
    {
        for (;;)
        {
            auto socket =
                std::make_shared<tcp::socket>(co_await listener.async_accept(asio::make_strand(io), use_awaitable));
            if (!state->add(socket))
            {
                close_socket(socket);
                continue;
            }
            auto executor = socket->get_executor();
            asio::error_code endpoint_error;
            auto endpoint = socket->remote_endpoint(endpoint_error);
            auto peer = endpoint_error ? std::string("unknown")
                                       : endpoint.address().to_string() + ":" + std::to_string(endpoint.port());
            asio::co_spawn(
                executor,
                serve_connection(socket, key, listen_port),
                [state, socket, peer](std::exception_ptr failure) {
                    close_socket(socket);
                    state->remove(socket);
                    report(failure, peer);
                });
        }
    }
    catch (...)
    {
        state->close();
        throw;
    }
}

asio::awaitable<void>
relay_stream(tcp::socket local, std::string endpoint, Key key, std::uint16_t port, bool protect,
             std::shared_ptr<Counters> bytes)
{
    auto executor = co_await asio::this_coro::executor;
    auto &io = static_cast<asio::io_context &>(executor.context());
    co_await asio::co_spawn(
        asio::make_strand(io), relay_connection(std::move(local), std::move(endpoint), key, port, protect, std::move(bytes)), use_awaitable);
}

asio::awaitable<DatagramStream>
connect_datagram(std::string endpoint, Key key, std::uint16_t port, std::uint16_t local_port)
{
    return connect_tunnel(std::move(endpoint), key, DatagramOverTcp, port, false, local_port);
}

asio::awaitable<void>
send_datagram(DatagramStream &stream, std::span<const std::uint8_t> payload)
{
    if (payload.size() > MaxDatagram)
        throw std::runtime_error("oversized IPv4 datagram");
    Bytes frame(payload.size() + 1);
    frame[0] = DataRecord;
    std::copy(payload.begin(), payload.end(), frame.begin() + 1);
    co_await write_record(stream.socket, stream.session, frame);
}

asio::awaitable<Bytes>
receive_datagram(DatagramStream &stream)
{
    std::array<std::uint8_t, 4> header{};
    co_await asio::async_read(*stream.socket, asio::buffer(header), use_awaitable);
    auto size = load_size(header);
    if (size < RecordOverhead + 1 || size > RecordOverhead + 1 + MaxDatagram)
        throw std::runtime_error("invalid datagram record size");
    Bytes record(size);
    co_await asio::async_read(*stream.socket, asio::buffer(record), use_awaitable);
    if (load_counter(record) != stream.expected)
        throw std::runtime_error("nonconsecutive datagram record");
    auto frame = stream.session->open(record);
    if (frame[0] != DataRecord)
        throw std::runtime_error("invalid datagram record type");
    ++stream.expected;
    frame.erase(frame.begin());
    co_return frame;
}

asio::awaitable<PingResult>
ping(std::string endpoint, Key key)
{
    auto stream = co_await connect_datagram(std::move(endpoint), key, 0, 0);
    Deadline deadline(co_await asio::this_coro::executor, stream.socket);
    Bytes nonce(16);
    random_bytes(nonce);
    const auto start = std::chrono::steady_clock::now();
    co_await send_datagram(stream, nonce);
    auto reply = co_await receive_datagram(stream);
    auto elapsed = std::chrono::steady_clock::now() - start;
    if (reply != nonce)
        throw std::runtime_error("incorrect ping response");
    unsigned mtu = 0;
#ifdef _WIN32
    int length = sizeof(mtu);
#else
    socklen_t length = sizeof(mtu);
#endif
    if (::getsockopt(stream.socket->native_handle(), IPPROTO_IP, IP_MTU, reinterpret_cast<char *>(&mtu), &length) != 0)
        mtu = 0;
    co_return PingResult{ std::chrono::duration<double, std::milli>(elapsed).count(), mtu };
}

} // namespace ft
