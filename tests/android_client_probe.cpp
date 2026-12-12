#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <future>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
using Bytes = std::vector<std::uint8_t>;
constexpr std::array<std::size_t, 7> UdpSizes{ 0, 32, 512, 1100, 4096, 32000, 60000 };

std::string json(std::string_view text)
{
    std::ostringstream out;
    out << '"';
    for (const unsigned char c : text)
        switch (c)
        {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 32)
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<unsigned>(c) << std::dec;
            else
                out << c;
        }
    out << '"';
    return out.str();
}

double seconds(Clock::time_point since)
{
    return std::chrono::duration<double>(Clock::now() - since).count();
}

[[noreturn]] void socket_error(std::string_view operation)
{
    throw std::runtime_error(std::string(operation) + ": " + std::strerror(errno));
}

class Socket
{
public:
    explicit Socket(int type) : fd_(::socket(AF_INET, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0))
    {
        if (fd_ < 0)
            socket_error("socket");
    }
    ~Socket() { ::close(fd_); }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    int fd() const { return fd_; }
    std::string endpoint() const
    {
        sockaddr_in address{};
        socklen_t length = sizeof(address);
        if (::getsockname(fd_, reinterpret_cast<sockaddr *>(&address), &length) < 0)
            socket_error("getsockname");
        std::array<char, INET_ADDRSTRLEN> text{};
        if (!::inet_ntop(AF_INET, &address.sin_addr, text.data(), text.size()))
            socket_error("inet_ntop");
        return "{\"address\":" + json(text.data()) + ",\"port\":" + std::to_string(ntohs(address.sin_port)) + "}";
    }

private:
    int fd_;
};

void wait_socket(int fd, short events, Clock::time_point deadline)
{
    for (;;)
    {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (remaining <= 0)
            throw std::runtime_error("socket operation timed out");
        pollfd item{ fd, events, 0 };
        const auto status = ::poll(&item, 1, static_cast<int>(std::min<std::int64_t>(remaining + 1, 2147483647)));
        if (status < 0 && errno == EINTR)
            continue;
        if (status < 0)
            socket_error("poll");
        if (status == 0)
            throw std::runtime_error("socket operation timed out");
        if (item.revents & POLLNVAL)
            throw std::runtime_error("socket descriptor became invalid");
        return;
    }
}

void connect(Socket &socket, const std::string &target, std::uint16_t port, Clock::time_point deadline)
{
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(port);
    if (::inet_pton(AF_INET, target.c_str(), &remote.sin_addr) != 1)
        throw std::runtime_error("target must be an IPv4 address");
    if (::connect(socket.fd(), reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0)
        return;
    if (errno != EINPROGRESS)
        socket_error("connect");
    wait_socket(socket.fd(), POLLOUT, deadline);
    int error = 0;
    socklen_t length = sizeof(error);
    if (::getsockopt(socket.fd(), SOL_SOCKET, SO_ERROR, &error, &length) < 0)
        socket_error("connect SO_ERROR");
    if (error)
    {
        errno = error;
        socket_error("connect completion");
    }
}

void send_all(int fd, const Bytes &data, Clock::time_point deadline)
{
    std::size_t offset = 0;
    while (offset != data.size())
    {
        const auto sent = ::send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            wait_socket(fd, POLLOUT, deadline);
            continue;
        }
        if (sent < 0)
            socket_error("send TCP");
        if (!sent)
            throw std::runtime_error("TCP send made no progress");
        offset += static_cast<std::size_t>(sent);
    }
}

ssize_t receive(int fd, std::uint8_t *buffer, std::size_t size, Clock::time_point deadline)
{
    for (;;)
    {
        const auto received = ::recv(fd, buffer, size, 0);
        if (received < 0 && errno == EINTR)
            continue;
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            wait_socket(fd, POLLIN, deadline);
            continue;
        }
        if (received < 0)
            socket_error("receive");
        return received;
    }
}

Bytes payload(std::size_t size, unsigned seed)
{
    Bytes bytes(size);
    std::uint32_t state = 0x6f912e83u ^ (seed * 0x9e3779b9u);
    for (auto &byte : bytes)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        byte = static_cast<std::uint8_t>(state);
    }
    return bytes;
}

struct Options
{
    std::string target, nonce;
    std::uint16_t http_port = 18082, tcp_port = 18084, udp_port = 18083;
    unsigned timeout = 15;
    std::optional<unsigned> uid;
    bool stress_large_udp = false;
    Clock::time_point deadline() const { return Clock::now() + std::chrono::seconds(timeout); }
};

unsigned number(std::string_view text, unsigned maximum, std::string_view field)
{
    unsigned value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value > maximum)
        throw std::runtime_error(std::string(field) + " is out of range");
    return value;
}

Options options(int argc, char **argv)
{
    Options out;
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view key = argv[i];
        if (key == "--stress-large-udp")
        {
            out.stress_large_udp = true;
            continue;
        }
        if (i + 1 == argc)
            throw std::runtime_error("each option requires a value");
        const std::string_view value = argv[++i];
        if (key == "--target") out.target = value;
        else if (key == "--expected-nonce") out.nonce = value;
        else if (key == "--http-port") out.http_port = static_cast<std::uint16_t>(number(value, 65535, key));
        else if (key == "--tcp-port") out.tcp_port = static_cast<std::uint16_t>(number(value, 65535, key));
        else if (key == "--udp-port") out.udp_port = static_cast<std::uint16_t>(number(value, 65535, key));
        else if (key == "--timeout-seconds") out.timeout = number(value, 120, key);
        else if (key == "--uid") out.uid = number(value, 2147483647, key);
        else throw std::runtime_error("unknown option: " + std::string(key));
    }
    in_addr address{};
    if (::inet_pton(AF_INET, out.target.c_str(), &address) != 1 || out.nonce.empty() || !out.http_port ||
        !out.tcp_port || !out.udp_port || !out.timeout)
        throw std::runtime_error("usage: flowtunnel_probe --target IPv4 --expected-nonce NONCE [--uid UID] [--timeout-seconds 15] [--stress-large-udp]");
    return out;
}

std::string health(const Options &args)
{
    const auto deadline = args.deadline();
    Socket socket(SOCK_STREAM);
    connect(socket, args.target, args.http_port, deadline);
    const auto local = socket.endpoint();
    const std::string request = "GET /health HTTP/1.1\r\nHost: " + args.target + "\r\nConnection: close\r\n\r\n";
    send_all(socket.fd(), Bytes(request.begin(), request.end()), deadline);
    std::string response;
    std::array<std::uint8_t, 1024> buffer{};
    for (;;)
    {
        const auto received = receive(socket.fd(), buffer.data(), buffer.size(), deadline);
        if (!received)
            break;
        response.append(reinterpret_cast<const char *>(buffer.data()), static_cast<std::size_t>(received));
        if (response.size() > 4096)
            throw std::runtime_error("health response exceeds fixture limit");
    }
    if (!response.starts_with("HTTP/1.0 200 ") && !response.starts_with("HTTP/1.1 200 "))
        throw std::runtime_error("health HTTP status is not 200");
    const auto body_start = response.find("\r\n\r\n");
    if (body_start == std::string::npos)
        throw std::runtime_error("health HTTP headers are incomplete");
    const auto body = response.substr(body_start + 4);
    const auto field = body.find("\"nonce\"");
    const auto colon = field == std::string::npos ? field : body.find(':', field + 7);
    const auto quote = colon == std::string::npos ? colon : body.find('"', colon + 1);
    const auto end = quote == std::string::npos ? quote : body.find('"', quote + 1);
    if (end == std::string::npos || body.substr(quote + 1, end - quote - 1) != args.nonce)
        throw std::runtime_error("health nonce does not match the expected Windows fixture");
    return "{\"nonce_checked\":true,\"nonce\":" + json(args.nonce) + ",\"local_endpoint\":" + local + "}";
}

std::string tcp_exchange(const Options &args, std::size_t size, unsigned seed)
{
    const auto deadline = args.deadline();
    Socket socket(SOCK_STREAM);
    connect(socket, args.target, args.tcp_port, deadline);
    const auto local = socket.endpoint();
    const auto expected = payload(size, seed);
    std::exception_ptr send_error;
    std::thread writer([&] {
        try
        {
            send_all(socket.fd(), expected, deadline);
            if (::shutdown(socket.fd(), SHUT_WR) < 0)
                socket_error("shutdown TCP send");
        }
        catch (...)
        {
            send_error = std::current_exception();
            ::shutdown(socket.fd(), SHUT_RDWR);
        }
    });
    std::size_t total = 0;
    std::exception_ptr receive_error;
    try
    {
        std::array<std::uint8_t, 65536> buffer{};
        for (;;)
        {
            const auto received = receive(socket.fd(), buffer.data(), buffer.size(), deadline);
            if (!received)
                break;
            const auto count = static_cast<std::size_t>(received);
            if (count > expected.size() - total || !std::equal(buffer.begin(), buffer.begin() + count, expected.begin() + total))
                throw std::runtime_error("TCP binary response mismatch or excess bytes");
            total += count;
        }
        if (total != expected.size())
            throw std::runtime_error("TCP EOF before the complete response");
    }
    catch (...)
    {
        receive_error = std::current_exception();
        ::shutdown(socket.fd(), SHUT_RDWR);
    }
    writer.join();
    if (send_error) std::rethrow_exception(send_error);
    if (receive_error) std::rethrow_exception(receive_error);
    return "{\"matched_bytes\":" + std::to_string(total) + ",\"eof\":true,\"send_shutdown\":\"SHUT_WR\",\"local_endpoint\":" + local + "}";
}

std::string udp_exchange(const Options &args, const std::vector<std::size_t> &sizes, unsigned rounds, unsigned seed)
{
    const auto deadline = args.deadline();
    Socket socket(SOCK_DGRAM);
    connect(socket, args.target, args.udp_port, deadline);
    const auto local = socket.endpoint();
    std::size_t datagrams = 0, total = 0;
    std::ostringstream packets;
    packets << '[';
    for (unsigned round = 0; round < rounds; ++round)
        for (const auto size : sizes)
        {
            const auto expected = payload(size, seed + static_cast<unsigned>(datagrams));
            for (;;)
            {
                const auto sent = ::send(socket.fd(), expected.data(), expected.size(), MSG_NOSIGNAL);
                if (sent < 0 && errno == EINTR)
                    continue;
                if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                {
                    wait_socket(socket.fd(), POLLOUT, deadline);
                    continue;
                }
                if (sent < 0)
                    socket_error("send UDP size=" + std::to_string(size));
                if (static_cast<std::size_t>(sent) != expected.size())
                    throw std::runtime_error("partial UDP send");
                break;
            }
            std::array<std::uint8_t, 65536> response{};
            ssize_t received;
            try { received = receive(socket.fd(), response.data(), response.size(), deadline); }
            catch (const std::exception &error)
            {
                throw std::runtime_error("UDP size=" + std::to_string(size) + " received_datagrams=" +
                                         std::to_string(datagrams) + " source=" + local + ": " + error.what());
            }
            if (static_cast<std::size_t>(received) != expected.size() || !std::equal(expected.begin(), expected.end(), response.begin()))
                throw std::runtime_error("UDP datagram mismatch size=" + std::to_string(size));
            if (datagrams) packets << ',';
            packets << "{\"round\":" << round + 1 << ",\"size\":" << size << ",\"matched\":true}";
            ++datagrams;
            total += size;
        }
    packets << ']';
    return "{\"matched_datagrams\":" + std::to_string(datagrams) + ",\"matched_bytes\":" + std::to_string(total) +
           ",\"local_endpoint\":" + local + ",\"packets\":" + packets.str() + "}";
}

template <typename Action> std::string concurrent(Action action)
{
    std::array<std::future<std::string>, 4> jobs;
    for (unsigned i = 0; i < jobs.size(); ++i)
        jobs[i] = std::async(std::launch::async, action, i);
    std::ostringstream out;
    std::exception_ptr failure;
    out << '[';
    for (unsigned i = 0; i < jobs.size(); ++i)
        try
        {
            const auto detail = jobs[i].get();
            if (i) out << ',';
            out << detail;
        }
        catch (...)
        {
            if (!failure) failure = std::current_exception();
        }
    if (failure) std::rethrow_exception(failure);
    out << ']';
    return out.str();
}

struct Case
{
    std::string name, detail, error;
    bool passed = false;
    double elapsed{};
};
} // namespace

int main(int argc, char **argv)
{
    const auto started = Clock::now();
    try
    {
        const auto args = options(argc, argv);
        const auto caller_uid = ::getuid();
        if (args.uid && *args.uid != caller_uid)
        {
            if (caller_uid != 0)
                throw std::runtime_error("--uid requires root when changing identity");
            const gid_t internet_group = 3003;
            if (::setgroups(1, &internet_group) < 0 || ::setgid(static_cast<gid_t>(*args.uid)) < 0 ||
                ::setuid(static_cast<uid_t>(*args.uid)) < 0)
                socket_error("drop probe identity");
        }
        std::vector<Case> cases;
        auto run = [&](std::string name, auto action) {
            Case item;
            item.name = std::move(name);
            const auto before = Clock::now();
            try { item.detail = action(); item.passed = true; }
            catch (const std::exception &error) { item.error = error.what(); }
            item.elapsed = seconds(before);
            cases.push_back(std::move(item));
        };
        run("windows_fixture_health", [&] { return health(args); });
        run("tcp_concurrent_binary_streams", [&] {
            return concurrent([&](unsigned i) { return tcp_exchange(args, 1024 * 1024, i + 1); });
        });
        run("tcp_half_close_response", [&] { return tcp_exchange(args, 131071, 7); });
        run("udp_datagram_sizes", [&] { return udp_exchange(args, { UdpSizes.begin(), UdpSizes.end() }, 1, 100); });
        run("udp_independent_sessions", [&] {
            return concurrent([&](unsigned i) { return udp_exchange(args, { 32, 512, 1100, 4096 }, 2, 1000 + i * 100); });
        });
        if (args.stress_large_udp)
            run("udp_concurrent_large_datagrams", [&] {
                return concurrent([&](unsigned i) { return udp_exchange(args, { 32, 4096, 32000, 60000 }, 2, 2000 + i * 100); });
            });
        const auto passed = std::count_if(cases.begin(), cases.end(), [](const Case &item) { return item.passed; });
        const bool success = static_cast<std::size_t>(passed) == cases.size();
        std::cout << std::fixed << std::setprecision(6) << "{\"success\":" << (success ? "true" : "false")
                  << ",\"target\":" << json(args.target) << ",\"caller_uid\":" << caller_uid << ",\"uid\":" << ::getuid()
                  << ",\"euid\":" << ::geteuid() << ",\"gid\":" << ::getgid() << ",\"seconds\":" << seconds(started)
                  << ",\"passed_cases\":" << passed << ",\"total_cases\":" << cases.size() << ",\"cases\":[";
        for (std::size_t i = 0; i < cases.size(); ++i)
        {
            const auto &item = cases[i];
            if (i) std::cout << ',';
            std::cout << "{\"name\":" << json(item.name) << ",\"passed\":" << (item.passed ? "true" : "false")
                      << ",\"seconds\":" << item.elapsed;
            if (item.passed) std::cout << ",\"details\":" << item.detail;
            else std::cout << ",\"error\":" << json(item.error);
            std::cout << '}';
        }
        std::cout << "]}\n";
        return success ? 0 : 1;
    }
    catch (const std::exception &error)
    {
        std::cout << "{\"success\":false,\"error\":" << json(error.what()) << "}\n";
        return 1;
    }
}
