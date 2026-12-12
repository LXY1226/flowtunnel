#pragma once

#include "protocol.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#    define NOMINMAX
#endif
#include <windows.h>
#include <windivert.h>
#endif

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace ft {

#ifdef _WIN32
using PacketAddress = WINDIVERT_ADDRESS;
#else
namespace detail {
struct QueueVerdict;
}

struct PacketAddress
{
    enum class Origin
    {
        Application,
        Transport
    };
    bool Outbound = false;
    Origin origin = Origin::Application;

private:
    std::shared_ptr<detail::QueueVerdict> verdict_;
    friend class Divert;
};
#endif

struct Captured
{
    Bytes bytes;
    PacketAddress address{};
};

class Divert
{
public:
#ifdef _WIN32
    Divert(const std::string &filter, std::int16_t priority, bool send_only = false);
#else
    Divert(std::uint32_t virtual_ip, std::uint32_t tun_address, const std::vector<std::string> &lan_interfaces = {});
    explicit Divert(bool send_only);
    void add_flow(std::uint32_t local, std::uint32_t remote, std::uint16_t local_port, std::uint16_t remote_port);
    void remove_flow(std::uint32_t local, std::uint32_t remote, std::uint16_t local_port, std::uint16_t remote_port);
#endif
    ~Divert();
    Divert(const Divert &) = delete;
    Divert &operator=(const Divert &) = delete;
    Divert(Divert &&other) noexcept;
    Divert &operator=(Divert &&other) noexcept;

    Captured recv(std::span<std::uint8_t> buffer);
    void send(std::span<std::uint8_t> bytes, PacketAddress address);
    // Shutdown receive, join its reader, then close the handle.
    void shutdown_recv();
    void close() noexcept;

private:
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    struct Impl;
    std::unique_ptr<Impl> impl_;
#endif
};

} // namespace ft
