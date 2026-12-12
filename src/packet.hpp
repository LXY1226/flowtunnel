#pragma once

#include "protocol.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

namespace ft {

inline constexpr std::uint8_t Fin = 1;
inline constexpr std::uint8_t Syn = 2;
inline constexpr std::uint8_t Rst = 4;
inline constexpr std::uint8_t Psh = 8;
inline constexpr std::uint8_t Ack = 16;
inline constexpr std::uint32_t FakeWindowBytes = 1024 * 1024;
inline constexpr std::uint8_t FakeWindowScale = 8;
inline constexpr std::size_t FragmentHeader = 13;
inline constexpr std::size_t MaxDatagram = 65507;

struct Packet
{
    Bytes bytes;
    std::size_t ip_len = 0;
    std::size_t transport_len = 0;
    std::uint8_t protocol = 0;
    std::uint8_t flags = 0;
    std::uint32_t src = 0;
    std::uint32_t dst = 0;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    std::uint16_t fragment = 0;
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;

    static Packet parse(Bytes bytes);
    std::span<const std::uint8_t> payload() const;
    bool has_marker() const;
    std::optional<std::uint16_t> maximum_segment_size() const;
    void reflect(std::uint16_t port, bool reverse);
};

Bytes
tcp_packet(
    std::uint32_t src,
    std::uint32_t dst,
    std::uint16_t src_port,
    std::uint16_t dst_port,
    std::uint32_t seq,
    std::uint32_t ack,
    std::uint8_t flags,
    std::span<const std::uint8_t> payload,
    bool marker = false,
    std::uint16_t mss = 1460);
Bytes
udp_packet(
    std::uint32_t src,
    std::uint32_t dst,
    std::uint16_t src_port,
    std::uint16_t dst_port,
    std::span<const std::uint8_t> payload);

class IPReassembler
{
public:
    std::optional<Bytes> add(const Packet &packet);

private:
    struct Part
    {
        std::size_t offset;
        Bytes data;
    };
    struct Group
    {
        Bytes header;
        std::vector<Part> parts;
        std::optional<std::size_t> end;
        std::size_t size = 0;
        std::chrono::steady_clock::time_point created;
    };
    using Identity = std::tuple<std::uint32_t, std::uint32_t, std::uint8_t, std::uint16_t>;
    std::map<Identity, Group> groups_;
    std::size_t size_ = 0;
};

class DatagramAssembler
{
public:
    static constexpr std::size_t MaxGroups = 1024;
    static constexpr std::size_t MaxBufferedBytes = 4u << 20;
    struct Statistics
    {
        std::size_t groups = 0, bytes = 0, peak_groups = 0, peak_bytes = 0;
        std::uint64_t slot_evictions = 0, byte_evictions = 0, expired = 0;
    };

    DatagramAssembler() = default;
    DatagramAssembler(const DatagramAssembler &) = delete;
    DatagramAssembler &operator=(const DatagramAssembler &) = delete;
    std::optional<Bytes> add(std::span<const std::uint8_t> fragment);
    Statistics statistics() const;

private:
    struct Part
    {
        std::size_t offset;
        Bytes data;
    };
    struct Group
    {
        std::uint64_t id;
        std::size_t total;
        std::vector<Part> parts;
        std::size_t size = 0;
        std::chrono::steady_clock::time_point created;
    };
    using Groups = std::list<Group>;
    void erase_group(Groups::iterator group);
    Groups groups_;
    std::map<std::uint64_t, Groups::iterator> by_id_;
    std::size_t size_ = 0;
    Statistics statistics_;
};

std::vector<Bytes>
split_datagram(std::span<const std::uint8_t> payload, std::uint64_t id, std::size_t chunk);

} // namespace ft
