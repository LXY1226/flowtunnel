#pragma once

#include <asio.hpp>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>

namespace ft {

struct Counters
{
    std::atomic<std::uint64_t> up{}, down{};
};

class Traffic : public std::enable_shared_from_this<Traffic>
{
    struct Entry
    {
        std::string source, target, transport;
        Counters bytes;
    };
    std::mutex mutex;
    std::uint64_t next_id = 0, closed_up = 0, closed_down = 0;
    std::map<std::uint64_t, Entry> active;
    std::string snapshot(std::int64_t elapsed_ms);

public:
    void start(asio::io_context &io);
    std::shared_ptr<Counters> track(asio::ip::address_v4 source, std::uint16_t source_port,
                                    asio::ip::address_v4 target, std::uint16_t target_port, const char *transport);
};

} // namespace ft
