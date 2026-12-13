#include "traffic.hpp"

#include <chrono>
#include <cstdio>
#include <sstream>

namespace ft {

std::shared_ptr<Counters>
Traffic::track(asio::ip::address_v4 source, std::uint16_t source_port,
               asio::ip::address_v4 target, std::uint16_t target_port, const char *transport)
{
    std::unique_lock lock(mutex);
    const auto id = ++next_id;
    auto &entry = active[id];
    entry.source = source.to_string() + ":" + std::to_string(source_port);
    entry.target = target.to_string() + ":" + std::to_string(target_port);
    entry.transport = transport;
    lock.unlock();

    // Retire a flow and transfer its totals in the same snapshot boundary.
    return { &entry.bytes, [self = shared_from_this(), id](Counters *bytes) {
        std::lock_guard guard(self->mutex);
        self->closed_up += bytes->up.load();
        self->closed_down += bytes->down.load();
        self->active.erase(id);
    } };
}

std::string
Traffic::snapshot(std::int64_t elapsed_ms)
{
    std::ostringstream out;
    out << "\nFT_STATS {\"elapsed_ms\":" << elapsed_ms << ",\"connections\":[";
    std::lock_guard lock(mutex);
    auto up = closed_up, down = closed_down;
    for (const auto &[id, entry] : active)
    {
        const auto sent = entry.bytes.up.load(), received = entry.bytes.down.load();
        up += sent;
        down += received;
        if (id != active.begin()->first)
            out << ',';
        out << "{\"id\":" << id << ",\"source\":\"" << entry.source << "\",\"target\":\"" << entry.target
            << "\",\"transport\":\"" << entry.transport << "\",\"up\":" << sent << ",\"down\":" << received << '}';
    }
    out << "],\"up\":" << up << ",\"down\":" << down << "}\n";
    return out.str();
}

void
Traffic::start(asio::io_context &io)
{
    asio::co_spawn(io, [self = shared_from_this()]() -> asio::awaitable<void> {
        using namespace std::chrono;
        const auto start = steady_clock::now();
        asio::steady_timer timer(co_await asio::this_coro::executor);
        for (;;)
        {
            timer.expires_after(seconds(1));
            co_await timer.async_wait(asio::use_awaitable);
            auto line = self->snapshot(duration_cast<milliseconds>(steady_clock::now() - start).count());
            std::fwrite(line.data(), 1, line.size(), stdout);
            std::fflush(stdout);
        }
    }, asio::detached);
}

} // namespace ft
