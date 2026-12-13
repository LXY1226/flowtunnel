#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {
void
require(bool condition, std::string_view message)
{
    if (!condition)
        throw std::runtime_error(std::string(message));
}

template <typename Function>
void
reject(Function &&function, std::string_view message)
{
    try
    {
        function();
    }
    catch (const std::runtime_error &)
    {
        return;
    }
    throw std::runtime_error(std::string(message));
}

ft::Key
key(std::uint8_t value)
{
    ft::Key result{};
    result.fill(value);
    return result;
}

ft::Bytes
bytes(std::string_view value)
{
    return ft::Bytes(value.begin(), value.end());
}

std::uint64_t
counter(std::span<const std::uint8_t> record)
{
    require(record.size() >= 8, "record counter is truncated");
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < 8; ++i)
        result = (result << 8) | record[i];
    return result;
}

struct Sessions
{
    std::shared_ptr<ft::Session> client;
    std::shared_ptr<ft::Session> server;
};

Sessions
sessions()
{
    const auto psk = key(0x63);
    const ft::DatagramId id{};
    const auto hello = ft::new_datagram_hello(psk, ft::DatagramOperation::Open, 3389, id, 1);
    const auto accepted = ft::accept_datagram_hello(psk, hello);
    return { ft::datagram_client_session(psk, hello, accepted.response), accepted.session };
}

ft::Bytes
seal(ft::Session &session, std::string_view text)
{
    return session.seal(bytes(text));
}

void
open(ft::Session &session, std::span<const std::uint8_t> record, std::string_view text)
{
    require(session.open(record) == bytes(text), "decrypted plaintext differs from the sent record");
}

void
handshake_authenticates_transcript()
{
    const auto psk = key(0x22);
    constexpr auto mode = ft::Mode::Stream;
    const auto hello = ft::new_client_hello(psk, mode, 445);
    require(hello.size() == ft::HelloSize, "hello has the wrong wire size");
    const auto info = ft::verify_client_hello(psk, hello);
    require(info.mode == mode && info.port == 445, "hello mode or destination port was changed");
    reject([&] { ft::verify_client_hello(key(0x23), hello); }, "hello accepted with the wrong PSK");
    for (const auto offset : std::array<std::size_t, 7>{ 0, 4, 5, 6, 7, 8, hello.size() - 1 })
    {
        auto altered = hello;
        altered[offset] ^= 1;
        reject([&] { ft::verify_client_hello(psk, altered); }, "altered hello was authenticated");
    }
    const auto accepted = ft::accept_client_hello(psk, hello);
    require(accepted.response.size() == ft::ResponseSize, "response has the wrong wire size");
    require(
        ft::client_session(psk, hello, accepted.response) != nullptr, "valid response did not establish a session");
    reject(
        [&] { ft::client_session(key(0x23), hello, accepted.response); }, "response accepted with the wrong PSK");
    for (const auto offset : std::array<std::size_t, 3>{ 0, 31, accepted.response.size() - 1 })
    {
        auto altered = accepted.response;
        altered[offset] ^= 1;
        reject([&] { ft::client_session(psk, hello, altered); }, "altered response was authenticated");
    }
    const auto other_hello = ft::new_client_hello(psk, mode, 445);
    reject(
        [&] { ft::client_session(psk, other_hello, accepted.response); },
        "response accepted for another client transcript");
}

void
handshake_rejects_malformed_input()
{
    const auto psk = key(0x41);
    for (const auto value : { 0, 2, 4, 255 })
        reject([&] { ft::new_client_hello(psk, static_cast<ft::Mode>(value), 22); }, "invalid transport mode accepted");
    for (const std::uint16_t port : std::array<std::uint16_t, 2>{ 0, 53 })
    {
        auto request = ft::new_client_hello(psk, ft::DatagramOverTcp, port);
        const auto info = ft::verify_client_hello(psk, request);
        require(info.mode == ft::DatagramOverTcp && info.port == port, "incorrect UDP-over-TCP hello");
        request[4] = ft::Stream;
        reject([&] { ft::verify_client_hello(psk, request); }, "unauthenticated transport mode change accepted");
    }
    reject([&] { ft::new_client_hello(psk, ft::Mode::Stream, 0); }, "destination port zero accepted");
    const auto hello = ft::new_client_hello(psk, ft::Mode::Stream, 22);
    auto extended_hello = hello;
    extended_hello.push_back(0);
    const auto hello_span = std::span<const std::uint8_t>(hello);
    for (const auto invalid : { std::span<const std::uint8_t>{},
                                hello_span.first(hello.size() - 1),
                                std::span<const std::uint8_t>(extended_hello) })
    {
        reject([&] { ft::verify_client_hello(psk, invalid); }, "malformed hello accepted by verifier");
        reject([&] { ft::accept_client_hello(psk, invalid); }, "malformed hello established a server session");
    }
    const auto accepted = ft::accept_client_hello(psk, hello);
    auto extended_response = accepted.response;
    extended_response.push_back(0);
    const auto response_span = std::span<const std::uint8_t>(accepted.response);
    for (const auto invalid : { std::span<const std::uint8_t>{},
                                response_span.first(accepted.response.size() - 1),
                                std::span<const std::uint8_t>(extended_response) })
        reject([&] { ft::client_session(psk, hello, invalid); }, "malformed response established a client session");
}

void
duplex_keys_and_replay()
{
    const auto pair = sessions();
    const auto request = seal(*pair.client, "same plaintext");
    const auto response = seal(*pair.server, "same plaintext");
    require(request != response, "opposite directions reused ciphertext");
    require(counter(request) == 1 && counter(response) == 1, "initial record counter is not one");
    reject([&] { pair.client->open(request); }, "client accepted its own outbound record");
    open(*pair.server, request, "same plaintext");
    open(*pair.client, response, "same plaintext");
    reject([&] { pair.server->open(request); }, "replayed client record accepted");
    reject([&] { pair.client->open(response); }, "replayed server record accepted");
}

void
replay_window_accepts_reordering()
{
    const auto pair = sessions();
    std::vector<ft::Bytes> records;
    records.reserve(1030);
    for (std::size_t i = 0; i < 1030; ++i)
        records.push_back(seal(*pair.client, "datagram"));
    open(*pair.server, records[1029], "datagram");
    open(*pair.server, records[6], "datagram");
    open(*pair.server, records[999], "datagram");
    reject([&] { pair.server->open(records[5]); }, "record outside the 1024-counter window accepted");
    reject([&] { pair.server->open(records[6]); }, "reordered duplicate accepted");
    open(*pair.server, records[7], "datagram");
}

void
authentication_failure_preserves_replay_state()
{
    const auto pair = sessions();
    const auto record = seal(*pair.client, "valid after forgery");
    auto forged = record;
    std::fill_n(forged.begin(), 8, std::numeric_limits<std::uint8_t>::max());
    reject([&] { pair.server->open(forged); }, "forged high counter authenticated");
    auto corrupt = record;
    corrupt.back() ^= 1;
    reject([&] { pair.server->open(corrupt); }, "corrupt authentication tag accepted");
    const auto record_span = std::span<const std::uint8_t>(record);
    for (const auto invalid :
         { std::span<const std::uint8_t>{}, record_span.first(7), record_span.first(record.size() - 1) })
        reject([&] { pair.server->open(invalid); }, "truncated record authenticated");
    open(*pair.server, record, "valid after forgery");
}

void
replay_window_moves_across_word_boundaries()
{
    const auto pair = sessions();
    std::vector<ft::Bytes> records;
    records.reserve(1200);
    for (std::size_t i = 0; i < 1200; ++i)
        records.push_back(seal(*pair.client, "moving window"));
    std::vector<std::size_t> seen;
    for (const auto value :
         std::array<std::size_t, 13>{ 1, 2, 64, 65, 128, 129, 511, 512, 513, 1024, 1025, 1100, 1200 })
    {
        open(*pair.server, records[value - 1], "moving window");
        seen.push_back(value);
        for (const auto previous : seen)
            reject([&] { pair.server->open(records[previous - 1]); }, "moving window forgot a seen record");
    }
    open(*pair.server, records[176], "moving window");
    reject([&] { pair.server->open(records[175]); }, "record outside the moved window accepted");
}

void
reconnect_uses_independent_keys()
{
    const auto first = sessions();
    const auto second = sessions();
    const auto first_record = seal(*first.client, "same plaintext");
    const auto second_record = seal(*second.client, "same plaintext");
    require(first_record != second_record, "reconnected sessions reused ciphertext");
    reject([&] { second.server->open(first_record); }, "old-session ciphertext accepted after reconnect");
    reject([&] { first.server->open(second_record); }, "new-session ciphertext accepted in an old session");
    open(*first.server, first_record, "same plaintext");
    open(*second.server, second_record, "same plaintext");
}

void
concurrent_seal_allocates_unique_counters()
{
    const auto pair = sessions();
    constexpr std::size_t count = 128;
    std::vector<ft::Bytes> records(count);
    std::exception_ptr failure;
    std::mutex failure_mutex;
    {
        std::vector<std::jthread> threads;
        threads.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
        {
            threads.emplace_back([&, i] {
                try
                {
                    records[i] = seal(*pair.client, "concurrent datagram");
                }
                catch (...)
                {
                    std::lock_guard lock(failure_mutex);
                    if (!failure)
                        failure = std::current_exception();
                }
            });
        }
    }
    if (failure)
        std::rethrow_exception(failure);
    std::set<std::uint64_t> seen;
    for (const auto &record : records)
    {
        require(seen.insert(counter(record)).second, "concurrent seal reused a record counter");
        open(*pair.server, record, "concurrent datagram");
    }
    require(seen.size() == count, "concurrent seal lost records");
}

void
empty_records_require_authentication()
{
    auto pair = sessions();
    const auto empty = pair.client->seal(ft::Bytes{});
    require(empty.size() == ft::RecordOverhead, "empty record has unexpected wire size");
    auto altered = empty;
    altered.back() ^= 1;
    reject([&] { pair.server->open(altered); }, "empty record with invalid authentication tag was accepted");
    auto forged = empty;
    std::fill_n(forged.begin(), 8, std::uint8_t{ 0xff });
    reject([&] { pair.server->open(forged); }, "empty forged counter bypassed authentication");
    require(pair.server->open(empty).empty(), "valid empty record failed after unauthenticated counters");
    open(*pair.server, seal(*pair.client, "next record"), "next record");
}

void
authenticated_replays_preserve_receive_state()
{
    const auto replay = [](ft::Session &receiver, const ft::Bytes &record) {
        try
        {
            receiver.open(record);
        }
        catch (const ft::ReplayError &)
        {
            return;
        }
        throw std::runtime_error("authenticated replay did not produce ReplayError");
    };
    const auto unauthenticated = [](ft::Session &receiver, const ft::Bytes &record) {
        try
        {
            receiver.open(record);
        }
        catch (const ft::ReplayError &)
        {
            throw std::runtime_error("unauthenticated record was classified as an authenticated replay");
        }
        catch (const std::runtime_error &)
        {
            return;
        }
        throw std::runtime_error("unauthenticated record was accepted");
    };

    auto pair = sessions();
    const auto first = seal(*pair.client, "first");
    open(*pair.server, first, "first");
    replay(*pair.server, first);
    auto altered = first;
    altered.back() ^= 1;
    unauthenticated(*pair.server, altered);
    open(*pair.server, seal(*pair.client, "second"), "second");

    auto window = sessions();
    std::vector<ft::Bytes> records;
    for (std::size_t i = 0; i < 1026; ++i)
        records.push_back(seal(*window.client, "window"));
    open(*window.server, records.back(), "window");
    replay(*window.server, records.front());
    auto expired = records.front();
    expired.back() ^= 1;
    unauthenticated(*window.server, expired);
    auto seen = records.back();
    seen.back() ^= 1;
    unauthenticated(*window.server, seen);
    replay(*window.server, records.back());
    open(*window.server, records[1024], "window");
    open(*window.server, seal(*window.client, "after errors"), "after errors");
}

void
datagram_handshake_authenticates_transcript()
{
    const auto psk = key(0x35);
    ft::DatagramId id{};
    for (std::size_t i = 0; i < id.size(); ++i)
        id[i] = static_cast<std::uint8_t>(i + 1);
    for (const auto operation : { ft::DatagramOperation::Open, ft::DatagramOperation::Resume })
    {
        const std::uint64_t generation = operation == ft::DatagramOperation::Open ? 1 : 0x0102030405060708;
        const auto hello = ft::new_datagram_hello(psk, operation, 3389, id, generation);
        require(hello.size() == ft::DatagramHelloSize, "datagram hello has the wrong wire size");
        require(hello[5] == 0 && hello[6] == 0x0d && hello[7] == 0x3d, "datagram port or reserved byte differs");
        require(counter(std::span(hello).subspan(24, 8)) == generation, "datagram generation is not big endian");
        const auto info = ft::verify_datagram_hello(psk, hello);
        require(
            info.operation == operation && info.port == 3389 && info.id == id && info.generation == generation,
            "datagram request fields were changed");
        reject([&] { ft::verify_datagram_hello(key(0x36), hello); }, "datagram hello accepted with the wrong PSK");
        for (std::size_t offset = 0; offset < hello.size(); ++offset)
        {
            auto altered = hello;
            altered[offset] ^= 1;
            reject([&] { ft::verify_datagram_hello(psk, altered); }, "altered datagram hello was authenticated");
        }
        const auto accepted = ft::accept_datagram_hello(psk, hello);
        require(accepted.response.size() == ft::ResponseSize, "datagram response has the wrong wire size");
        const auto client = ft::datagram_client_session(psk, hello, accepted.response);
        open(*accepted.session, seal(*client, "datagram request"), "datagram request");
        open(*client, seal(*accepted.session, "datagram response"), "datagram response");
        reject(
            [&] { ft::datagram_client_session(key(0x36), hello, accepted.response); },
            "datagram response accepted with the wrong PSK");
        for (std::size_t offset = 0; offset < accepted.response.size(); ++offset)
        {
            auto altered = accepted.response;
            altered[offset] ^= 1;
            reject(
                [&] { ft::datagram_client_session(psk, hello, altered); },
                "altered datagram response was authenticated");
        }
        const auto other_hello = ft::new_datagram_hello(psk, operation, 3389, id, generation);
        require(
            !std::equal(hello.begin() + 32, hello.begin() + 64, other_hello.begin() + 32),
            "new datagram path reused the client nonce");
        reject(
            [&] { ft::datagram_client_session(psk, other_hello, accepted.response); },
            "replayed datagram response accepted for a fresh client nonce");
        const auto other_accept = ft::accept_datagram_hello(psk, hello);
        require(
            !std::equal(accepted.response.begin(), accepted.response.begin() + 32, other_accept.response.begin()),
            "new datagram acceptance reused the server nonce");
        const auto other_client = ft::datagram_client_session(psk, hello, other_accept.response);
        const auto other_record = seal(*other_client, "different response key");
        reject([&] { accepted.session->open(other_record); }, "different server nonce reused the path key");
        open(*other_accept.session, other_record, "different response key");
        reject([&] { ft::verify_client_hello(psk, hello); }, "stream verifier accepted a datagram hello");
        reject(
            [&] { ft::client_session(psk, hello, accepted.response); },
            "stream session accepted a datagram transcript");
    }
}

void
datagram_handshake_rejects_malformed_input()
{
    const auto psk = key(0x41);
    const ft::DatagramId id{};
    for (const auto value : { 0, 3, 255 })
        reject(
            [&] { ft::new_datagram_hello(psk, static_cast<ft::DatagramOperation>(value), 22, id, 1); },
            "invalid datagram operation accepted");
    reject(
        [&] { ft::new_datagram_hello(psk, ft::DatagramOperation::Open, 0, id, 1); },
        "datagram destination port zero accepted");
    for (const auto generation : { std::uint64_t{ 0 }, std::uint64_t{ 2 }, std::numeric_limits<std::uint64_t>::max() })
        reject(
            [&] { ft::new_datagram_hello(psk, ft::DatagramOperation::Open, 22, id, generation); },
            "OPEN accepted a generation other than one");
    for (const auto generation : { std::uint64_t{ 0 }, std::uint64_t{ 1 } })
        reject(
            [&] { ft::new_datagram_hello(psk, ft::DatagramOperation::Resume, 22, id, generation); },
            "RESUME accepted generation zero or one");
    const auto hello = ft::new_datagram_hello(psk, ft::DatagramOperation::Open, 22, id, 1);
    auto extended_hello = hello;
    extended_hello.push_back(0);
    const auto hello_span = std::span<const std::uint8_t>(hello);
    for (const auto invalid : { std::span<const std::uint8_t>{},
                                hello_span.first(hello.size() - 1),
                                std::span<const std::uint8_t>(extended_hello) })
    {
        reject([&] { ft::verify_datagram_hello(psk, invalid); }, "malformed datagram hello verified");
        reject([&] { ft::accept_datagram_hello(psk, invalid); }, "malformed datagram hello established a session");
    }
    const auto accepted = ft::accept_datagram_hello(psk, hello);
    auto extended_response = accepted.response;
    extended_response.push_back(0);
    const auto response_span = std::span<const std::uint8_t>(accepted.response);
    for (const auto invalid : { std::span<const std::uint8_t>{},
                                response_span.first(accepted.response.size() - 1),
                                std::span<const std::uint8_t>(extended_response) })
        reject(
            [&] { ft::datagram_client_session(psk, hello, invalid); },
            "malformed datagram response established a session");
    const auto stream_hello = ft::new_client_hello(psk, ft::Mode::Stream, 22);
    const auto stream_accept = ft::accept_client_hello(psk, stream_hello);
    reject([&] { ft::accept_datagram_hello(psk, stream_hello); }, "datagram acceptor accepted FT01 stream hello");
    reject(
        [&] { ft::datagram_client_session(psk, hello, stream_accept.response); },
        "stream response accepted in the datagram protocol");

    // This FT01 Datagram fixture has a valid v1 HMAC under this test's PSK.
    ft::Bytes legacy(ft::HelloSize);
    std::copy_n("FT01", 4, legacy.begin());
    legacy[4] = 2;
    legacy[6] = 0x0d;
    legacy[7] = 0x3d;
    constexpr std::array<std::uint8_t, 32> mac{
        0x88, 0x55, 0x38, 0xf1, 0xd2, 0x20, 0x06, 0xdd, 0xe8, 0xa4, 0xe5, 0x76, 0x91, 0x69, 0x59, 0x40,
        0xd9, 0x6f, 0x64, 0x47, 0x5b, 0x08, 0xfd, 0xd9, 0xa0, 0x1c, 0x69, 0xc6, 0x78, 0x1d, 0x9a, 0x94
    };
    std::copy(mac.begin(), mac.end(), legacy.begin() + 40);
    reject([&] { ft::verify_client_hello(psk, legacy); }, "legacy FT01 Datagram hello verified");
    reject([&] { ft::accept_client_hello(psk, legacy); }, "legacy FT01 Datagram established a server session");
    reject([&] { ft::accept_datagram_hello(psk, legacy); }, "FTD2 acceptor accepted legacy FT01 Datagram");
}

void
datagram_paths_have_independent_keys_and_replay_windows()
{
    const auto psk = key(0x73);
    const ft::DatagramId id{};
    const auto old_hello = ft::new_datagram_hello(psk, ft::DatagramOperation::Open, 3389, id, 1);
    const auto new_hello = ft::new_datagram_hello(psk, ft::DatagramOperation::Resume, 3389, id, 2);
    const auto old_accept = ft::accept_datagram_hello(psk, old_hello);
    const auto new_accept = ft::accept_datagram_hello(psk, new_hello);
    const auto old_client = ft::datagram_client_session(psk, old_hello, old_accept.response);
    const auto new_client = ft::datagram_client_session(psk, new_hello, new_accept.response);
    const auto old_first = seal(*old_client, "same path plaintext");
    const auto new_first = seal(*new_client, "same path plaintext");
    require(counter(old_first) == 1 && counter(new_first) == 1, "new path did not reset its own counter");
    require(old_first != new_first, "new path reset counters under the same key");
    reject([&] { old_accept.session->open(new_first); }, "new-path record accepted on the old path");
    reject([&] { new_accept.session->open(old_first); }, "old-path record accepted on the new path");
    for (std::size_t i = 0; i < 1100; ++i)
        open(*old_accept.session, seal(*old_client, "old fast path"), "old fast path");
    open(*new_accept.session, new_first, "same path plaintext");
    reject([&] { new_accept.session->open(new_first); }, "new-path counter duplicate accepted");
    reject([&] { old_accept.session->open(old_first); }, "old-path replay window did not advance");
    open(*new_client, seal(*new_accept.session, "slow path ready"), "slow path ready");
    reject(
        [&] { ft::datagram_client_session(psk, new_hello, old_accept.response); },
        "old response accepted after logical-session generation changed");
}
} // namespace

void
test_protocol()
{
    handshake_authenticates_transcript();
    handshake_rejects_malformed_input();
    duplex_keys_and_replay();
    replay_window_accepts_reordering();
    authentication_failure_preserves_replay_state();
    replay_window_moves_across_word_boundaries();
    reconnect_uses_independent_keys();
    concurrent_seal_allocates_unique_counters();
    empty_records_require_authentication();
    authenticated_replays_preserve_receive_state();
    datagram_handshake_authenticates_transcript();
    datagram_handshake_rejects_malformed_input();
    datagram_paths_have_independent_keys_and_replay_windows();
}
