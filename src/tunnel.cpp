#include "tunnel.hpp"
#include "divert.hpp"
#include "datagram_ack.hpp"
#include "packet.hpp"
#include "stream.hpp"
#include "android_network.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <optional>
#include <thread>
#include <tuple>
#include <asio/experimental/awaitable_operators.hpp>
#ifdef _WIN32
#include <iphlpapi.h>
#include <netioapi.h>
#else
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace ft {
using asio::ip::tcp;
using asio::ip::udp;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
namespace {
uint32_t
random32()
{
    uint32_t value;
    random_bytes({ reinterpret_cast<uint8_t *>(&value), sizeof(value) });
    return value;
}
uint16_t
be16(std::span<const uint8_t> b)
{
    return static_cast<uint16_t>((b[0] << 8) | b[1]);
}
uint64_t
be64(std::span<const uint8_t> b)
{
    uint64_t n = 0;
    for (auto v : b.first(8))
        n = (n << 8) | v;
    return n;
}
void
put16(Bytes &b, size_t offset, uint16_t n)
{
    b[offset] = static_cast<uint8_t>(n >> 8);
    b[offset + 1] = static_cast<uint8_t>(n);
}
void
put64(Bytes &b, size_t offset, uint64_t n)
{
    for (size_t i = 0; i < 8; i++)
        b[offset + 7 - i] = static_cast<uint8_t>(n >> (i * 8));
}
#ifndef _WIN32
void
destination(Packet &packet, uint32_t ip)
{
    packet.dst = ip;
    for (size_t i = 0; i < 4; ++i)
        packet.bytes[16 + i] = static_cast<uint8_t>(ip >> (24 - i * 8));
}
#endif
bool
prefix(std::span<const uint8_t> b, std::string_view s)
{
    return b.size() >= s.size() && std::equal(s.begin(), s.end(), b.begin());
}
Bytes
prefixed(std::string_view prefix, std::span<const uint8_t> body)
{
    Bytes b(prefix.begin(), prefix.end());
    b.insert(b.end(), body.begin(), body.end());
    return b;
}
std::string
hex_id(const DatagramId &id)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(id.size() * 2);
    for (auto byte : id)
    {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}
std::pair<std::string, std::string>
split_address(const std::string &address)
{
    auto pos = address.rfind(':');
    if (pos == std::string::npos)
        throw std::runtime_error("address requires host:port");
    return { address.substr(0, pos), address.substr(pos + 1) };
}
struct Flow
{
    uint32_t source;
    uint16_t source_port, target_port;
    auto operator<=>(const Flow &) const = default;
};
struct Tuple
{
    uint32_t local, remote;
    uint16_t local_port, remote_port;
    auto operator<=>(const Tuple &) const = default;
};
struct Mapping
{
    Flow flow;
    uint16_t translated;
    Clock::time_point last = Clock::now();
    bool accepted = false, closed = false;
};
} // namespace

struct Runtime::Impl
{
    struct DatagramFlow;
    struct DatagramPath;
    asio::io_context &io;
    asio::strand<asio::io_context::executor_type> strand;
    Config config;
    std::unique_ptr<Divert> capture, inject;
    tcp::acceptor listener;
    uint16_t public_port = 0;
#ifndef _WIN32
    uint16_t udp_reply_id = static_cast<uint16_t>(random32());
#endif
    std::map<Flow, std::shared_ptr<Mapping>> mappings;
    std::map<uint16_t, std::shared_ptr<Mapping>> translations;
    std::map<Tuple, std::shared_ptr<DatagramPath>> sessions;
    std::map<Flow, std::shared_ptr<DatagramFlow>> flows;
    std::map<DatagramId, std::shared_ptr<DatagramFlow>> logical_flows;
    IPReassembler fragments;
    std::thread receiver;
    std::atomic<size_t> pending_bytes{ 0 };
    std::atomic<bool> stopping{ false };
    std::atomic<bool> failed{ false };

    Impl(asio::io_context &context, Config cfg) :
        io(context), strand(asio::make_strand(context)), config(std::move(cfg)), listener(strand)
    {
    }
    ~Impl()
    {
        stopping = true;
        if (capture)
            try
            {
                capture->shutdown_recv();
            }
            catch (const std::exception &error)
            {
                std::cerr << "Shutdown: " << error.what() << std::endl;
            }
        if (receiver.joinable())
            receiver.join();
    }
    void start();
    void stop();
    void captured(Captured);
    bool fake(Packet &, const PacketAddress &);
    void application_udp(const Packet &, const PacketAddress &);
    std::shared_ptr<Mapping> mapping(Flow, bool);
    asio::awaitable<void> accept_proxy();
};

struct Runtime::Impl::DatagramFlow : std::enable_shared_from_this<DatagramFlow>
{
    Impl &owner;
    Flow flow{};
    PacketAddress address{};
    DatagramId logical_id{};
    uint64_t generation = 0, id = 0;
    uint16_t target_port = 0, last_attempt_port = 0;
    bool server = false, closed = false, rejected = false, opened = false, commit_sent = false;
    std::shared_ptr<DatagramPath> tx, candidate, retired;
    std::shared_ptr<Counters> bytes;
    DatagramAssembler assembler;
    DatagramAssembler::Statistics reported_reassembly;
    std::deque<Bytes> queued;
    size_t queued_bytes = 0, inherited_chunk = 1100;
    Clock::time_point created = Clock::now(), last_peer = created, last_datagram = created,
                      last_reassembly_report = created, next_retry = created;
    udp::socket target;
    asio::steady_timer timer;

    DatagramFlow(Impl &root, bool is_server) : owner(root), server(is_server), target(root.strand), timer(root.strand) {}
    size_t path_count() const;
    void start();
    void begin_path();
    void close(bool notify = true);
    void path_closed(const std::shared_ptr<DatagramPath> &path);
    void reject();
    void submit(std::span<const uint8_t> data);
    void send_datagram(std::span<const uint8_t> data);
    void receive(std::span<const uint8_t> data);
    void activate(const std::shared_ptr<DatagramPath> &path);
    void open_target();
    void report_reassembly(bool final = false);
    asio::awaitable<void> read_target();
    asio::awaitable<void> tick();
};

struct Runtime::Impl::DatagramPath : std::enable_shared_from_this<DatagramPath>
{
    Impl &owner;
    std::weak_ptr<DatagramFlow> logical;
    Tuple tuple{};
    PacketAddress address{};
    DatagramId logical_id{};
    uint64_t generation = 0;
    uint16_t target_port = 0;
    DatagramOperation operation = DatagramOperation::Open;
    bool server = false, closed = false, handshake_sent = false, receive_enabled = false;
    enum Phase
    {
        Resolving, SynSent, HelloSent, ServerPending, AwaitPrepare, Preparing, ReadySent,
        Committing, CommittedSent, Confirming, Established, Rejected
    } phase;
    uint8_t reject_reason = 0;
    uint32_t isn = random32(), seq = isn + 1, ack = 0;
    DatagramAck acknowledgments;
    size_t chunk = 1100, packet_limit = 1500;
    uint64_t probe_counter = 0, ping_nonce = 0;
    std::optional<std::pair<uint64_t, Clock::time_point>> pending_ping;
    std::optional<Clock::time_point> drain_at;
    Clock::time_point created = Clock::now(), last_authenticated = created, last_progress = created - 1s,
                      last_probe = created - 15s, last_ping = created, rotate_at;
    Bytes hello, response;
    std::shared_ptr<Session> session;
    std::map<uint64_t, size_t> probes;
    tcp::acceptor reservation;
    udp::resolver resolver;
    asio::steady_timer timer, ack_timer;

    DatagramPath(Impl &root, bool is_server) :
        owner(root), server(is_server), phase(is_server ? ServerPending : Resolving),
        reservation(root.strand), resolver(root.strand), timer(root.strand), ack_timer(root.strand)
    {
        const auto lifetime = std::chrono::duration_cast<std::chrono::milliseconds>(owner.config.udp_path_lifetime);
        rotate_at = created + lifetime * (5000 + random32() % 2001) / 6000;
    }
    void log(std::string_view event) const
    {
        const auto active = logical.lock();
        std::cout << "UDP path " << event << " role=" << (server ? "server" : "client")
                  << " logical_id=" << hex_id(logical_id) << " generation=" << generation
                  << " local_port=" << tuple.local_port << " peer=" << asio::ip::address_v4(tuple.remote)
                  << ':' << tuple.remote_port << " target=" << target_port
                  << " target_local_port=" << (active && active->target.is_open() ? active->target.local_endpoint().port() : 0)
                  << " live_paths=" << (active ? active->path_count() : 0) << std::endl;
    }
    void raw(std::span<const uint8_t> body, uint8_t flags, bool syn = false,
             std::optional<uint32_t> sequence = std::nullopt)
    {
        auto packet = tcp_packet(tuple.local, tuple.remote, tuple.local_port, tuple.remote_port,
                                 sequence.value_or(syn ? isn : seq), ack, flags, body, syn,
                                 static_cast<uint16_t>(packet_limit - 40));
        auto out = address;
        out.Outbound = 1;
        owner.inject->send(packet, out);
        if (!syn && !sequence)
            seq += static_cast<uint32_t>(body.size());
        if ((flags & Ack) && acknowledgments.pending())
        {
            acknowledgments.sent();
            ack_timer.cancel();
        }
    }
    void handshake_record(std::span<const uint8_t> body)
    {
        raw(body, Psh | Ack, false, isn + 1);
        if (!handshake_sent)
        {
            seq = isn + 1 + static_cast<uint32_t>(body.size());
            handshake_sent = true;
        }
    }
    void acknowledge(const Packet &packet)
    {
        const auto now = Clock::now();
        const bool pending = acknowledgments.pending();
        const bool due = acknowledgments.observe(packet.seq + static_cast<uint32_t>(packet.payload().size()), now);
        ack = acknowledgments.sequence();
        if (due)
        {
            raw({}, Ack);
            return;
        }
        if (pending)
            return;
        ack_timer.expires_at(*acknowledgments.deadline());
        auto self = shared_from_this();
        ack_timer.async_wait([self](std::error_code error) {
            if (error || self->closed)
                return;
            try
            {
                if (self->acknowledgments.due(Clock::now()))
                    self->raw({}, Ack);
            }
            catch (const std::exception &error)
            {
                std::cerr << "UDP acknowledgment: " << error.what() << std::endl;
                self->close("failed");
            }
        });
    }
    void encrypted(std::span<const uint8_t> body)
    {
        auto wire = session->seal(body);
        raw(wire, Psh | Ack);
    }
    void control(DatagramControl kind)
    {
        Bytes body{ static_cast<uint8_t>(kind) };
        if (kind == DatagramControl::Prepare || kind == DatagramControl::Ready)
            body.resize(chunk + FragmentHeader, 0);
        encrypted(body);
    }
    void limit_packet_size(size_t limit)
    {
        const auto handshake_size = 40 + std::max(DatagramRequestPrefix.size() + DatagramHelloSize,
                                                  ResponsePrefix.size() + ResponseSize);
        if (limit < handshake_size)
            throw std::runtime_error("packet limit cannot fit the UDP handshake");
        packet_limit = std::min(packet_limit, limit);
        chunk = std::min(chunk, packet_limit - 77);
    }
#ifdef _WIN32
    void limit_route_mtu()
    {
        const udp::endpoint source(asio::ip::address_v4(tuple.local), 0);
        const udp::endpoint remote(asio::ip::address_v4(tuple.remote), tuple.remote_port);
        SOCKADDR_INET source_address{}, remote_address{}, best_source{};
        std::memcpy(&source_address.Ipv4, source.data(), sizeof(source_address.Ipv4));
        std::memcpy(&remote_address.Ipv4, remote.data(), sizeof(remote_address.Ipv4));
        MIB_IPFORWARD_ROW2 route{};
        auto result = GetBestRoute2(nullptr, 0, &source_address, &remote_address, 0, &route, &best_source);
        if (result != NO_ERROR)
            throw std::system_error(static_cast<int>(result), std::system_category(), "GetBestRoute2");
        MIB_IPINTERFACE_ROW network_interface{};
        network_interface.Family = AF_INET;
        network_interface.InterfaceLuid = route.InterfaceLuid;
        result = GetIpInterfaceEntry(&network_interface);
        if (result != NO_ERROR)
            throw std::system_error(static_cast<int>(result), std::system_category(), "GetIpInterfaceEntry");
        limit_packet_size(network_interface.NlMtu);
    }
#endif
    bool current() const
    {
        const auto active = logical.lock();
        return active && !active->closed && generation == active->generation &&
               (active->candidate.get() == this || active->tx.get() == this);
    }
    void close(std::string_view reason = "closed")
    {
        if (closed)
            return;
        closed = true;
        std::error_code error;
        timer.cancel();
        ack_timer.cancel();
        resolver.cancel();
#ifndef _WIN32
        if (tuple.local_port)
            try
            {
                owner.capture->remove_flow(tuple.local, tuple.remote, tuple.local_port, tuple.remote_port);
            }
            catch (const std::exception &failure)
            {
                owner.failed = true;
                std::cerr << "Remove UDP path: " << failure.what() << std::endl;
                owner.stop();
            }
#endif
        if (auto found = owner.sessions.find(tuple); found != owner.sessions.end() && found->second.get() == this)
            owner.sessions.erase(found);
        if (drain_at && tuple.local_port && !owner.stopping)
            try
            {
                // Unregister first so the local RST suppression lets this reset reach the network.
                raw({}, Rst | Ack);
            }
            catch (const std::exception &failure)
            {
                std::cerr << "Retire UDP path: " << failure.what() << std::endl;
            }
        reservation.close(error);
        if (const auto active = logical.lock())
            active->path_closed(shared_from_this());
        log(reason);
    }
    void reject(uint8_t reason)
    {
        reject_reason = reason;
        phase = Rejected;
        last_progress = Clock::now();
        encrypted(Bytes{ static_cast<uint8_t>(DatagramControl::Reject), reason });
        log("rejected");
    }
    void progress()
    {
        last_progress = Clock::now();
        switch (phase)
        {
        case SynSent: raw({}, Syn, true); break;
        case HelloSent: handshake_record(prefixed(DatagramRequestPrefix, hello)); break;
        case Preparing: control(DatagramControl::Prepare); break;
        case ReadySent: control(DatagramControl::Ready); break;
        case Committing: control(DatagramControl::Commit); break;
        case CommittedSent: control(DatagramControl::Committed); break;
        case Confirming: control(DatagramControl::Confirm); break;
        case Rejected: encrypted(Bytes{ static_cast<uint8_t>(DatagramControl::Reject), reject_reason }); break;
        default: break;
        }
    }
    asio::awaitable<void> prepare()
    {
        using namespace asio::experimental::awaitable_operators;
        auto [host, port] = split_address(owner.config.address);
        asio::steady_timer deadline(owner.strand, 5s);
        auto result = co_await (resolver.async_resolve(udp::v4(), host, port, asio::use_awaitable) ||
                               deadline.async_wait(asio::use_awaitable));
        if (result.index() != 0)
            throw std::runtime_error("UDP endpoint resolution timeout");
        if (closed)
            co_return;
        const auto remote = std::get<0>(result).begin()->endpoint();
        if (remote.address().to_v4().to_uint() == owner.config.virtual_ip || remote.address().is_unspecified())
            throw std::runtime_error("endpoint resolves to an invalid tunnel address");
        udp::socket route(owner.strand);
        route.open(udp::v4());
#ifdef __ANDROID__
        protect_transport_socket(route.native_handle());
#endif
        route.connect(remote);
        const auto local = route.local_endpoint().address().to_v4();
#ifndef _WIN32
        int mtu = 0;
        socklen_t mtu_size = sizeof(mtu);
        if (::getsockopt(route.native_handle(), IPPROTO_IP, IP_MTU, &mtu, &mtu_size) < 0)
            throw std::system_error(errno, std::generic_category(), "query tunnel path MTU");
        limit_packet_size(static_cast<size_t>(mtu));
#endif
        reservation.open(tcp::v4());
        reservation.bind({ local, 0 });
        reservation.listen(1);
        const auto active = logical.lock();
        if (!active || active->closed)
            co_return;
        if (reservation.local_endpoint().port() == active->last_attempt_port)
        {
            tcp::acceptor held(std::move(reservation));
            reservation = tcp::acceptor(owner.strand);
            reservation.open(tcp::v4());
            reservation.bind({ local, 0 });
            reservation.listen(1);
        }
        active->last_attempt_port = reservation.local_endpoint().port();
        tuple = { local.to_uint(), remote.address().to_v4().to_uint(), reservation.local_endpoint().port(), remote.port() };
#ifdef _WIN32
        limit_route_mtu();
#else
        owner.capture->add_flow(tuple.local, tuple.remote, tuple.local_port, tuple.remote_port);
#endif
        owner.sessions[tuple] = shared_from_this();
        hello = new_datagram_hello(owner.config.key, operation, target_port, logical_id, generation);
        phase = SynSent;
        log("candidate");
        progress();
    }
    void prepared()
    {
        if (phase != AwaitPrepare)
        {
            if (current() && (phase == ReadySent || phase == CommittedSent || phase == Established))
                control(DatagramControl::Ready);
            return;
        }
        std::shared_ptr<DatagramFlow> active;
        if (auto found = owner.logical_flows.find(logical_id); found != owner.logical_flows.end())
            active = found->second;
        if (operation == DatagramOperation::Resume && (!active || active->closed))
        {
            reject(1);
            return;
        }
        if (active && (active->closed || active->target_port != target_port ||
                       (operation == DatagramOperation::Open && active->opened) || generation <= active->generation))
        {
            reject(2);
            return;
        }
        // Until CONFIRM arrives, the peer may still send through the retired path.
        if (active && active->candidate && active->candidate == active->tx &&
            active->candidate->phase == CommittedSent)
        {
            reject(2);
            return;
        }
        if (!active)
        {
            if (owner.logical_flows.size() >= 256)
            {
                reject(2);
                return;
            }
            active = std::make_shared<DatagramFlow>(owner, true);
            active->logical_id = logical_id;
            active->target_port = target_port;
            owner.logical_flows[logical_id] = active;
            active->start();
        }
        if (active->candidate && active->candidate != active->tx)
            active->candidate->close("superseded");
        if (active->retired && active->tx)
            active->retired->close("superseded");
        active->generation = generation;
        active->candidate = shared_from_this();
        active->last_peer = Clock::now();
        logical = active;
        chunk = std::min(active->tx ? active->tx->chunk : active->inherited_chunk, packet_limit - 77);
        phase = ReadySent;
        log("prepared");
        progress();
    }
    void packet(const Packet &packet)
    {
        if (closed)
            return;
        if (server && (packet.flags & Syn))
        {
            raw({}, Syn | Ack, true);
            return;
        }
        if (!server && phase == SynSent)
        {
            if ((packet.flags & (Syn | Ack)) == (Syn | Ack) && packet.ack == isn + 1)
            {
                if (const auto mss = packet.maximum_segment_size())
                    limit_packet_size(40 + *mss);
                ack = packet.seq + 1;
                phase = HelloSent;
                progress();
            }
            return;
        }
        const auto body = packet.payload();
        if (body.empty())
            return;
        if (server && prefix(body, DatagramRequestPrefix))
        {
            const auto request = body.subspan(DatagramRequestPrefix.size());
            if (session)
            {
                if (!std::equal(request.begin(), request.end(), hello.begin(), hello.end()))
                    throw std::runtime_error("unexpected UDP handshake");
                handshake_record(response);
                return;
            }
            const auto info = verify_datagram_hello(owner.config.key, request);
            if (info.port == owner.public_port)
                throw std::runtime_error("invalid UDP target");
            auto accepted = accept_datagram_hello(owner.config.key, request);
            operation = info.operation;
            logical_id = info.id;
            generation = info.generation;
            target_port = info.port;
            hello.assign(request.begin(), request.end());
            session = std::move(accepted.session);
            response = prefixed(ResponsePrefix, accepted.response);
            ack = packet.seq + static_cast<uint32_t>(body.size());
            acknowledgments.reset(ack);
            phase = AwaitPrepare;
            last_authenticated = Clock::now();
            handshake_record(response);
            return;
        }
        if (!server && phase == HelloSent)
        {
            if (body.size() == ResponsePrefix.size() + ResponseSize && prefix(body, ResponsePrefix))
            {
                session = datagram_client_session(owner.config.key, hello, body.subspan(ResponsePrefix.size()));
                response.assign(body.begin(), body.end());
                ack = packet.seq + static_cast<uint32_t>(body.size());
                acknowledgments.reset(ack);
                phase = Preparing;
                last_authenticated = Clock::now();
                progress();
            }
            return;
        }
        if (!session || (!server && prefix(body, ResponsePrefix)))
            return;
        Bytes plain;
        try
        {
            plain = session->open(body);
        }
        catch (const ReplayError &)
        {
            acknowledge(packet);
            return;
        }
        if (plain.empty())
            throw std::runtime_error("empty UDP record");
        last_authenticated = Clock::now();
        acknowledge(packet);
        const auto kind = static_cast<DatagramControl>(plain[0]);
        const auto active = logical.lock();
        if (active)
            active->last_peer = last_authenticated;
        switch (kind)
        {
        case DatagramControl::Prepare:
        case DatagramControl::Ready:
            if (plain.size() <= FragmentHeader || plain.size() + 64 > packet_limit ||
                !std::all_of(plain.begin() + 1, plain.end(), [](uint8_t value) { return value == 0; }))
                throw std::runtime_error("invalid UDP path preparation");
            if (kind == DatagramControl::Prepare)
            {
                if (!server)
                    throw std::runtime_error("unexpected UDP PREPARE");
                prepared();
            }
            else
            {
                if (server)
                    throw std::runtime_error("unexpected UDP READY");
                if (!current())
                    return;
                if (phase == Preparing)
                {
                    receive_enabled = true;
                    active->commit_sent = true;
                    phase = Committing;
                    log("prepared");
                    progress();
                }
                else if (phase == Committing)
                    progress();
            }
            return;
        case DatagramControl::Commit:
        case DatagramControl::Committed:
        case DatagramControl::Confirm:
        case DatagramControl::Confirmed:
            if (plain.size() != 1)
                throw std::runtime_error("invalid UDP path control");
            if (!current())
                return;
            if (kind == DatagramControl::Commit)
            {
                if (!server)
                    throw std::runtime_error("unexpected UDP COMMIT");
                if (phase == ReadySent)
                {
                    active->open_target();
                    active->activate(shared_from_this());
                    receive_enabled = true;
                    phase = CommittedSent;
                    log("committed");
                    progress();
                }
                else if (phase == CommittedSent || phase == Established)
                    control(DatagramControl::Committed);
            }
            else if (kind == DatagramControl::Committed)
            {
                if (server)
                    throw std::runtime_error("unexpected UDP COMMITTED");
                if (phase == Committing)
                {
                    active->activate(shared_from_this());
                    phase = Confirming;
                    log("committed");
                    progress();
                }
                else if (phase == Confirming || phase == Established)
                    control(DatagramControl::Confirm);
            }
            else if (kind == DatagramControl::Confirm)
            {
                if (!server)
                    throw std::runtime_error("unexpected UDP CONFIRM");
                if (phase == CommittedSent)
                {
                    phase = Established;
                    active->candidate.reset();
                    if (active->retired)
                        active->retired->drain_at = Clock::now() + 2s;
                    log("confirmed");
                }
                if (phase == Established)
                    control(DatagramControl::Confirmed);
            }
            else
            {
                if (server)
                    throw std::runtime_error("unexpected UDP CONFIRMED");
                if (phase == Confirming)
                {
                    phase = Established;
                    active->candidate.reset();
                    if (active->retired)
                        active->retired->drain_at = Clock::now() + 2s;
                    log("confirmed");
                }
            }
            return;
        case DatagramControl::Reject:
            if (server || plain.size() != 2 || (plain[1] != 1 && plain[1] != 2))
                throw std::runtime_error("invalid UDP path rejection");
            if (!current())
                return;
            log("rejected");
            if (plain[1] == 1)
                active->reject();
            else
                close("failed");
            return;
        case DatagramControl::Data:
            if (active && receive_enabled)
                active->receive(plain);
            return;
        case DatagramControl::Ping:
        case DatagramControl::Pong:
            if (plain.size() != 9)
                throw std::runtime_error("invalid UDP keepalive");
            if (!receive_enabled)
                return;
            if (kind == DatagramControl::Ping)
            {
                plain[0] = static_cast<uint8_t>(DatagramControl::Pong);
                encrypted(plain);
            }
            else if (pending_ping && pending_ping->first == be64(std::span(plain).subspan(1)))
                pending_ping.reset();
            return;
        case DatagramControl::Close:
            if (plain.size() != 1)
                throw std::runtime_error("invalid UDP close");
            if (active && receive_enabled && current())
                active->close(false);
            return;
        case DatagramControl::Probe:
            if (plain.size() < 11 || plain.size() + 64 != be16(std::span(plain).subspan(9)))
                throw std::runtime_error("invalid MTU probe");
            if (receive_enabled)
            {
                Bytes reply{ static_cast<uint8_t>(DatagramControl::ProbeReply) };
                reply.insert(reply.end(), plain.begin() + 1, plain.begin() + 9);
                encrypted(reply);
            }
            return;
        case DatagramControl::ProbeReply:
            if (plain.size() != 9)
                throw std::runtime_error("invalid MTU acknowledgment");
            if (auto found = probes.find(be64(std::span(plain).subspan(1))); found != probes.end())
            {
                chunk = std::max(chunk, std::min(found->second - 77, packet_limit - 77));
                probes.erase(found);
            }
            return;
        default:
            throw std::runtime_error("unknown UDP record");
        }
    }
    void ping()
    {
        const auto now = Clock::now();
        last_ping = now;
        if (!pending_ping)
            pending_ping = std::pair{ ++ping_nonce, now };
        Bytes body(9);
        body[0] = static_cast<uint8_t>(DatagramControl::Ping);
        put64(body, 1, pending_ping->first);
        encrypted(body);
    }
    void probe(size_t size)
    {
        if (size > packet_limit)
            return;
        Bytes body(size - 64);
        body[0] = static_cast<uint8_t>(DatagramControl::Probe);
        put64(body, 1, ++probe_counter);
        put16(body, 9, static_cast<uint16_t>(size));
        probes[probe_counter] = size;
        encrypted(body);
    }
    asio::awaitable<void> tick()
    {
        while (!closed)
        {
            timer.expires_after(250ms);
            co_await timer.async_wait(asio::use_awaitable);
            if (closed)
                co_return;
            const auto now = Clock::now();
            const auto active = logical.lock();
            const bool unfinished = phase == Preparing || phase == ReadySent || phase == Committing ||
                                    phase == CommittedSent || phase == Confirming;
            if ((server && !active && now - created >= 5s) ||
                (unfinished && (now - last_authenticated >= 5s ||
                                (!server && pending_ping && now - pending_ping->second >= 3s))) ||
                (!server && (phase == Resolving || phase == SynSent || phase == HelloSent) && now - created >= 10s))
            {
                close("failed");
                co_return;
            }
            if (drain_at && now >= *drain_at)
            {
                close("retired");
                co_return;
            }
            const auto interval = now - created < 10s ? 500ms : 2s;
            if (now - last_progress >= interval)
                progress();
            if (!active || active->closed || !receive_enabled)
                continue;
            const bool application_active = now - active->last_datagram < 5s;
            if (!server && !application_active)
                pending_ping.reset();
            if ((server && active->tx.get() == this && now - last_ping >= 15s) ||
                (!server && (active->tx.get() == this || active->candidate.get() == this) &&
                 application_active && now - last_ping >= 1s))
                ping();
            if (active->tx.get() == this && now - last_probe >= 15s)
            {
                last_probe = now;
                probes.clear();
                probe(1400);
                probe(1500);
            }
        }
    }
    void start()
    {
        auto self = shared_from_this();
        const auto done = [self](std::exception_ptr error) {
            if (!error || self->closed)
                return;
            try
            {
                std::rethrow_exception(error);
            }
            catch (const std::exception &failure)
            {
                std::cerr << "UDP path: " << failure.what() << std::endl;
            }
            self->close("failed");
        };
        asio::co_spawn(owner.strand, tick(), done);
        if (!server)
            asio::co_spawn(owner.strand, prepare(), done);
    }
};

size_t
Runtime::Impl::DatagramFlow::path_count() const
{
    return static_cast<size_t>(bool(tx)) + static_cast<size_t>(candidate && candidate != tx) +
           static_cast<size_t>(retired && retired != tx && retired != candidate);
}

void
Runtime::Impl::DatagramFlow::report_reassembly(bool final)
{
    const auto statistics = assembler.statistics();
    if (statistics.slot_evictions == reported_reassembly.slot_evictions &&
        statistics.byte_evictions == reported_reassembly.byte_evictions && statistics.expired == reported_reassembly.expired)
        return;
    const auto now = Clock::now();
    if (!final && now - last_reassembly_report < 10s)
        return;
    std::cout << "UDP reassembly logical_id=" << hex_id(logical_id) << " target=" << target_port
              << " pending_datagrams=" << statistics.groups
              << " pending_bytes=" << statistics.bytes << " peak_datagrams=" << statistics.peak_groups
              << " peak_bytes=" << statistics.peak_bytes << " slot_evictions=" << statistics.slot_evictions
              << " byte_evictions=" << statistics.byte_evictions << " expired=" << statistics.expired << std::endl;
    reported_reassembly = statistics;
    last_reassembly_report = now;
}

void
Runtime::Impl::DatagramFlow::path_closed(const std::shared_ptr<DatagramPath> &path)
{
    if (tx == path)
    {
        inherited_chunk = path->chunk;
        tx.reset();
    }
    if (candidate == path)
    {
        candidate.reset();
        next_retry = Clock::now() + (commit_sent ? 500ms : 10s);
    }
    if (retired == path)
        retired.reset();
}

void
Runtime::Impl::DatagramFlow::close(bool notify)
{
    if (closed)
        return;
    bytes.reset();
    report_reassembly(true);
    if (notify && tx && tx->session && !owner.stopping)
        try
        {
            tx->control(DatagramControl::Close);
        }
        catch (const std::exception &)
        {
        }
    closed = true;
    timer.cancel();
    std::error_code error;
    target.close(error);
    const auto paths = std::array{ tx, candidate, retired };
    for (const auto &path : paths)
        if (path)
            path->close();
    if (auto found = owner.flows.find(flow); found != owner.flows.end() && found->second.get() == this)
        owner.flows.erase(found);
    if (auto found = owner.logical_flows.find(logical_id);
        found != owner.logical_flows.end() && found->second.get() == this)
        owner.logical_flows.erase(found);
}

void
Runtime::Impl::DatagramFlow::reject()
{
    rejected = true;
    const auto paths = std::array{ tx, candidate, retired };
    for (const auto &path : paths)
        if (path)
            path->close("rejected");
    queued.clear();
    queued_bytes = 0;
    std::cerr << "UDP logical flow rejected target=" << target_port
              << " reason=unknown_resume action=reopen_application_flow" << std::endl;
}

void
Runtime::Impl::DatagramFlow::submit(std::span<const uint8_t> data)
{
    last_datagram = Clock::now();
    if (rejected)
        return;
    if (tx)
    {
        send_datagram(data);
        return;
    }
    if (queued.size() >= 16 || queued_bytes + data.size() > (1u << 20))
        return;
    queued.emplace_back(data.begin(), data.end());
    queued_bytes += data.size();
}

void
Runtime::Impl::DatagramFlow::send_datagram(std::span<const uint8_t> data)
{
    last_datagram = Clock::now();
    if (!tx)
        return;
    for (const auto &part : split_datagram(data, ++id, tx->chunk))
        tx->encrypted(part);
    if (bytes)
        bytes->up += data.size();
}

void
Runtime::Impl::DatagramFlow::open_target()
{
    if (!server || target.is_open())
        return;
    target.open(udp::v4());
    target.connect({ asio::ip::address_v4::loopback(), target_port });
    auto self = shared_from_this();
    asio::co_spawn(owner.strand, read_target(), [self](std::exception_ptr error) {
        if (error && !self->closed)
            self->close();
    });
}

void
Runtime::Impl::DatagramFlow::activate(const std::shared_ptr<DatagramPath> &path)
{
    if (tx && tx != path)
        retired = tx;
    tx = path;
    inherited_chunk = path->chunk;
    last_peer = Clock::now();
    if (!opened)
    {
        opened = true;
        if (server)
            std::cout << "UDP connected peer=" << asio::ip::address_v4(path->tuple.remote) << ':' << path->tuple.remote_port
                      << " target=" << target_port << " target_local_port=" << target.local_endpoint().port() << std::endl;
        else
            std::cout << "UDP session ready source=" << flow.source_port << " target=" << flow.target_port << std::endl;
    }
    while (!queued.empty())
    {
        auto data = std::move(queued.front());
        queued.pop_front();
        queued_bytes -= data.size();
        send_datagram(data);
    }
}

void
Runtime::Impl::DatagramFlow::receive(std::span<const uint8_t> plain)
{
    auto data = assembler.add(plain);
    if (!data)
        return;
    last_datagram = Clock::now();
    if (server)
    {
        auto held = std::make_shared<Bytes>(std::move(*data));
        auto self = shared_from_this();
        target.async_send(asio::buffer(*held), [self, held](std::error_code error, size_t) {
            if (error && !self->closed)
                self->close();
        });
    }
    else
    {
        auto out = address;
        out.Outbound = 0;
        auto reply = udp_packet(owner.config.virtual_ip, flow.source, flow.target_port, flow.source_port, *data);
#ifndef _WIN32
        // Routed replies may need fragmentation; each datagram needs a distinct IPv4 ID.
        put16(reply, 4, owner.udp_reply_id++);
        put16(reply, 6, 0);
#endif
        owner.capture->send(reply, out);
        if (bytes)
            bytes->down += data->size();
    }
}

asio::awaitable<void>
Runtime::Impl::DatagramFlow::read_target()
{
    Bytes buffer(MaxDatagram);
    while (!closed)
    {
        const auto size = co_await target.async_receive(asio::buffer(buffer), asio::use_awaitable);
        send_datagram(std::span(buffer).first(size));
    }
}

void
Runtime::Impl::DatagramFlow::begin_path()
{
    if (closed || rejected || candidate || (retired && tx) || owner.sessions.size() >= 512)
        return;
    if (!commit_sent && !opened && generation != 0)
    {
        owner.logical_flows.erase(logical_id);
        do
        {
            random_bytes(logical_id);
        } while (owner.logical_flows.contains(logical_id));
        generation = 0;
        owner.logical_flows[logical_id] = shared_from_this();
    }
    auto path = std::make_shared<DatagramPath>(owner, false);
    path->logical = shared_from_this();
    path->logical_id = logical_id;
    path->generation = ++generation;
    path->target_port = target_port;
    path->operation = commit_sent || opened ? DatagramOperation::Resume : DatagramOperation::Open;
    path->chunk = tx ? tx->chunk : inherited_chunk;
    path->address = address;
    candidate = path;
    path->start();
}

asio::awaitable<void>
Runtime::Impl::DatagramFlow::tick()
{
    while (!closed)
    {
        timer.expires_after(500ms);
        co_await timer.async_wait(asio::use_awaitable);
        if (closed)
            co_return;
        const auto now = Clock::now();
        report_reassembly();
        if (now - last_datagram >= 2min || (!rejected && now - last_peer >= 2min))
        {
            std::cout << "UDP expired target=" << target_port
                      << " reason=" << (now - last_datagram >= 2min ? "application_idle" : "peer_timeout") << std::endl;
            close();
            co_return;
        }
        if (server || rejected || candidate || (retired && tx) || now < next_retry)
            continue;
        if (!tx || (now - last_datagram < 5s &&
                    (now >= tx->rotate_at || (tx->pending_ping && now - tx->pending_ping->second >= 3s))))
            begin_path();
    }
}

void
Runtime::Impl::DatagramFlow::start()
{
    auto self = shared_from_this();
    asio::co_spawn(owner.strand, tick(), [self](std::exception_ptr error) {
        if (error && !self->closed)
            self->close();
    });
    if (!server)
        begin_path();
}

void
Runtime::Impl::start()
{
    if (config.traffic)
        config.traffic->start(io);
    auto [host, port_text] = split_address(config.address);
    public_port = static_cast<uint16_t>(std::stoi(port_text));
    listener.open(tcp::v4());
    listener.bind(
        { config.server ? asio::ip::make_address_v4(host) : asio::ip::address_v4::any(),
          config.server ? public_port : uint16_t(0) });
    listener.listen();
#ifdef _WIN32
    std::string filter;
    if (config.server)
        filter = "ip and tcp and (tcp.DstPort == " + port_text + " or tcp.SrcPort == " + port_text + ")";
    else
    {
        auto private_port = std::to_string(listener.local_endpoint().port());
        filter =
            "ip and ((outbound and ip.DstAddr == " + asio::ip::address_v4(config.virtual_ip).to_string() +
            ") or (tcp and outbound and tcp.SrcPort == " + private_port +
            ") or (tcp and (tcp.SrcPort == " + port_text + " or (tcp.DstPort == " + port_text + " and tcp.Rst))))";
    }
    capture = std::make_unique<Divert>(filter, static_cast<int16_t>(config.server ? 200 : 100));
    inject = std::make_unique<Divert>("false", int16_t(30000), true);
#else
    if (config.server)
        throw std::runtime_error("Linux supports client mode only");
    capture = std::make_unique<Divert>(config.virtual_ip, config.tun_address, config.lan_interfaces);
    inject = std::make_unique<Divert>(true);
#endif
    if (config.server)
        asio::co_spawn(strand, serve_stream(listener, config.key), [this](std::exception_ptr error) {
            if (error && !stopping)
            {
                failed = true;
                try
                {
                    std::rethrow_exception(error);
                }
                catch (const std::exception &e)
                {
                    std::cerr << "TCP server: " << e.what() << std::endl;
                }
            }
            stop();
        });
    else
        asio::co_spawn(strand, accept_proxy(), [this](std::exception_ptr error) {
            if (error && !stopping)
            {
                failed = true;
                stop();
            }
        });
    receiver = std::thread([this] {
        try
        {
            Bytes buffer(65535);
            while (!stopping)
            {
                auto event = capture->recv(buffer);
                auto n = event.bytes.size();
                if (pending_bytes.fetch_add(n) + n > 8 << 20)
                {
                    pending_bytes.fetch_sub(n);
                    continue;
                }
                asio::post(strand, [this, event = std::move(event), n]() mutable {
                    pending_bytes.fetch_sub(n);
                    if (stopping)
                        return;
                    try
                    {
                        captured(std::move(event));
                    }
                    catch (const std::system_error &error)
                    {
                        failed = true;
                        std::cerr << "Network I/O: " << error.what() << std::endl;
                        stop();
                    }
                    catch (const std::exception &e)
                    {
                        std::cerr << "Packet rejected: " << e.what() << std::endl;
                    }
                });
            }
        }
        catch (const std::exception &e)
        {
            if (!stopping)
            {
                failed = true;
                std::cerr << "Packet receive: " << e.what() << std::endl;
                stop();
            }
        }
    });
    std::cout << (config.server ? "server" : "client") << " ready address=" << config.address
              << " virtual_ip=" << asio::ip::address_v4(config.virtual_ip) << std::endl;
}

void
Runtime::Impl::stop()
{
    if (stopping.exchange(true))
        return;
    if (capture)
        try
        {
            capture->shutdown_recv();
        }
        catch (const std::exception &error)
        {
            failed = true;
            std::cerr << "Shutdown: " << error.what() << std::endl;
        }
    asio::post(strand, [this] {
        std::error_code error;
        listener.close(error);
        auto active = logical_flows;
        for (auto &[key, f] : active)
            f->close(false);
        auto pending = sessions;
        for (auto &[key, f] : pending)
            f->close();
        io.stop();
    });
}

bool
Runtime::Impl::fake(Packet &p, const PacketAddress &address)
{
    if (p.protocol != 6 || p.fragment)
        return false;
    std::shared_ptr<DatagramPath> f;
    if (config.server)
    {
        auto local = listener.local_endpoint().address().to_v4().to_uint();
        if (p.dst_port == public_port && (local == 0 || p.dst == local))
        {
            Tuple key{ p.dst, p.src, p.dst_port, p.src_port };
            if (auto entry = sessions.find(key); entry != sessions.end())
                f = entry->second;
            if (!f && (p.flags & 2) && !(p.flags & 16) && p.has_marker())
            {
                if (sessions.size() >= 512)
                    return true;
                f = std::make_shared<DatagramPath>(*this, true);
                f->tuple = key;
                f->address = address;
                f->ack = p.seq + 1;
#ifdef _WIN32
                f->limit_route_mtu();
#endif
                if (const auto mss = p.maximum_segment_size())
                    f->limit_packet_size(40 + *mss);
                sessions[key] = f;
                f->start();
            }
        }
        else if (p.src_port == public_port && (p.flags & 4))
            return sessions.contains(Tuple{ p.src, p.dst, p.src_port, p.dst_port });
    }
    else
    {
        if (p.src_port == public_port)
        {
            if (auto entry = sessions.find(Tuple{ p.dst, p.src, p.dst_port, p.src_port }); entry != sessions.end())
                f = entry->second;
        }
        if (p.dst_port == public_port && (p.flags & 4))
            return sessions.contains(Tuple{ p.src, p.dst, p.src_port, p.dst_port });
    }
    if (!f)
        return false;
    if (p.flags & 4 || p.payload().size() > 1460)
        return true;
    try
    {
        f->packet(p);
    }
    catch (const std::system_error &)
    {
        throw;
    }
    catch (const std::exception &e)
    {
        std::cerr << "UDP packet rejected: " << e.what() << std::endl;
    }
    return true;
}

void
Runtime::Impl::application_udp(const Packet &p, const PacketAddress &address)
{
    Flow key{ p.src, p.src_port, p.dst_port };
    auto found = flows.find(key);
    std::shared_ptr<DatagramFlow> f;
    if (found != flows.end())
        f = found->second;
    if (!f)
    {
        if (flows.size() >= 256)
            return;
        f = std::make_shared<DatagramFlow>(*this, false);
        f->flow = key;
        if (config.traffic)
            f->bytes = config.traffic->track(asio::ip::address_v4(key.source), key.source_port,
                                             asio::ip::address_v4(config.virtual_ip), key.target_port, "fake-tcp");
        f->target_port = p.dst_port;
        f->address = address;
        do
        {
            random_bytes(f->logical_id);
        } while (logical_flows.contains(f->logical_id));
        flows[key] = f;
        logical_flows[f->logical_id] = f;
        f->start();
    }
    f->submit(p.payload());
}

std::shared_ptr<Mapping>
Runtime::Impl::mapping(Flow flow, bool syn)
{
    auto now = Clock::now();
    for (auto i = mappings.begin(); i != mappings.end();)
    {
        auto m = i->second;
        if ((m->closed && now - m->last > 30s) || (!m->accepted && now - m->last > 10s))
        {
            translations.erase(m->translated);
            i = mappings.erase(i);
        }
        else
            ++i;
    }
    if (auto entry = mappings.find(flow); entry != mappings.end())
    {
        auto m = entry->second;
        if (!(syn && m->closed))
        {
            m->last = now;
            return m;
        }
        translations.erase(m->translated);
        mappings.erase(entry);
    }
    if (!syn || mappings.size() >= 1024)
        return {};
    uint16_t translated;
    do
    {
        translated = static_cast<uint16_t>(1024 + random32() % 64511);
    } while (translations.contains(translated));
    auto m = std::make_shared<Mapping>();
    m->flow = flow;
    m->translated = translated;
    mappings[flow] = m;
    translations[translated] = m;
    return m;
}

void
Runtime::Impl::captured(Captured event)
{
    auto p = Packet::parse(std::move(event.bytes));
    auto address = event.address;
    if (fake(p, address))
        return;
    if (config.server)
    {
        capture->send(p.bytes, address);
        return;
    }
    const auto private_port = listener.local_endpoint().port();
    if (address.Outbound && p.dst == config.virtual_ip && !(p.protocol == 6 && p.src_port == private_port))
    {
        if (p.fragment)
        {
            auto complete = fragments.add(p);
            if (!complete)
                return;
            p = Packet::parse(std::move(*complete));
        }
        if (p.protocol == 6)
        {
            auto m = mapping({ p.src, p.src_port, p.dst_port }, (p.flags & 2) != 0);
            if (!m)
                return;
            put16(p.bytes, p.ip_len, m->translated);
            p.reflect(private_port, false);
#ifndef _WIN32
            destination(p, config.tun_address);
#endif
            address.Outbound = 0;
            capture->send(p.bytes, address);
        }
        if (p.protocol == 17)
            application_udp(p, address);
        return;
    }
    if (address.Outbound && p.protocol == 6 && p.src_port == private_port)
    {
        auto entry = translations.find(p.dst_port);
        if (entry == translations.end())
            return;
        auto m = entry->second;
        m->last = Clock::now();
        put16(p.bytes, p.ip_len + 2, m->flow.source_port);
        p.reflect(m->flow.target_port, true);
#ifndef _WIN32
        destination(p, m->flow.source);
#endif
        address.Outbound = 0;
        capture->send(p.bytes, address);
        return;
    }
    capture->send(p.bytes, address);
}

asio::awaitable<void>
Runtime::Impl::accept_proxy()
{
    while (!stopping)
    {
        auto local = co_await listener.async_accept(asio::use_awaitable);
        auto remote = local.remote_endpoint();
        auto entry = translations.find(remote.port());
        if (remote.address().to_v4().to_uint() != config.virtual_ip || entry == translations.end())
        {
            local.close();
            continue;
        }
        auto m = entry->second;
        m->accepted = true;
        std::shared_ptr<Counters> bytes;
        if (config.traffic)
            bytes = config.traffic->track(asio::ip::address_v4(m->flow.source), m->flow.source_port,
                                          asio::ip::address_v4(config.virtual_ip), m->flow.target_port, "tcp");
#ifndef _WIN32
        std::cout << "TCP session source=" << asio::ip::address_v4(m->flow.source) << ':' << m->flow.source_port
                  << " target=" << m->flow.target_port << std::endl;
#endif
        asio::co_spawn(
            asio::make_strand(io),
            relay_stream(std::move(local), config.address, config.key, m->flow.target_port, true, std::move(bytes)),
            [this, m](std::exception_ptr error) {
                if (error && !stopping)
                {
                    std::fprintf(stderr, "TCP relay source=%s:%u target=%u: %s\n",
                                 asio::ip::address_v4(m->flow.source).to_string().c_str(),
                                 static_cast<unsigned>(m->flow.source_port), static_cast<unsigned>(m->flow.target_port),
                                 format_stream_error(error).c_str());
                    std::fflush(stderr);
                }
                asio::post(strand, [m] {
                    m->closed = true;
                    m->last = Clock::now();
                });
            });
    }
}

Runtime::Runtime(asio::io_context &io, Config config) : impl_(std::make_unique<Impl>(io, std::move(config))) {}
Runtime::~Runtime() = default;
void
Runtime::start()
{
    impl_->start();
}
void
Runtime::stop()
{
    impl_->stop();
}
bool
Runtime::failed() const
{
    return impl_->failed.load();
}
} // namespace ft
