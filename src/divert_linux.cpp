#include "divert.hpp"
#include "packet.hpp"
#include "android_network.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
extern "C" {
#include <libmnl/libmnl.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv4.h>
#include <libnetfilter_queue/libnetfilter_queue_tcp.h>
#include <libnetfilter_queue/libnetfilter_queue_udp.h>
#include <libnetfilter_queue/pktbuff.h>
}
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace ft {
namespace {

using Clock = std::chrono::steady_clock;
constexpr char TunName[] = "ft-client";
#ifdef __ANDROID__
constexpr unsigned AndroidRulePriority = 9000;
constexpr unsigned AndroidRouteTable = 51828;
#endif
constexpr std::size_t NetlinkBufferSize = 131072;

[[noreturn]] void
linux_error(const char *operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

class Fd
{
public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    int get() const { return fd_; }
    void reset(int fd = -1) noexcept
    {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = fd;
    }

private:
    int fd_;
};

std::string
tool_path(std::string_view name)
{
#ifdef __ANDROID__
    const auto path = "/system/bin/" + std::string(name);
    if (::access(path.c_str(), X_OK) == 0)
        return path;
#else
    for (std::string_view directory : { "/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/" })
    {
        auto path = std::string(directory) + std::string(name);
        if (::access(path.c_str(), X_OK) == 0)
            return path;
    }
#endif
    throw std::runtime_error(std::string(name) + " executable not found");
}

int
tool_status(const std::string &path, const std::vector<std::string> &arguments, bool quiet, std::string *output = nullptr)
{
    Fd output_read, output_write;
    if (output)
    {
        int descriptors[2];
        if (::pipe2(descriptors, O_CLOEXEC) < 0)
            linux_error("pipe network configuration output");
        output_read.reset(descriptors[0]);
        output_write.reset(descriptors[1]);
        if (::fcntl(output_read.get(), F_SETFL, O_NONBLOCK) < 0)
            linux_error("configure network output pipe");
    }
    std::vector<char *> argv{ const_cast<char *>(path.c_str()) };
    for (const auto &argument : arguments)
        argv.push_back(const_cast<char *>(argument.c_str()));
    argv.push_back(nullptr);
    const auto child = ::fork();
    if (child < 0)
        linux_error("fork network configuration");
    if (child == 0)
    {
        if (output)
        {
            if (::dup2(output_write.get(), STDOUT_FILENO) < 0)
                ::_exit(127);
            ::close(output_read.get());
            ::close(output_write.get());
        }
        if (quiet)
        {
            const auto sink = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (sink < 0 || ::dup2(sink, STDOUT_FILENO) < 0 || ::dup2(sink, STDERR_FILENO) < 0)
                ::_exit(127);
            if (::fcntl(STDOUT_FILENO, F_SETFD, 0) < 0 || ::fcntl(STDERR_FILENO, F_SETFD, 0) < 0)
                ::_exit(127);
            if (sink > STDERR_FILENO)
                ::close(sink);
        }
        ::execv(path.c_str(), argv.data());
        ::_exit(127);
    }
    output_write.reset();
    const auto drain_output = [&] {
        if (!output)
            return;
        std::array<char, 4096> buffer;
        for (;;)
        {
            const auto length = ::read(output_read.get(), buffer.data(), buffer.size());
            if (length > 0)
                output->append(buffer.data(), static_cast<std::size_t>(length));
            else if (length < 0 && errno == EINTR)
                continue;
            else
                break;
        }
    };
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    int status = 0;
    for (;;)
    {
        drain_output();
        const auto result = ::waitpid(child, &status, WNOHANG);
        if (result == child)
        {
            drain_output();
            break;
        }
        if (result < 0 && errno != EINTR)
            linux_error("waitpid network configuration");
        if (Clock::now() >= deadline)
        {
            ::kill(child, SIGKILL);
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            throw std::runtime_error(path + " configuration timed out");
        }
        ::poll(nullptr, 0, 10);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

#ifdef __ANDROID__
std::string
read_tool(const std::string &path, const std::vector<std::string> &arguments)
{
    std::string output;
    if (tool_status(path, arguments, false, &output) != 0)
        throw std::runtime_error(path + " network state query failed");
    return output;
}
#endif

void
run_tool(const std::string &path, const std::vector<std::string> &arguments)
{
    const auto status = tool_status(path, arguments, false);
    if (status != 0)
        throw std::runtime_error(path + " configuration failed, status=" + std::to_string(status));
}

void
check_lan_forwarding(const std::vector<std::string> &interfaces)
{
    if (interfaces.empty())
        return;
    std::ifstream forwarding("/proc/sys/net/ipv4/ip_forward");
    std::string value;
    if (!(forwarding >> value) || value != "1")
        throw std::runtime_error("LAN gateway requires net.ipv4.ip_forward=1 before startup");
    for (const auto &interface : interfaces)
        if (interface == TunName || interface == "!" || interface.find('+') != std::string::npos ||
            interface.find('\0') != std::string::npos ||
            ::if_nametoindex(interface.c_str()) == 0)
            throw std::invalid_argument("LAN interface must be an existing exact interface name other than ft-client: " + interface);
    std::string nft;
    try
    {
        nft = tool_path("nft");
    }
    catch (const std::runtime_error &)
    {
        return;
    }
    if (tool_status(nft, { "list", "table", "inet", "fw4" }, true) == 0)
        std::cerr << "OpenWrt fw4 detected: configure the ft-client zone and LAN forwarding in fw4; "
                     "FlowTunnel's FORWARD ACCEPT rules do not override drops in another nftables base chain.\n";
}

std::string
ipv4(std::uint32_t address)
{
    in_addr value{ htonl(address) };
    std::array<char, INET_ADDRSTRLEN> text{};
    if (!::inet_ntop(AF_INET, &value, text.data(), text.size()))
        linux_error("inet_ntop");
    return text.data();
}

void
checksums(std::span<std::uint8_t> bytes)
{
    if (bytes.empty() || bytes.size() > 65535)
        throw std::length_error("invalid IPv4 packet size");
    const auto packet = Packet::parse(Bytes(bytes.begin(), bytes.end()));
    if (packet.bytes.size() != bytes.size() || packet.fragment != 0 ||
        (packet.protocol != IPPROTO_TCP && packet.protocol != IPPROTO_UDP))
        throw std::runtime_error("expected a complete IPv4 TCP or UDP packet");
    const std::unique_ptr<pkt_buff, decltype(&pktb_free)> buffer(
        pktb_alloc(AF_INET, bytes.data(), bytes.size(), 0), pktb_free);
    if (!buffer)
        linux_error("pktb_alloc");
    auto *ip = nfq_ip_get_hdr(buffer.get());
    if (!ip || nfq_ip_set_transport_header(buffer.get(), ip) < 0)
        throw std::runtime_error("libnetfilter_queue rejected IPv4 header");
    if (packet.protocol == IPPROTO_TCP)
    {
        auto *tcp = nfq_tcp_get_hdr(buffer.get());
        if (!tcp)
            throw std::runtime_error("libnetfilter_queue rejected TCP header");
        nfq_tcp_compute_checksum_ipv4(tcp, ip);
    }
    else
    {
        auto *udp = nfq_udp_get_hdr(buffer.get());
        if (!udp)
            throw std::runtime_error("libnetfilter_queue rejected UDP header");
        nfq_udp_compute_checksum_ipv4(udp, ip);
    }
    nfq_ip_set_checksum(ip);
    std::copy_n(pktb_data(buffer.get()), bytes.size(), bytes.begin());
}

void
wait_writable(int fd, int stop_fd, const std::atomic<bool> &stopping)
{
    pollfd descriptors[]{ { fd, POLLOUT, 0 }, { stop_fd, POLLIN, 0 } };
    int result;
    do
        result = ::poll(descriptors, 2, 2000);
    while (result < 0 && errno == EINTR && !stopping);
    if (stopping)
        throw std::system_error(ECANCELED, std::generic_category(), "Linux packet send stopped");
    if (result < 0)
        linux_error("poll packet send");
    if (result == 0)
        throw std::runtime_error("Linux packet send timed out");
    if (!(descriptors[0].revents & POLLOUT))
        throw std::runtime_error("Linux packet send descriptor failed");
}

} // namespace

namespace detail {

struct QueuePacket
{
    std::uint32_t id;
    Bytes bytes;
};

struct QueueContext
{
    std::mutex mutex;
    mnl_socket *socket = nullptr;
    std::uint16_t id = 0;
    std::uint32_t sequence = 0;
    int wake_fd = -1;
    bool bound = false;
    std::set<std::uint32_t> pending;

    ~QueueContext() { close(); }

    void initialize(std::uint16_t queue_id, int stop_fd)
    {
        id = queue_id;
        wake_fd = stop_fd;
        socket = mnl_socket_open2(NETLINK_NETFILTER, SOCK_CLOEXEC);
        if (!socket)
            linux_error("mnl_socket_open2");
        if (mnl_socket_bind(socket, 0, MNL_SOCKET_AUTOPID) < 0)
            linux_error("mnl_socket_bind");
        std::array<char, 256> buffer{};
        auto *message = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_CONFIG, id);
        nfq_nlmsg_cfg_put_cmd(message, AF_INET, NFQNL_CFG_CMD_BIND);
        configure(message);
        bound = true;
        message = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_CONFIG, id);
        nfq_nlmsg_cfg_put_params(message, NFQNL_COPY_PACKET, 0xffff);
        nfq_nlmsg_cfg_put_qmaxlen(message, 4096);
        // Kernel segmentation preserves the FakeTCP record packet boundaries.
        mnl_attr_put_u32(message, NFQA_CFG_MASK, htonl(NFQA_CFG_F_GSO | NFQA_CFG_F_FAIL_OPEN));
        mnl_attr_put_u32(message, NFQA_CFG_FLAGS, 0);
        configure(message);
        const auto fd = mnl_socket_get_fd(socket);
        const auto flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
            linux_error("fcntl NFQUEUE nonblocking");
        const int receive_buffer = 4 * 1024 * 1024;
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer)) < 0)
            linux_error("setsockopt NFQUEUE receive buffer");
    }

    void configure(nlmsghdr *message)
    {
        message->nlmsg_flags |= NLM_F_ACK;
        message->nlmsg_seq = ++sequence;
        if (mnl_socket_sendto(socket, message, message->nlmsg_len) < 0)
            linux_error("send NFQUEUE configuration");
        const auto deadline = Clock::now() + std::chrono::seconds(2);
        std::array<char, 8192> reply{};
        for (;;)
        {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
            if (remaining.count() <= 0)
                throw std::runtime_error("NFQUEUE configuration acknowledgment timed out");
            pollfd descriptor{ mnl_socket_get_fd(socket), POLLIN, 0 };
            const int result = ::poll(&descriptor, 1, static_cast<int>(remaining.count()));
            if (result < 0 && errno == EINTR)
                continue;
            if (result < 0)
                linux_error("poll NFQUEUE configuration");
            if (result == 0)
                continue;
            const auto length = mnl_socket_recvfrom(socket, reply.data(), reply.size());
            if (length < 0)
                linux_error("receive NFQUEUE configuration acknowledgment");
            const auto parsed = mnl_cb_run(reply.data(), static_cast<std::size_t>(length), sequence,
                                           mnl_socket_get_portid(socket), nullptr, nullptr);
            if (parsed < 0)
                linux_error("NFQUEUE configuration rejected (queue may already be owned)");
            if (parsed == MNL_CB_STOP)
                return;
        }
    }

    int fd()
    {
        std::lock_guard lock(mutex);
        if (!socket)
            throw std::runtime_error("NFQUEUE is closed");
        return mnl_socket_get_fd(socket);
    }

    bool verdict_locked(std::uint32_t packet_id, int verdict) noexcept
    {
        std::array<char, 128> buffer{};
        auto *message = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_VERDICT, id);
        nfq_nlmsg_verdict_put(message, static_cast<int>(packet_id), verdict);
        int result;
        do
            result = static_cast<int>(mnl_socket_sendto(socket, message, message->nlmsg_len));
        while (result < 0 && errno == EINTR);
        return result >= 0;
    }

    void close_locked() noexcept
    {
        if (!socket)
            return;
        for (auto packet_id : pending)
            verdict_locked(packet_id, NF_DROP);
        pending.clear();
        if (bound)
        {
            std::array<char, 128> buffer{};
            auto *message = nfq_nlmsg_put(buffer.data(), NFQNL_MSG_CONFIG, id);
            nfq_nlmsg_cfg_put_cmd(message, AF_INET, NFQNL_CFG_CMD_UNBIND);
            mnl_socket_sendto(socket, message, message->nlmsg_len);
        }
        // Closing the netlink owner also drops unread and unknown packet IDs.
        mnl_socket_close(socket);
        socket = nullptr;
        bound = false;
        if (wake_fd >= 0)
        {
            const std::uint64_t one = 1;
            const auto ignored = ::write(wake_fd, &one, sizeof(one));
            (void)ignored;
        }
    }

    void close() noexcept
    {
        std::lock_guard lock(mutex);
        close_locked();
    }

    void stop(std::atomic<bool> &stopping) noexcept
    {
        std::lock_guard lock(mutex);
        stopping = true;
        close_locked();
    }

    bool verdict(std::uint32_t packet_id, int value) noexcept
    {
        std::lock_guard lock(mutex);
        if (!socket || !pending.contains(packet_id))
            return false;
        if (!verdict_locked(packet_id, value))
        {
            close_locked();
            return false;
        }
        pending.erase(packet_id);
        return true;
    }

    struct ParseContext
    {
        QueueContext &queue;
        std::vector<QueuePacket> packets;
        bool fatal = false;
    };

    static int packet_callback(const nlmsghdr *message, void *opaque) noexcept
    {
        auto &context = *static_cast<ParseContext *>(opaque);
        auto &queue = context.queue;
        std::array<nlattr *, NFQA_MAX + 1> attributes{};
        if (message->nlmsg_type != ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) ||
            message->nlmsg_len < mnl_nlmsg_size(sizeof(nfgenmsg)))
        {
            context.fatal = true;
            return MNL_CB_OK;
        }
        const auto *family = static_cast<const nfgenmsg *>(mnl_nlmsg_get_payload(message));
        if (ntohs(family->res_id) != queue.id || family->nfgen_family != AF_INET ||
            family->version != NFNETLINK_V0)
        {
            context.fatal = true;
            return MNL_CB_OK;
        }
        const auto parsed = nfq_nlmsg_parse(message, attributes.data());
        if (!attributes[NFQA_PACKET_HDR])
        {
            context.fatal = true;
            return MNL_CB_OK;
        }
        const auto *header = static_cast<const nfqnl_msg_packet_hdr *>(
            mnl_attr_get_payload(attributes[NFQA_PACKET_HDR]));
        const auto packet_id = ntohl(header->packet_id);
        const auto drop = [&]() {
            queue.pending.erase(packet_id);
            if (!queue.verdict_locked(packet_id, NF_DROP))
                context.fatal = true;
        };
        int attribute_bytes = static_cast<int>(message->nlmsg_len - mnl_nlmsg_size(sizeof(nfgenmsg)));
        const auto *attribute = static_cast<const nlattr *>(mnl_nlmsg_get_payload_offset(message, sizeof(nfgenmsg)));
        while (mnl_attr_ok(attribute, attribute_bytes))
        {
            if (attribute->nla_len == attribute_bytes)
            {
                attribute_bytes = 0;
                break;
            }
            attribute_bytes -= MNL_ALIGN(attribute->nla_len);
            attribute = mnl_attr_next(attribute);
        }
        if (attribute_bytes != 0)
        {
            drop();
            return MNL_CB_OK;
        }
        if (parsed < 0 || header->hw_protocol != htons(0x0800) || header->hook != NF_INET_LOCAL_IN ||
            !attributes[NFQA_PAYLOAD])
        {
            drop();
            return MNL_CB_OK;
        }
        const auto length = mnl_attr_get_payload_len(attributes[NFQA_PAYLOAD]);
        if ((attributes[NFQA_CAP_LEN] && ntohl(mnl_attr_get_u32(attributes[NFQA_CAP_LEN])) != length) ||
            (attributes[NFQA_SKB_INFO] &&
             (ntohl(mnl_attr_get_u32(attributes[NFQA_SKB_INFO])) & NFQA_SKB_GSO)))
        {
            drop();
            return MNL_CB_OK;
        }
        try
        {
            const auto *payload = static_cast<const std::uint8_t *>(mnl_attr_get_payload(attributes[NFQA_PAYLOAD]));
            auto packet = Packet::parse(Bytes(payload, payload + length));
            if (packet.bytes.size() != length || packet.protocol != IPPROTO_TCP || packet.fragment != 0)
            {
                drop();
                return MNL_CB_OK;
            }
            if (!queue.pending.insert(packet_id).second)
            {
                drop();
                context.fatal = true;
                return MNL_CB_OK;
            }
            context.packets.push_back({ packet_id, std::move(packet.bytes) });
        }
        catch (...)
        {
            drop();
        }
        return MNL_CB_OK;
    }

    std::vector<QueuePacket> receive()
    {
        std::lock_guard lock(mutex);
        if (!socket)
            throw std::runtime_error("NFQUEUE is closed");
        std::array<char, NetlinkBufferSize> buffer{};
        sockaddr_nl sender{};
        iovec data{ buffer.data(), buffer.size() };
        msghdr message{};
        message.msg_name = &sender;
        message.msg_namelen = sizeof(sender);
        message.msg_iov = &data;
        message.msg_iovlen = 1;
        const auto length = ::recvmsg(mnl_socket_get_fd(socket), &message, MSG_DONTWAIT);
        if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return {};
        if (length <= 0 || (message.msg_flags & MSG_TRUNC) || sender.nl_pid != 0)
        {
            const auto error = length < 0 ? errno : EPROTO;
            close_locked();
            throw std::system_error(error, std::generic_category(), "NFQUEUE datagram lost or malformed");
        }
        int remaining = static_cast<int>(length);
        auto *header = reinterpret_cast<const nlmsghdr *>(buffer.data());
        while (mnl_nlmsg_ok(header, remaining))
        {
            if (header->nlmsg_len == static_cast<unsigned>(remaining))
            {
                remaining = 0;
                break;
            }
            header = mnl_nlmsg_next(header, &remaining);
        }
        // libmnl's callback runner tolerates trailing malformed message bytes.
        if (remaining != 0)
        {
            close_locked();
            throw std::runtime_error("NFQUEUE datagram has an incomplete netlink message");
        }
        ParseContext context{ *this, {}, false };
        const auto parsed = mnl_cb_run(buffer.data(), static_cast<std::size_t>(length), 0,
                                       mnl_socket_get_portid(socket), packet_callback, &context);
        if (parsed < 0 || context.fatal)
        {
            close_locked();
            throw std::runtime_error("NFQUEUE message rejected; queued packets dropped");
        }
        return std::move(context.packets);
    }
};

struct QueueVerdict
{
    std::shared_ptr<QueueContext> queue;
    std::uint32_t id;
    Bytes original;
    std::atomic<bool> resolved{ false };

    QueueVerdict(std::shared_ptr<QueueContext> owner, std::uint32_t packet_id, Bytes bytes) :
        queue(std::move(owner)), id(packet_id), original(std::move(bytes))
    {
    }
    ~QueueVerdict()
    {
        if (!resolved.exchange(true))
            queue->verdict(id, NF_DROP);
    }
    void accept(std::span<const std::uint8_t> bytes)
    {
        if (!std::equal(bytes.begin(), bytes.end(), original.begin(), original.end()))
            throw std::runtime_error("NFQUEUE forwarding requires the original packet");
        if (resolved.exchange(true))
            throw std::runtime_error("NFQUEUE packet was already resolved");
        if (!queue->verdict(id, NF_ACCEPT))
            throw std::runtime_error("NFQUEUE packet was already resolved or queue closed");
    }
};

} // namespace detail

struct Divert::Impl
{
    using Flow = std::tuple<std::uint32_t, std::uint32_t, std::uint16_t, std::uint16_t>;
    struct FlowRules
    {
        bool input = false, output = false;
    };
    struct Pending
    {
        Bytes bytes;
        std::shared_ptr<detail::QueueVerdict> verdict;
    };
    Fd tun, raw, stop;
    std::shared_ptr<detail::QueueContext> queue;
    std::atomic<bool> stopping{ false };
    std::mutex reader_mutex, io_mutex, control_mutex;
    std::condition_variable reader_finished;
    unsigned readers = 0;
    std::deque<Pending> ready;
    std::map<Flow, FlowRules> flows;
    std::string iptables, input_chain, output_chain, forward_chain;
    bool input_created = false, output_created = false, input_jump = false, output_jump = false;
    bool forward_created = false, forward_jump = false;
    bool send_only = false;
#ifdef __ANDROID__
    std::string route_tool, virtual_route;
    bool route_created = false, rule_created = false;
#endif

    ~Impl() { close(); }

    void firewall(std::vector<std::string> arguments)
    {
        arguments.insert(arguments.begin(), { "-w", "2", "-t", "filter" });
        run_tool(iptables, arguments);
    }

    void initialize_raw()
    {
        stop.reset(::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
        if (stop.get() < 0)
            linux_error("eventfd");
        raw.reset(::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_RAW));
        if (raw.get() < 0)
            linux_error("socket raw IPv4");
        const int enabled = 1;
        if (::setsockopt(raw.get(), IPPROTO_IP, IP_HDRINCL, &enabled, sizeof(enabled)) < 0)
            linux_error("setsockopt IP_HDRINCL");
#ifdef __ANDROID__
        protect_transport_socket(raw.get());
#endif
    }

    void initialize_capture(
        std::uint32_t virtual_ip, std::uint32_t tun_address, const std::vector<std::string> &lan_interfaces)
    {
        if (virtual_ip == 0 || tun_address == 0 || virtual_ip == tun_address)
            throw std::invalid_argument("Linux TUN addresses must be distinct and nonzero");
        check_lan_forwarding(lan_interfaces);
        const auto ip = tool_path("ip");
#ifdef __ANDROID__
        route_tool = ip;
        const auto rules = read_tool(ip, { "-4", "rule", "show" });
        const auto priority = std::to_string(AndroidRulePriority) + ":";
        if (rules.starts_with(priority) || rules.find("\n" + priority) != std::string::npos)
            throw std::runtime_error("Android routing priority 9000 is already in use");
        if (!read_tool(ip, { "-4", "rule", "show", "table", std::to_string(AndroidRouteTable) }).empty())
            throw std::runtime_error("Android routing table 51828 is referenced by another policy rule");
        if (!read_tool(ip, { "-4", "route", "show", "table", std::to_string(AndroidRouteTable) }).empty())
            throw std::runtime_error("Android routing table 51828 is already in use");
#endif
        iptables = tool_path("iptables");
        initialize_raw();
#ifdef __ANDROID__
        constexpr char TunDevice[] = "/dev/tun";
#else
        constexpr char TunDevice[] = "/dev/net/tun";
#endif
        tun.reset(::open(TunDevice, O_RDWR | O_NONBLOCK | O_CLOEXEC));
        if (tun.get() < 0)
            linux_error("open TUN device");
        ifreq request{};
        request.ifr_flags = static_cast<decltype(request.ifr_flags)>(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL);
        std::copy_n(TunName, sizeof(TunName), request.ifr_name);
        if (::ioctl(tun.get(), TUNSETIFF, &request) < 0)
            linux_error("TUNSETIFF ft-client (interface must be unowned)");
        const auto local = ipv4(tun_address);
        run_tool(ip, { "address", "add", local + "/32", "dev", TunName });
        run_tool(ip, { "link", "set", "dev", TunName, "mtu", "1500", "up" });
#ifdef __ANDROID__
        virtual_route = ipv4(virtual_ip) + "/32";
        run_tool(ip, { "-4", "route", "add", virtual_route, "dev", TunName, "src", local,
                       "table", std::to_string(AndroidRouteTable) });
        route_created = true;
        run_tool(ip, { "-4", "rule", "add", "priority", std::to_string(AndroidRulePriority),
                       "to", virtual_route, "lookup", std::to_string(AndroidRouteTable) });
        rule_created = true;
#else
        run_tool(ip, { "route", "add", ipv4(virtual_ip) + "/32", "dev", TunName, "src", local });
#endif
        const auto pid = static_cast<unsigned>(::getpid());
        queue = std::make_shared<detail::QueueContext>();
        queue->initialize(static_cast<std::uint16_t>(pid % 65535 + 1), stop.get());
        input_chain = "FTI_" + std::to_string(pid);
        output_chain = "FTO_" + std::to_string(pid);
        firewall({ "-N", input_chain });
        input_created = true;
        firewall({ "-N", output_chain });
        output_created = true;
        firewall({ "-I", "INPUT", "1", "-j", input_chain });
        input_jump = true;
        firewall({ "-I", "OUTPUT", "1", "-j", output_chain });
        output_jump = true;
        forward_chain = "FTF_" + std::to_string(pid);
        firewall({ "-N", forward_chain });
        forward_created = true;
        const auto destination = ipv4(virtual_ip) + "/32";
        for (const auto &interface : lan_interfaces)
        {
            firewall({ "-A", forward_chain, "-i", interface, "-o", TunName, "-d", destination, "-j", "ACCEPT" });
            firewall({ "-A", forward_chain, "-i", TunName, "-o", interface, "-s", destination, "-j", "ACCEPT" });
        }
        firewall({ "-A", forward_chain, "-i", TunName, "-j", "DROP" });
        firewall({ "-A", forward_chain, "-o", TunName, "-j", "DROP" });
        firewall({ "-I", "FORWARD", "1", "-j", forward_chain });
        forward_jump = true;
    }

    std::vector<std::string> flow_rule(const Flow &flow, bool input, std::string operation) const
    {
        const auto [local, remote, local_port, remote_port] = flow;
        std::vector<std::string> arguments{
            std::move(operation), input ? input_chain : output_chain, "-p", "tcp", "-s", ipv4(input ? remote : local),
            "-d", ipv4(input ? local : remote), "--sport", std::to_string(input ? remote_port : local_port),
            "--dport", std::to_string(input ? local_port : remote_port)
        };
        if (input)
            arguments.insert(arguments.end(), { "-j", "NFQUEUE", "--queue-num", std::to_string(queue->id) });
        else
            arguments.insert(arguments.end(), { "--tcp-flags", "RST", "RST", "-j", "DROP" });
        return arguments;
    }

    void add_flow(const Flow &flow)
    {
        std::lock_guard lock(control_mutex);
        if (send_only || stopping)
            throw std::runtime_error("Linux capture is unavailable for adding a flow");
        const auto [position, inserted] = flows.try_emplace(flow);
        if (!inserted)
            throw std::runtime_error("Linux capture flow already exists");
        auto &rules = position->second;
        try
        {
            firewall(flow_rule(flow, false, "-A"));
            rules.output = true;
            firewall(flow_rule(flow, true, "-A"));
            rules.input = true;
        }
        catch (...)
        {
            if (rules.output)
                try
                {
                    firewall(flow_rule(flow, false, "-D"));
                    rules.output = false;
                }
                catch (const std::exception &error)
                {
                    std::cerr << "Linux flow rollback: " << error.what() << '\n';
                }
            if (!rules.input && !rules.output)
                flows.erase(position);
            throw;
        }
    }

    void remove_flow(const Flow &flow)
    {
        std::lock_guard lock(control_mutex);
        const auto position = flows.find(flow);
        if (position == flows.end())
            return;
        auto &rules = position->second;
        if (rules.input)
        {
            firewall(flow_rule(flow, true, "-D"));
            rules.input = false;
        }
        if (rules.output)
        {
            firewall(flow_rule(flow, false, "-D"));
            rules.output = false;
        }
        flows.erase(position);
    }

    Pending receive(std::span<std::uint8_t> buffer)
    {
        struct Reader
        {
            Impl &owner;
            explicit Reader(Impl &value) : owner(value)
            {
                std::lock_guard lock(owner.reader_mutex);
                if (owner.stopping || owner.send_only)
                    throw std::system_error(ECANCELED, std::generic_category(), "Linux receive stopped");
                if (owner.readers != 0)
                    throw std::runtime_error("Linux Divert permits one receiver");
                ++owner.readers;
            }
            ~Reader()
            {
                std::lock_guard lock(owner.reader_mutex);
                --owner.readers;
                owner.reader_finished.notify_all();
            }
        } reader(*this);
        if (buffer.size() < 65535)
            throw std::length_error("Linux capture requires a full IPv4 receive buffer");
        for (;;)
        {
            if (stopping)
                throw std::system_error(ECANCELED, std::generic_category(), "Linux receive stopped");
            if (!ready.empty())
            {
                auto result = std::move(ready.front());
                ready.pop_front();
                return result;
            }
            pollfd descriptors[]{ { stop.get(), POLLIN, 0 }, { tun.get(), POLLIN, 0 }, { queue->fd(), POLLIN, 0 } };
            const auto polled = ::poll(descriptors, 3, -1);
            if (polled < 0 && errno == EINTR)
                continue;
            if (polled < 0)
                linux_error("poll Linux capture");
            if (stopping)
                continue;
            if (descriptors[0].revents || (descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
                (descriptors[2].revents & (POLLERR | POLLHUP | POLLNVAL)))
                throw std::runtime_error("Linux capture descriptor failed");
            if (descriptors[2].revents & POLLIN)
            {
                auto packets = queue->receive();
                try
                {
                    for (auto &packet : packets)
                    {
                        auto verdict = std::make_shared<detail::QueueVerdict>(queue, packet.id, std::move(packet.bytes));
                        ready.push_back({ verdict->original, std::move(verdict) });
                    }
                }
                catch (...)
                {
                    queue->close();
                    throw;
                }
            }
            if (descriptors[1].revents & POLLIN)
            {
                const auto length = ::read(tun.get(), buffer.data(), buffer.size());
                if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                    continue;
                if (length < 0)
                    linux_error("read TUN");
                if (length == 0)
                    throw std::runtime_error("TUN returned an empty packet");
                if (buffer[0] >> 4 != 4)
                    continue;
                return { Bytes(buffer.begin(), buffer.begin() + length), {} };
            }
        }
    }

    void send(std::span<std::uint8_t> bytes, const PacketAddress &address)
    {
        std::lock_guard lock(io_mutex);
        if (stopping)
            throw std::system_error(ECANCELED, std::generic_category(), "Linux packet send stopped");
        checksums(bytes);
#ifdef __ANDROID__
        // Local raw delivery enters loopback, which Android permits alongside VPN interface isolation.
        const bool application = false;
        (void)address;
#else
        const bool application = !send_only && address.origin == PacketAddress::Origin::Application;
#endif
        const auto fd = application ? tun.get() : raw.get();
        sockaddr_in destination{};
        destination.sin_family = AF_INET;
        std::memcpy(&destination.sin_addr.s_addr, bytes.data() + 16, sizeof(destination.sin_addr.s_addr));
        for (;;)
        {
            const auto length = application ? ::write(fd, bytes.data(), bytes.size()) :
                ::sendto(fd, bytes.data(), bytes.size(), 0, reinterpret_cast<const sockaddr *>(&destination),
                         sizeof(destination));
            if (length < 0 && errno == EINTR)
                continue;
            if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            {
                wait_writable(fd, stop.get(), stopping);
                continue;
            }
            if (length < 0)
                linux_error(application ? "write TUN" : "send raw IPv4");
            if (static_cast<std::size_t>(length) != bytes.size())
                throw std::runtime_error("Linux packet send returned a short packet");
            return;
        }
    }

    void shutdown() noexcept
    {
        if (queue)
        {
            queue->stop(stopping);
            return;
        }
        if (!stopping.exchange(true) && stop.get() >= 0)
        {
            const std::uint64_t one = 1;
            const auto ignored = ::write(stop.get(), &one, sizeof(one));
            (void)ignored;
        }
    }

    void close() noexcept
    {
        shutdown();
        {
            std::unique_lock lock(reader_mutex);
            reader_finished.wait(lock, [&] { return readers == 0; });
        }
        std::scoped_lock lock(control_mutex, io_mutex);
        ready.clear();
        if (queue)
            queue->close();
        const auto cleanup = [&](std::vector<std::string> arguments) {
            try
            {
                firewall(std::move(arguments));
                return true;
            }
            catch (const std::exception &error)
            {
                std::cerr << "Linux capture cleanup: " << error.what() << '\n';
                return false;
            }
        };
        if (input_jump && cleanup({ "-D", "INPUT", "-j", input_chain }))
            input_jump = false;
        if (input_created && !input_jump)
        {
            if (cleanup({ "-F", input_chain }) && cleanup({ "-X", input_chain }))
                input_created = false;
        }
        if (output_jump && cleanup({ "-D", "OUTPUT", "-j", output_chain }))
            output_jump = false;
        if (output_created && !output_jump)
        {
            if (cleanup({ "-F", output_chain }) && cleanup({ "-X", output_chain }))
                output_created = false;
        }
        if (forward_jump && cleanup({ "-D", "FORWARD", "-j", forward_chain }))
            forward_jump = false;
        if (forward_created && !forward_jump)
        {
            if (cleanup({ "-F", forward_chain }) && cleanup({ "-X", forward_chain }))
                forward_created = false;
        }
        if (!input_created && !output_created)
            flows.clear();
#ifdef __ANDROID__
        try
        {
            if (rule_created)
            {
                run_tool(route_tool, { "-4", "rule", "del", "priority", std::to_string(AndroidRulePriority),
                                       "to", virtual_route, "lookup", std::to_string(AndroidRouteTable) });
                rule_created = false;
            }
            if (route_created)
            {
                run_tool(route_tool, { "-4", "route", "del", virtual_route, "dev", TunName,
                                       "table", std::to_string(AndroidRouteTable) });
                route_created = false;
            }
        }
        catch (const std::exception &error)
        {
            std::cerr << "Android route cleanup: " << error.what() << '\n';
        }
#endif
        tun.reset();
        raw.reset();
        stop.reset();
    }
};

Divert::Divert(
    std::uint32_t virtual_ip, std::uint32_t tun_address, const std::vector<std::string> &lan_interfaces) :
    impl_(std::make_unique<Impl>())
{
    impl_->initialize_capture(virtual_ip, tun_address, lan_interfaces);
}

Divert::Divert(bool send_only) : impl_(std::make_unique<Impl>())
{
    if (!send_only)
        throw std::invalid_argument("Linux injector requires send_only=true");
    impl_->send_only = true;
    impl_->initialize_raw();
}

Divert::~Divert() = default;
Divert::Divert(Divert &&other) noexcept = default;
Divert &Divert::operator=(Divert &&other) noexcept = default;

Captured
Divert::recv(std::span<std::uint8_t> buffer)
{
    if (!impl_)
        throw std::runtime_error("Linux Divert is closed");
    try
    {
        auto pending = impl_->receive(buffer);
        Captured captured;
        captured.bytes = std::move(pending.bytes);
        captured.address.Outbound = !pending.verdict;
        captured.address.origin = pending.verdict ? PacketAddress::Origin::Transport : PacketAddress::Origin::Application;
        captured.address.verdict_ = std::move(pending.verdict);
        return captured;
    }
    catch (...)
    {
        impl_->shutdown();
        throw;
    }
}

void
Divert::send(std::span<std::uint8_t> bytes, PacketAddress address)
{
    if (!impl_)
        throw std::runtime_error("Linux Divert is closed");
    if (!impl_->send_only && address.origin == PacketAddress::Origin::Transport)
    {
        if (!address.verdict_)
            throw std::runtime_error("NFQUEUE packet address has no verdict owner");
        address.verdict_->accept(bytes);
        return;
    }
    impl_->send(bytes, address);
}

void
Divert::add_flow(std::uint32_t local, std::uint32_t remote, std::uint16_t local_port, std::uint16_t remote_port)
{
    if (!impl_)
        throw std::runtime_error("Linux Divert is closed");
    impl_->add_flow({ local, remote, local_port, remote_port });
}

void
Divert::remove_flow(std::uint32_t local, std::uint32_t remote, std::uint16_t local_port, std::uint16_t remote_port)
{
    if (impl_)
        impl_->remove_flow({ local, remote, local_port, remote_port });
}

void Divert::shutdown_recv()
{
    if (impl_)
        impl_->shutdown();
}

void Divert::close() noexcept
{
    if (impl_)
        impl_->close();
}

} // namespace ft
