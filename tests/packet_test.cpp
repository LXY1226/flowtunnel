#include "packet.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

constexpr std::uint32_t Client = 0xc000020a;
constexpr std::uint32_t Virtual = 0x0ac80001;

void
require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

template <typename Action>
void
reject(Action action, const std::string &message)
{
    try
    {
        action();
    }
    catch (const std::exception &)
    {
        return;
    }
    throw std::runtime_error(message);
}

void
write16(ft::Bytes &bytes, std::size_t offset, std::uint16_t value)
{
    bytes[offset] = static_cast<std::uint8_t>(value >> 8);
    bytes[offset + 1] = static_cast<std::uint8_t>(value);
}

ft::Bytes
with_tcp_options(std::span<const std::uint8_t> options, std::uint8_t flags = ft::Syn)
{
    auto bytes = ft::tcp_packet(Client, Virtual, 1, 2, 0, 0, flags, {});
    bytes.resize(40);
    bytes.insert(bytes.end(), options.begin(), options.end());
    write16(bytes, 2, static_cast<std::uint16_t>(bytes.size()));
    bytes[32] = static_cast<std::uint8_t>(((20 + options.size()) / 4) << 4);
    return bytes;
}

ft::Bytes
patterned(std::size_t size)
{
    ft::Bytes bytes(size);
    for (std::size_t i = 0; i < size; ++i)
    {
        bytes[i] = static_cast<std::uint8_t>(i * 31);
    }
    return bytes;
}

ft::Packet
fragment(const ft::Bytes &original, std::uint16_t id, std::size_t offset, std::size_t size, bool more)
{
    ft::Bytes bytes(original.begin(), original.begin() + 20);
    bytes.insert(bytes.end(), original.begin() + 20 + offset, original.begin() + 20 + offset + size);
    write16(bytes, 2, static_cast<std::uint16_t>(bytes.size()));
    write16(bytes, 4, id);
    write16(bytes, 6, static_cast<std::uint16_t>(offset / 8) | (more ? 0x2000 : 0));
    return ft::Packet::parse(std::move(bytes));
}

void
test_parse_and_marker()
{
    const auto payload = patterned(31);
    const auto tcp =
        ft::Packet::parse(ft::tcp_packet(Client, Virtual, 49152, 445, 123, 456, ft::Psh | ft::Ack, payload, true));
    require(
        tcp.src == Client && tcp.dst == Virtual && tcp.src_port == 49152 && tcp.dst_port == 445 && tcp.seq == 123 &&
            tcp.ack == 456 && tcp.flags == (ft::Psh | ft::Ack) && tcp.has_marker() &&
            std::ranges::equal(tcp.payload(), payload),
        "TCP parse changed flow identity or payload");
    const auto udp = ft::Packet::parse(ft::udp_packet(Client, Virtual, 49153, 3389, payload));
    require(
        udp.protocol == 17 && udp.src_port == 49153 && udp.dst_port == 3389 && !udp.has_marker() &&
            std::ranges::equal(udp.payload(), payload),
        "UDP parse changed flow identity or payload");
    require(
        ft::Packet::parse(ft::udp_packet(Client, Virtual, 1, 2, {})).payload().empty(), "empty UDP datagram changed");

    const auto plain = ft::tcp_packet(Client, Virtual, 1, 2, 0, 0, ft::Syn, {}, false);
    auto invalid = plain;
    invalid.resize(19);
    reject([&] { ft::Packet::parse(invalid); }, "short IPv4 packet accepted");
    invalid = plain;
    invalid[0] = 0x65;
    reject([&] { ft::Packet::parse(invalid); }, "non-IPv4 packet accepted");
    invalid = plain;
    invalid[0] = 0x44;
    reject([&] { ft::Packet::parse(invalid); }, "undersized IPv4 header accepted");
    invalid = plain;
    write16(invalid, 2, static_cast<std::uint16_t>(plain.size() + 1));
    reject([&] { ft::Packet::parse(invalid); }, "oversized IPv4 total length accepted");
    invalid = plain;
    write16(invalid, 2, 19);
    reject([&] { ft::Packet::parse(invalid); }, "IPv4 total length below header accepted");
    invalid = plain;
    invalid[32] = 0x40;
    reject([&] { ft::Packet::parse(invalid); }, "undersized TCP header accepted");
    invalid = plain;
    invalid[32] = 0xf0;
    reject([&] { ft::Packet::parse(invalid); }, "oversized TCP header accepted");
    invalid = ft::udp_packet(Client, Virtual, 1, 2, payload);
    write16(invalid, 24, 8);
    reject([&] { ft::Packet::parse(invalid); }, "inconsistent UDP length accepted");
    auto padded = plain;
    padded.insert(padded.end(), { 1, 2, 3 });
    require(ft::Packet::parse(padded).bytes.size() == plain.size(), "trailing IP padding became payload");

    const std::array<std::uint8_t, 8> marker{ 254, 8, 'F', 'T', '0', '1', 0, 1 };
    for (const auto &prefix : std::vector<ft::Bytes>{ {}, { 1, 1, 1, 1 }, { 2, 4, 5, 180 } })
    {
        auto options = prefix;
        options.insert(options.end(), marker.begin(), marker.end());
        auto bytes = with_tcp_options(options);
        require(ft::Packet::parse(bytes).has_marker(), "valid marker with TCP options rejected");
    }
    for (const auto &options : std::vector<ft::Bytes>{ { 0, 0, 0, 0, 254, 8, 'F', 'T', '0', '1', 0, 1 },
                                                       { 254, 1, 0, 0 },
                                                       { 254, 8, 'F', 'T' },
                                                       { 254, 8, 'F', 'T', '0', '1', 0, 2 } })
    {
        auto bytes = with_tcp_options(options);
        require(!ft::Packet::parse(bytes).has_marker(), "invalid or terminated marker options accepted");
    }
}

void
test_window_advertisement()
{
    const std::array<std::uint8_t, 4> scale{ 1, 3, 3, 8 };
    for (const auto flags : { ft::Syn, static_cast<std::uint8_t>(ft::Syn | ft::Ack) })
    {
        const auto packet = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 1234, 5678, 100, 200, flags, {}, true));
        require(packet.transport_len == 36 && packet.payload().empty(), "SYN options changed the packet layout");
        require(packet.has_marker() && std::ranges::equal(std::span(packet.bytes).last(4), scale),
                "Fake TCP SYN window scale option changed");
        require(packet.bytes[34] == 255 && packet.bytes[35] == 255, "SYN window was scaled before negotiation");
    }
    for (const bool marker : { false, true })
    {
        for (const auto flags : { ft::Ack, static_cast<std::uint8_t>(ft::Psh | ft::Ack) })
        {
            const auto payload = flags & ft::Psh ? patterned(31) : ft::Bytes{};
            const auto packet =
                ft::Packet::parse(ft::tcp_packet(Client, Virtual, 1234, 5678, 100, 200, flags, payload, marker));
            const auto window = static_cast<std::uint32_t>((packet.bytes[34] << 8) | packet.bytes[35]);
            require(window == 4096 && (window << ft::FakeWindowScale) == 1048576,
                    "Fake TCP post-SYN window was not exactly one MiB");
            require(packet.transport_len == (marker ? 28u : 20u),
                    "post-SYN packet advertised a window scale or changed its header layout");
            require(std::ranges::equal(packet.payload(), payload), "window advertisement changed payload");
        }
    }

    const auto plain = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 1234, 5678, 100, 0, ft::Syn, {}));
    require(plain.transport_len == 24 && plain.maximum_segment_size() == 1460,
            "plain SYN did not advertise its maximum segment size");
}

void
test_maximum_segment_size()
{
    const auto payload = patterned(19);
    for (const auto flags : { ft::Syn, static_cast<std::uint8_t>(ft::Syn | ft::Ack) })
    {
        const auto packet = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 1234, 5678, 100, 200, flags, payload, true, 960));
        const std::array<std::uint8_t, 4> mss{ 2, 4, 3, 192 };
        require(packet.transport_len == 36 && packet.maximum_segment_size() == 960 && packet.has_marker(),
                "SYN maximum segment size or marker changed");
        require(std::ranges::equal(std::span(packet.bytes).subspan(48, 4), mss), "MSS option was not network byte order");
        require(packet.seq == 100 && packet.ack == 200 && packet.flags == flags &&
                    std::ranges::equal(packet.payload(), payload),
                "SYN MSS advertisement changed sequence or payload");
    }
    const auto data = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 1, 2, 100, 200, ft::Psh | ft::Ack, patterned(960), false, 960));
    require(data.bytes.size() == 1000 && data.transport_len == 20 && !data.maximum_segment_size(),
            "960-byte segment did not fit a 1000-byte IPv4 packet");

    require(!ft::Packet::parse(with_tcp_options({})).maximum_segment_size(), "absent MSS option produced a value");
    const std::array<std::uint8_t, 12> padded{ 1, 1, 1, 1, 2, 4, 3, 192, 0, 0, 0, 0 };
    require(ft::Packet::parse(with_tcp_options(padded)).maximum_segment_size() == 960,
            "MSS option after NOPs was not parsed");
    require(!ft::Packet::parse(with_tcp_options(padded, ft::Ack)).maximum_segment_size(),
            "MSS option outside SYN was used");
    const std::array<std::uint8_t, 4> zero{ 2, 4, 0, 0 };
    require(ft::Packet::parse(with_tcp_options(zero)).maximum_segment_size() == 0, "zero MSS value was hidden");
    for (const auto &options : std::vector<ft::Bytes>{ { 2, 3, 3, 192 }, { 2, 8, 0, 0 }, { 1, 1, 1, 2 },
                                                       { 2, 4, 3, 192, 254, 8, 'F', 'T' },
                                                       { 0, 0, 0, 0, 2, 4, 3, 192 } })
        require(!ft::Packet::parse(with_tcp_options(options)).maximum_segment_size(),
                "malformed or terminated MSS options produced a value");
    require(!ft::Packet::parse(ft::udp_packet(Client, Virtual, 1, 2, {})).maximum_segment_size(),
            "UDP packet produced a TCP MSS value");
}

void
test_reflection()
{
    const auto payload = patterned(13);
    auto request = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 49152, 445, 100, 200, ft::Ack, payload));
    request.reflect(34010, false);
    const auto reflected = ft::Packet::parse(request.bytes);
    require(
        reflected.src == Virtual && reflected.dst == Client && reflected.src_port == 49152 &&
            reflected.dst_port == 34010 && reflected.seq == 100 && reflected.ack == 200 &&
            std::ranges::equal(reflected.payload(), payload),
        "request reflection lost flow identity");
    auto reply = ft::Packet::parse(ft::tcp_packet(Client, Virtual, 34010, 49152, 200, 100, ft::Ack, payload));
    reply.reflect(445, true);
    const auto restored = ft::Packet::parse(reply.bytes);
    require(
        restored.src == Virtual && restored.dst == Client && restored.src_port == 445 && restored.dst_port == 49152 &&
            std::ranges::equal(restored.payload(), payload),
        "reply reflection lost flow identity");
}

void
test_ipv4_fragments()
{
    for (const auto size : { 4096u, 60000u, 65507u })
    {
        const auto payload = patterned(size);
        const auto original = ft::udp_packet(Client, Virtual, 50000, 3389, payload);
        std::vector<ft::Packet> parts;
        for (std::size_t offset = 0; offset < original.size() - 20; offset += 1480)
        {
            const auto count = std::min<std::size_t>(1480, original.size() - 20 - offset);
            parts.push_back(fragment(original, 77, offset, count, offset + count < original.size() - 20));
        }
        ft::IPReassembler assembler;
        for (std::size_t i = parts.size(); i-- > 0;)
        {
            const auto assembled = assembler.add(parts[i]);
            require(assembled.has_value() == (i == 0), "incomplete IPv4 fragment set delivered");
            if (assembled)
            {
                const auto packet = ft::Packet::parse(*assembled);
                require(
                    packet.fragment == 0 && std::ranges::equal(packet.payload(), payload),
                    "IPv4 reassembly corrupted UDP datagram");
            }
        }
    }

    const auto original = ft::udp_packet(Client, Virtual, 50000, 3389, patterned(4096));
    ft::IPReassembler missing;
    require(!missing.add(fragment(original, 1, 0, 1480, true)), "first IPv4 fragment delivered");
    require(
        !missing.add(fragment(original, 1, 2960, original.size() - 20 - 2960, false)),
        "IPv4 datagram delivered with missing middle fragment");
    reject([&] { missing.add(fragment(original, 1, 1472, 1480, true)); }, "overlapping IPv4 fragment accepted");
    require(!missing.add(fragment(original, 1, 0, 1480, true)), "invalid IPv4 assembly retained overlapping state");

    ft::IPReassembler bounds;
    reject([&] { bounds.add(fragment(original, 2, 0, 15, true)); }, "unaligned non-final IPv4 fragment accepted");
    auto excessive = fragment(original, 3, 0, 16, true).bytes;
    write16(excessive, 6, 0x3fff);
    reject([&] { bounds.add(ft::Packet::parse(excessive)); }, "IPv4 fragment above total size limit accepted");
    ft::IPReassembler conflicting_end;
    require(
        !conflicting_end.add(fragment(original, 4, 2960, original.size() - 20 - 2960, false)),
        "last fragment delivered alone");
    reject(
        [&] { conflicting_end.add(fragment(original, 4, 1480, 16, false)); },
        "inconsistent IPv4 final offset accepted");

    ft::IPReassembler limited;
    for (std::uint16_t id = 0; id < 128; ++id)
    {
        require(!limited.add(fragment(original, id, 0, 16, true)), "incomplete fragment delivered");
    }
    reject([&] { limited.add(fragment(original, 128, 0, 16, true)); }, "IPv4 incomplete assembly limit not enforced");
}

void
test_datagram_fragments()
{
    for (const auto size : { 0u, 1u, 1100u, 4096u, 60000u, 65507u })
    {
        const auto payload = patterned(size);
        const auto parts = ft::split_datagram(payload, 123, 1100);
        ft::DatagramAssembler assembler;
        for (std::size_t i = parts.size(); i-- > 0;)
        {
            const auto assembled = assembler.add(parts[i]);
            require(assembled.has_value() == (i == 0), "incomplete tunnel datagram delivered");
            if (assembled)
            {
                require(*assembled == payload, "tunnel datagram changed payload or boundary");
            }
        }
    }
    const auto parts = ft::split_datagram(patterned(4096), 123, 1100);
    ft::DatagramAssembler missing;
    for (std::size_t i = 0; i < parts.size(); ++i)
    {
        if (i != 1)
        {
            require(!missing.add(parts[i]), "tunnel datagram delivered with missing fragment");
        }
    }
    for (const bool overlap : { false, true })
    {
        ft::DatagramAssembler assembler;
        require(!assembler.add(parts[0]), "first tunnel fragment delivered");
        auto bad = parts[1];
        write16(bad, overlap ? 11 : 9, overlap ? 1099 : 4097);
        reject([&] { assembler.add(bad); }, "conflicting tunnel fragments accepted");
        require(!assembler.add(parts[0]), "conflicting tunnel datagram retained state");
    }
    reject([&] { ft::split_datagram(patterned(65508), 1, 1100); }, "oversized IPv4 UDP datagram accepted");
    reject([&] { ft::udp_packet(Client, Virtual, 1, 2, patterned(65508)); }, "oversized UDP packet accepted");
    reject([&] { ft::split_datagram(patterned(1), 1, 0); }, "zero fragment chunk accepted");
    auto bad_total = parts[0];
    write16(bad_total, 9, 65508);
    reject([&] { ft::DatagramAssembler{}.add(bad_total); }, "oversized datagram total accepted");
    auto bad_offset = parts[0];
    write16(bad_offset, 11, 4096);
    reject([&] { ft::DatagramAssembler{}.add(bad_offset); }, "datagram fragment outside total accepted");
    auto bad_kind = parts[0];
    bad_kind[0] = 3;
    reject([&] { ft::DatagramAssembler{}.add(bad_kind); }, "incorrect datagram kind accepted");
    ft::Bytes short_header(12);
    reject([&] { ft::DatagramAssembler{}.add(short_header); }, "short datagram fragment header accepted");
    auto empty_body = parts[0];
    empty_body.resize(ft::FragmentHeader);
    reject([&] { ft::DatagramAssembler{}.add(empty_body); }, "empty fragment of nonempty datagram accepted");

    ft::DatagramAssembler identity;
    for (const auto &complete : { ft::split_datagram(patterned(4096), 123, 4096)[0],
                                 ft::split_datagram({}, 123, 1100)[0] })
    {
        require(!identity.add(parts[0]), "incomplete identity test datagram delivered");
        reject([&] { identity.add(complete); }, "complete datagram bypassed a conflicting cached identity");
        require(identity.statistics().groups == 0 && identity.statistics().bytes == 0,
                "conflicting complete datagram retained cached state");
    }
    require(identity.add(ft::split_datagram(patterned(4096), 123, 4096)[0]) == patterned(4096),
            "fresh complete datagram failed after conflicting identity was removed");
    require(identity.statistics().peak_groups == 1 && identity.statistics().peak_bytes == 1100,
            "complete datagrams changed cache occupancy peaks");
}

void
test_datagram_slot_pressure()
{
    const auto payload = patterned(1101);
    ft::DatagramAssembler assembler;
    for (std::uint64_t index = 0; index < 1024; ++index)
    {
        require(!assembler.add(ft::split_datagram(payload, 10000 - index, 1100)[0]),
                "incomplete datagram delivered while filling slots");
    }
    const auto full = assembler.statistics();
    require(full.groups == 1024 && full.bytes == 1024 * 1100 && full.slot_evictions == 0,
            "assembler could not retain 1024 incomplete datagrams");
    for (std::uint64_t id = 20000; id < 20100; ++id)
    {
        require(assembler.add(ft::split_datagram(ft::Bytes{ 42 }, id, 1100)[0]) == ft::Bytes{ 42 },
                "complete single-fragment stream blocked by full slots");
    }
    require(assembler.add(ft::split_datagram({}, 20100, 1100)[0]) == ft::Bytes{},
            "empty datagram blocked by full slots");
    require(assembler.statistics().groups == full.groups && assembler.statistics().bytes == full.bytes &&
                assembler.statistics().slot_evictions == 0,
            "complete datagrams displaced pending assemblies");

    const auto newest = ft::split_datagram(payload, 30000, 1100);
    require(!assembler.add(newest[0]), "first fragment delivered during slot eviction");
    require(assembler.statistics().groups == 1024 && assembler.statistics().slot_evictions == 1,
            "slot pressure did not evict exactly one assembly");
    require(assembler.add(newest[1]) == payload, "new datagram could not complete after slot eviction");
    require(!assembler.add(ft::split_datagram(payload, 10000, 1100)[1]),
            "oldest datagram survived slot pressure");
    require(assembler.add(ft::split_datagram(payload, 8977, 1100)[1]) == payload,
            "slot eviction followed datagram ID order instead of creation order");

    const auto pending = assembler.statistics();
    std::this_thread::sleep_for(std::chrono::milliseconds(3100));
    require(assembler.add(ft::split_datagram(ft::Bytes{ 7 }, 40000, 1100)[0]) == ft::Bytes{ 7 },
            "single-fragment delivery failed while expiring cached datagrams");
    const auto expired = assembler.statistics();
    require(expired.groups == 0 && expired.bytes == 0 && expired.expired == pending.groups &&
                expired.peak_groups == 1024 && expired.peak_bytes == pending.peak_bytes,
            "expiration did not release storage or preserve cache statistics");
}

void
test_datagram_byte_pressure()
{
    const auto large = patterned(65507);
    const auto fill = [&](ft::DatagramAssembler &assembler) {
        for (std::uint64_t index = 0; index < 64; ++index)
        {
            require(!assembler.add(ft::split_datagram(large, 10000 - index, 65506)[0]),
                    "incomplete datagram delivered while filling bytes");
        }
        require(!assembler.add(ft::split_datagram(patterned(1921), 20000, 1920)[0]),
                "final incomplete datagram delivered while filling bytes");
        const auto full = assembler.statistics();
        require(full.groups == 65 && full.bytes == 4 * 1024 * 1024 && full.byte_evictions == 0,
                "assembler could not retain exactly four MiB of fragment payload");
    };

    ft::DatagramAssembler new_group;
    fill(new_group);
    const auto small = ft::split_datagram(patterned(2), 30000, 1);
    require(!new_group.add(small[0]), "first fragment delivered under byte pressure");
    require(new_group.statistics().byte_evictions == 1 && new_group.statistics().slot_evictions == 0 &&
                new_group.statistics().bytes <= ft::DatagramAssembler::MaxBufferedBytes,
            "byte pressure failed to evict one old group within the hard limit");
    require(!new_group.add(ft::split_datagram(large, 10000, 65506)[1]),
            "oldest byte-pressure assembly was retained");
    require(new_group.add(ft::split_datagram(large, 9999, 65506)[1]) == large,
            "byte eviction followed datagram ID order instead of creation order");
    require(new_group.add(small[1]) == patterned(2), "new datagram could not complete after byte eviction");

    ft::DatagramAssembler growing;
    fill(growing);
    require(growing.add(ft::split_datagram(large, 10000, 65506)[1]) == large,
            "oldest current group was evicted while receiving its final fragment");
    require(growing.statistics().byte_evictions == 1 && growing.statistics().groups == 63 &&
                growing.statistics().peak_bytes == ft::DatagramAssembler::MaxBufferedBytes,
            "existing-group growth corrupted byte accounting or exceeded the limit");

    ft::DatagramAssembler multiple;
    const auto payload = patterned(4097);
    for (std::uint64_t id = 0; id < 1024; ++id)
        require(!multiple.add(ft::split_datagram(payload, id, 4096)[0]), "incomplete full-cache datagram delivered");
    const auto incoming = ft::split_datagram(large, 20000, 65506);
    require(!multiple.add(incoming[0]), "large first fragment delivered while reclaiming cache");
    const auto reclaimed = multiple.statistics();
    require(reclaimed.slot_evictions == 1 && reclaimed.byte_evictions == 15 && reclaimed.groups == 1009 &&
                reclaimed.bytes == ft::DatagramAssembler::MaxBufferedBytes - 30,
            "combined slot and byte pressure did not reclaim enough oldest groups");
    require(multiple.add(incoming[1]) == large, "large datagram could not complete after multiple evictions");
}

} // namespace

void
test_packet()
{
    test_parse_and_marker();
    test_window_advertisement();
    test_maximum_segment_size();
    test_reflection();
    test_ipv4_fragments();
    test_datagram_fragments();
    test_datagram_slot_pressure();
    test_datagram_byte_pressure();
}
