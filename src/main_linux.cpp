#include "client_cli.hpp"

#include <net/if.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <toml++/toml.hpp>

#include <algorithm>
#include <charconv>
#include <csignal>
#include <exception>
#include <iostream>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

namespace {

std::string
base64(const ft::Key &key)
{
    std::string text(45, '\0');
    const auto written = EVP_EncodeBlock(
        reinterpret_cast<unsigned char *>(text.data()), key.data(), static_cast<int>(key.size()));
    if (written != 44)
        throw std::runtime_error("Base64 encoding failed");
    text.resize(static_cast<std::size_t>(written));
    return text;
}

ft::Key
decode_key(const std::string &text)
{
    if (text.size() != 44 || text.back() != '=' ||
        !std::all_of(text.begin(), text.end() - 1, [](unsigned char value) {
            return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
                   (value >= '0' && value <= '9') || value == '+' || value == '/';
        }))
        throw std::runtime_error("key requires Base64 encoding of 32 random bytes");
    std::array<std::uint8_t, 33> decoded{};
    const auto written = EVP_DecodeBlock(
        decoded.data(), reinterpret_cast<const unsigned char *>(text.data()), static_cast<int>(text.size()));
    ft::Key key{};
    if (written == static_cast<int>(decoded.size()))
        std::copy_n(decoded.begin(), key.size(), key.begin());
    OPENSSL_cleanse(decoded.data(), decoded.size());
    if (written != 33 || base64(key) != text)
        throw std::runtime_error("key requires Base64 encoding of 32 random bytes");
    return key;
}

std::uint32_t
unicast_address(const std::string &text, std::string_view field)
{
    std::error_code error;
    const auto address = asio::ip::make_address_v4(text, error);
    const auto value = address.to_uint();
    const auto first = value >> 24;
    if (error || first == 0 || first == 127 || first >= 224)
        throw std::runtime_error(std::string(field) + " requires a unicast IPv4 address");
    return value;
}

ft::Config
configuration(const toml::table &table)
{
    auto require = [&](std::string_view name) {
        auto value = table[name].value<std::string>();
        if (!value)
            throw std::runtime_error("missing string field: " + std::string(name));
        return *value;
    };
    const auto mode = require("mode");
    if (mode == "server")
        throw std::runtime_error("TODO: Linux server mode is not implemented");
    if (mode != "client")
        throw std::runtime_error("mode must be client");
    for (auto &[name, value] : table)
        if (name != "mode" && name != "endpoint" && name != "key" && name != "virtual_ip" && name != "tun_address" &&
            name != "lan_interfaces" && name != "udp_path_lifetime_seconds")
            throw std::runtime_error("unknown configuration field: " + std::string(name.str()));

    auto address = require("endpoint");
    const auto colon = address.rfind(':');
    if (colon == std::string::npos || colon == 0 || address.find(':') != colon)
        throw std::runtime_error("endpoint requires IPv4 or domain host:port");
    unsigned port{};
    const auto result = std::from_chars(address.data() + colon + 1, address.data() + address.size(), port);
    if (result.ec != std::errc{} || result.ptr != address.data() + address.size() || port < 1 || port > 65535)
        throw std::runtime_error("port must be 1..65535");

    ft::Config config{ false, std::move(address), decode_key(require("key")) };
    if (table.contains("udp_path_lifetime_seconds"))
    {
        const auto lifetime = table["udp_path_lifetime_seconds"].value_exact<std::int64_t>();
        if (!lifetime || *lifetime < 1 || *lifetime > 3600)
            throw std::runtime_error("udp_path_lifetime_seconds must be an integer in 1..3600");
        config.udp_path_lifetime = std::chrono::seconds(*lifetime);
    }
    if (table.contains("virtual_ip"))
        config.virtual_ip = unicast_address(require("virtual_ip"), "virtual_ip");
    if (table.contains("tun_address"))
        config.tun_address = unicast_address(require("tun_address"), "tun_address");
    if (table.contains("lan_interfaces"))
    {
        const auto interfaces = table["lan_interfaces"].as_array();
        if (!interfaces)
            throw std::runtime_error("lan_interfaces requires an array of interface names");
        for (const auto &entry : *interfaces)
        {
            auto name = entry.value<std::string>();
            if (!name || name->empty() || name->size() >= IFNAMSIZ || name->find_first_of("*?+[]") != std::string::npos)
                throw std::runtime_error("lan_interfaces requires exact interface names of 1..15 bytes");
            config.lan_interfaces.push_back(std::move(*name));
        }
    }
    if (config.virtual_ip == config.tun_address)
        throw std::runtime_error("virtual_ip and tun_address must differ");
#ifdef __ANDROID__
    if (!config.lan_interfaces.empty())
        throw std::runtime_error("Android client requires local application mode: lan_interfaces must be empty");
#endif
    std::error_code error;
    const auto host = asio::ip::make_address_v4(config.address.substr(0, colon), error);
    if (!error && (host.is_unspecified() || host.to_uint() == config.virtual_ip))
        throw std::runtime_error("endpoint must be a reachable server address");
    return config;
}

int
run_runtime(ft::Config config, bool supervised)
{
    asio::io_context io;
    ft::Runtime runtime(io, std::move(config));
    asio::signal_set signals(io, SIGINT, SIGTERM);
    signals.async_wait([&](const std::error_code &error, int) {
        if (!error)
            runtime.stop();
    });
    asio::posix::stream_descriptor control(io);
    if (supervised)
    {
        control.assign(STDIN_FILENO);
        control.async_wait(asio::posix::stream_descriptor::wait_read, [&](const std::error_code &) {
            runtime.stop();
        });
    }
    runtime.start();

    std::mutex failure_mutex;
    std::exception_ptr failure;
    auto record_failure = [&] {
        std::lock_guard lock(failure_mutex);
        if (!failure)
            failure = std::current_exception();
    };
    auto run_io = [&] {
        for (;;)
            try
            {
                io.run();
                return;
            }
            catch (...)
            {
                record_failure();
                runtime.stop();
            }
    };
    std::vector<std::jthread> workers;
    try
    {
        const unsigned count = std::clamp(std::thread::hardware_concurrency(), 2u, 4u);
        for (unsigned i = 1; i < count; ++i)
            workers.emplace_back(run_io);
        run_io();
    }
    catch (...)
    {
        record_failure();
        runtime.stop();
        run_io();
    }
    workers.clear();
    if (failure)
        std::rethrow_exception(failure);
    return runtime.failed() ? 1 : 0;
}

} // namespace

int
main(int argc, char **argv)
{
    try
    {
        if (argc == 2 && std::string_view(argv[1]) == "genkey")
        {
            ft::Key key{};
            ft::random_bytes(key);
            std::cout << base64(key) << '\n';
            OPENSSL_cleanse(key.data(), key.size());
            return 0;
        }
        const std::string_view command = argc > 1 ? argv[1] : "";
        const bool debug = (command == "run" || command == "forward") &&
                           std::string_view(argv[argc - 1]) == "--debug";
        if (debug)
            --argc;
        if (!(argc == 3 && (command == "run" || command == "check" || command == "ping")) &&
            !(argc == 5 && command == "forward"))
            throw std::runtime_error(
                "usage: flowtunnel genkey | check|ping <config.toml> | run <config.toml> [--debug] | forward <config.toml> <local> <target> [--debug]");
        // The Android service keeps stdin open after a NUL-terminated TOML document.
        const bool supervised = std::string_view(argv[2]) == "-";
        std::string document;
        if (supervised && (!std::getline(std::cin, document, '\0') || std::cin.eof()))
            throw std::runtime_error("incomplete configuration on stdin");
        auto config = configuration(supervised ? toml::parse(document) : toml::parse_file(argv[2]));
        if (debug)
        {
            if (config.server)
                throw std::runtime_error("--debug requires client mode");
            config.traffic = std::make_shared<ft::Traffic>();
        }
        if (command == "ping")
            return ft::run_ping(config);
        if (command == "forward")
            return ft::run_forward(config, ft::forward_port(argv[3]), ft::forward_port(argv[4]), supervised);
        if (command == "check")
        {
            const auto port = std::stoi(config.address.substr(config.address.rfind(':') + 1));
            std::cout << "{\"mode\":\"client\",\"port\":" << port << ",\"virtual_ip\":\""
                      << asio::ip::address_v4(config.virtual_ip).to_string() << "\",\"lan_interfaces\":"
                      << config.lan_interfaces.size() << "}\n";
            return 0;
        }
        return run_runtime(std::move(config), supervised);
    }
    catch (const std::exception &error)
    {
        std::cerr << "fatal: " << error.what() << std::endl;
        return 1;
    }
}
