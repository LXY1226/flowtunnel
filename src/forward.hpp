#pragma once

#include "protocol.hpp"
#include "traffic.hpp"
#include <asio/io_context.hpp>
#include <string>

namespace ft {

// Bind both loopback listeners before returning. Run io on a single thread.
void
start_forward(asio::io_context &io, std::string endpoint, Key key, std::uint16_t local_port, std::uint16_t target_port,
              std::shared_ptr<Traffic> traffic = {});

} // namespace ft
