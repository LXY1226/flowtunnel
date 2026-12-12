#pragma once

#ifdef __ANDROID__
#include <cerrno>
#include <sys/socket.h>
#include <system_error>

namespace ft {
inline void
protect_transport_socket(int fd)
{
    // netd preserves protectedFromVpn and selects the physical default network on connect.
    const unsigned mark = 0x20000;
    if (::setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0)
        throw std::system_error(errno, std::generic_category(), "protect Android transport socket");
}
} // namespace ft
#endif
