#include <exception>
#include <iostream>
#include <string_view>
void
serve_loopback();
void
test_protocol();
void
test_packet();
void
test_stream();
void
test_datagram_ack();
int
main(int argc, char **argv)
{
    try
    {
        if (argc == 2 && std::string_view(argv[1]) == "serve")
        {
            serve_loopback();
            return 0;
        }
        test_protocol();
        test_packet();
        test_stream();
        test_datagram_ack();
        std::cout << "Protocol, packet, stream and datagram ACK tests passed\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
