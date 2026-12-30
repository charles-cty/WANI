#include "broker/machine.hpp"
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
void rejected(const std::string& text)
{
    try {
        std::istringstream input(text);
        wani::read_machine(input);
    } catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("Invalid profile was accepted");
}
}

int main()
{
    try {
        wani::MachineProfile profile;
        wani::validate_machine(profile);
        std::ostringstream encoded;
        wani::write_machine(encoded, profile);
        std::istringstream input(encoded.str());
        const auto decoded = wani::read_machine(input);
        std::ostringstream difference;
        wani::diff_machine(difference, profile, decoded);
        require(difference.str().empty(), "Profile round trip differs");
        std::istringstream bad_host("WANI-MACHINE 1\nidentity.computer=BAD NAME\n");
        bool bad_host_rejected = false;
        try { wani::read_machine(bad_host); }
        catch (const std::invalid_argument&) { bad_host_rejected = true; }
        require(bad_host_rejected, "Invalid computer name was accepted");
        std::istringstream custom_profile("WANI-MACHINE 1\nidentity.computer=DESKTOP-TEST01\nnetwork.ip=10.0.0.42\nnetwork.dns=1.1.1.1\nnetwork.mac=02-11-22-33-44-55\n");
        const auto custom = wani::read_machine(custom_profile);
        wani::validate_machine(custom);
        require(custom.computer_name == "DESKTOP-TEST01" &&
            custom.network_ip == "10.0.0.42" && custom.network_dns == "1.1.1.1" &&
            custom.network_mac == "02-11-22-33-44-55", "Custom profile fields differ");
        rejected("WANI-MACHINE 1\nnetwork.ip=999.0.0.1\n");
        rejected("WANI-MACHINE 1\nnetwork.dns=not-an-ip\n");
        rejected("WANI-MACHINE 1\nnetwork.mac=02-11-22\n");
        rejected("");
        rejected("WANI-MACHINE 2\n");
        rejected("WANI-MACHINE 1\nunknown=value\n");
        rejected("WANI-MACHINE 1\nnls.ansi_code_page=1\nnls.ansi_code_page=1\n");
        rejected("WANI-MACHINE 1\nnls.ansi_code_page=-1\n");
        rejected("WANI-MACHINE 1\nnls.ansi_code_page=\n");
        rejected("WANI-MACHINE 1\nnls.ansi_code_page=4294967296\n");
        rejected("WANI-MACHINE 1\nos.major=10\n");
        rejected("WANI-MACHINE 1\nos.minor=0\n");
        rejected("WANI-MACHINE 1\nos.build=22631\n");
        rejected("WANI-MACHINE 1\nmemory.page_bytes=4096\n");
        rejected("WANI-MACHINE 1\nmemory.allocation_granularity=65536\n");
        rejected("WANI-MACHINE 1\nnls.user_locale=en-US!\n");
        rejected("WANI-MACHINE 1\nstorage.namespace=bad\n");
        rejected("WANI-MACHINE 1\nstorage.identity=physical\n");
        rejected("WANI-MACHINE 1\n" + std::string(65536, '#'));
        rejected(std::string("WANI-MACHINE 1\nnls.ui_locale=en") + '\0' + "US\n");
        std::istringstream crlf("# Profile\r\nWANI-MACHINE 1\r\n nls.user_locale = zh-CN \r\n");
        require(wani::read_machine(crlf).user_locale == "zh-CN", "CRLF profile was rejected");
        std::cout << "Machine profile tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
