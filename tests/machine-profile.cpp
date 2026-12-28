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
        std::istringstream observed("WANI-MACHINE 1\nprocessor.logical=32\n");
        const auto hardware = wani::read_machine(observed);
        require(hardware.processors == 32, "Observed topology was changed");
        bool unsupported = false;
        try { wani::validate_machine(hardware); }
        catch (const std::invalid_argument&) { unsupported = true; }
        require(unsupported, "Unsupported topology was accepted");
        wani::diff_machine(difference, profile, hardware);
        require(difference.str() == "processor.logical: 1 -> 32\n", "Property diff differs");
        rejected("");
        rejected("WANI-MACHINE 2\n");
        rejected("WANI-MACHINE 1\nunknown=value\n");
        rejected("WANI-MACHINE 1\nprocessor.logical=1\nprocessor.logical=1\n");
        rejected("WANI-MACHINE 1\nprocessor.logical=-1\n");
        rejected("WANI-MACHINE 1\nprocessor.logical=\n");
        rejected("WANI-MACHINE 1\nprocessor.logical=4294967296\n");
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
