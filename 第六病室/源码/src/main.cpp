#include <iostream>
#include <string>
#include <vector>

#include "crypto.hpp"
#include "veh.hpp"

int main() {
    using namespace sixthward;

    InstallVectoredHandler();

    std::cout << "Abandoned Archive Terminal\n";
    std::cout << "Requesting sixth ward access phrase:\n> ";

    std::string input;
    std::getline(std::cin, input);

    if (IsFakeFlag(input)) {
        std::cout << "Patient record located. Archive record damaged. Access denied.\n";
        return 1;
    }

    if (!LooksLikeFlag(input)) {
        std::cout << "Archive record damaged. Access denied.\n";
        return 1;
    }

    try {
        const auto records = LoadRoomRecords();
        const auto dynamic_key = DeriveDynamicKey(records, input.size());

        std::vector<unsigned char> decrypted_target;
        if (!TriggerSixthWardPath(decrypted_target)) {
            std::cout << "Ward VI remains sealed.\n";
            return 1;
        }

        const auto transformed = TransformInput(input, dynamic_key);
        if (transformed == decrypted_target) {
            std::cout << "Access granted. Sixth ward ledger unlocked.\n";
            return 0;
        }
    } catch (...) {
        std::cout << "Ward VI remains sealed.\n";
        return 1;
    }

    std::cout << "Archive record damaged. Access denied.\n";
    return 1;
}
