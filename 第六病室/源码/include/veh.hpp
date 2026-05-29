#pragma once
#include <vector>

namespace sixthward {
void InstallVectoredHandler();
bool TriggerSixthWardPath(std::vector<unsigned char>& decrypted_target);
}
