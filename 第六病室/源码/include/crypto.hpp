#pragma once
#include <cstddef>
#include <string>
#include <vector>

namespace sixthward {
std::vector<std::string> LoadRoomRecords();
std::vector<unsigned char> DeriveDynamicKey(const std::vector<std::string>& records, std::size_t length);
std::vector<unsigned char> TransformInput(const std::string& input, const std::vector<unsigned char>& key);
bool LooksLikeFlag(const std::string& input);
bool IsFakeFlag(const std::string& input);
}
