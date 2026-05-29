#include "crypto.hpp"

#include <windows.h>

#include <cstdint>
#include <stdexcept>

#include "challenge_data.hpp"
#include "resource_ids.hpp"

namespace sixthward {
namespace {

std::string LoadResourceText(int resource_id) {
    HRSRC resource_info = FindResourceA(nullptr, MAKEINTRESOURCEA(resource_id), RT_RCDATA);
    if (resource_info == nullptr) {
        throw std::runtime_error("FindResourceA failed");
    }

    HGLOBAL resource_handle = LoadResource(nullptr, resource_info);
    if (resource_handle == nullptr) {
        throw std::runtime_error("LoadResource failed");
    }

    const DWORD resource_size = SizeofResource(nullptr, resource_info);
    const auto* resource_bytes = static_cast<const char*>(LockResource(resource_handle));
    if (resource_bytes == nullptr) {
        throw std::runtime_error("LockResource failed");
    }

    return std::string(resource_bytes, resource_bytes + resource_size);
}

std::uint64_t RollingHash(const std::string& text) {
    std::uint64_t acc = 0x45D9F3BULL;
    for (std::size_t index = 0; index < text.size(); ++index) {
        acc = ((acc << 5) - acc + static_cast<unsigned char>(text[index]) + index) & 0xFFFFFFFFFFFFFFFFULL;
    }
    return acc;
}

std::uint64_t SeedFromHashes(const std::vector<std::uint64_t>& hashes) {
    std::uint64_t state = 0xC0FFEE1234ABCDEFULL;
    for (std::size_t index = 0; index < hashes.size(); ++index) {
        state ^= hashes[index] + (index * 0x9E3779B97F4A7C15ULL);
        state = (state << 7) | (state >> (64 - 7));
    }
    return state;
}

std::uint64_t Xorshift64Star(std::uint64_t state) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * 0x2545F4914F6CDD1DULL;
}

unsigned char RotateLeft(unsigned char value, int shift) {
    constexpr int kWidth = 8;
    shift %= kWidth;
    return static_cast<unsigned char>((value << shift) | (value >> (kWidth - shift)));
}

unsigned char RotateRight(unsigned char value, int shift) {
    constexpr int kWidth = 8;
    shift %= kWidth;
    return static_cast<unsigned char>((value >> shift) | (value << (kWidth - shift)));
}

void SwapGroups(std::vector<unsigned char>& data) {
    for (std::size_t offset = 0; offset + 3 < data.size(); offset += 4) {
        const unsigned char first = data[offset];
        const unsigned char second = data[offset + 1];
        const unsigned char third = data[offset + 2];
        const unsigned char fourth = data[offset + 3];
        data[offset] = third;
        data[offset + 1] = first;
        data[offset + 2] = fourth;
        data[offset + 3] = second;
    }
}

}  // namespace

std::vector<std::string> LoadRoomRecords() {
    return {
        LoadResourceText(IDR_ROOM1),
        LoadResourceText(IDR_ROOM2),
        LoadResourceText(IDR_ROOM3),
        LoadResourceText(IDR_ROOM4),
        LoadResourceText(IDR_ROOM5),
        LoadResourceText(IDR_ROOM6),
    };
}

std::vector<unsigned char> DeriveDynamicKey(const std::vector<std::string>& records, std::size_t length) {
    constexpr std::size_t kRequiredRecordCount = 5;
    if (records.size() < kRequiredRecordCount) {
        throw std::invalid_argument("DeriveDynamicKey requires at least 5 records");
    }

    const std::size_t hash_count = kRequiredRecordCount;
    std::vector<std::uint64_t> hashes;
    hashes.reserve(hash_count);
    for (std::size_t index = 0; index < hash_count; ++index) {
        hashes.push_back(RollingHash(records[index]));
    }

    std::uint64_t state = SeedFromHashes(hashes);
    std::vector<unsigned char> key;
    key.reserve(length);
    for (std::size_t index = 0; index < length; ++index) {
        state = Xorshift64Star(state);
        key.push_back(static_cast<unsigned char>((state >> 56) & 0xFFU));
    }
    return key;
}

std::vector<unsigned char> TransformInput(const std::string& input, const std::vector<unsigned char>& key) {
    if (key.size() < input.size()) {
        throw std::invalid_argument("TransformInput requires a key at least as long as the input");
    }

    std::vector<unsigned char> output;
    output.reserve(input.size());
    for (std::size_t index = 0; index < input.size(); ++index) {
        unsigned char value = static_cast<unsigned char>(input[index]) ^ key[index];
        if (index % 2 == 0) {
            value = RotateLeft(value, 3);
        } else {
            value = RotateRight(value, 2);
        }
        value ^= static_cast<unsigned char>((index * 7 + 0x13) & 0xFF);
        output.push_back(value);
    }
    SwapGroups(output);
    return output;
}

bool LooksLikeFlag(const std::string& input) {
    return input.size() == kFlagLength && input.rfind("flag{", 0) == 0 && input.back() == '}';
}

bool IsFakeFlag(const std::string& input) {
    return input == "flag{patient_06_is_gone}";
}

}  // namespace sixthward
