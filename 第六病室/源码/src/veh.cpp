#include "veh.hpp"

#include <windows.h>

#include <algorithm>
#include <vector>

#include "challenge_data.hpp"
#include "tls_callback.hpp"

namespace sixthward {
namespace {

constexpr DWORD kSixthWardExceptionCode = 0xE06D5706;

PVOID g_handler = nullptr;
std::vector<unsigned char>* g_pending_target = nullptr;
bool g_trigger_completed = false;

LONG NTAPI SixthWardHandler(struct _EXCEPTION_POINTERS* info) {
    if (info == nullptr || info->ExceptionRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (info->ExceptionRecord->ExceptionCode != kSixthWardExceptionCode) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_pending_target == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const unsigned char tls_bias = GetTlsBias();
    for (std::size_t index = 0; index < std::size(kEncryptedTarget); ++index) {
        (*g_pending_target)[index] = static_cast<unsigned char>(
            (kEncryptedTarget[index] ^ kDecryptXor[index]) ^ tls_bias);
    }
    g_trigger_completed = true;

    return EXCEPTION_CONTINUE_EXECUTION;
}

}  // namespace

void InstallVectoredHandler() {
    if (g_handler == nullptr) {
        g_handler = AddVectoredExceptionHandler(1, SixthWardHandler);
    }
}

bool TriggerSixthWardPath(std::vector<unsigned char>& decrypted_target) {
    InstallVectoredHandler();
    if (g_handler == nullptr) {
        return false;
    }

    decrypted_target.assign(std::size(kEncryptedTarget), 0);
    g_pending_target = &decrypted_target;
    g_trigger_completed = false;
    RaiseException(kSixthWardExceptionCode, 0, 0, nullptr);
    g_pending_target = nullptr;

    return g_trigger_completed;
}

}  // namespace sixthward
