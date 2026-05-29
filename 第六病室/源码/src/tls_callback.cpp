#include "tls_callback.hpp"

#include <windows.h>
#include <winternl.h>

#include <cstring>

#include "challenge_data.hpp"

extern "C" {
using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
}

namespace sixthward {
namespace {

unsigned char g_tls_bias = 0;

void DetectDebuggerBias() {
    unsigned char bias = 0;
    if (IsDebuggerPresent() != FALSE) {
        bias ^= kTlsBiasMask;
    }

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll != nullptr) {
        const FARPROC nt_query_information_process_raw =
            GetProcAddress(ntdll, "NtQueryInformationProcess");
        NtQueryInformationProcessFn nt_query_information_process = nullptr;
        static_assert(sizeof(nt_query_information_process) == sizeof(nt_query_information_process_raw),
                      "Function pointer size mismatch");
        std::memcpy(&nt_query_information_process,
                    &nt_query_information_process_raw,
                    sizeof(nt_query_information_process));
        if (nt_query_information_process != nullptr) {
            ULONG_PTR debug_port = 0;
            const NTSTATUS status = nt_query_information_process(
                GetCurrentProcess(),
                ProcessDebugPort,
                &debug_port,
                static_cast<ULONG>(sizeof(debug_port)),
                nullptr);
            if (status >= 0 && debug_port != 0) {
                bias = static_cast<unsigned char>((bias + 0x17U) ^ (kTlsBiasMask >> 1));
            }
        }
    }

    g_tls_bias = bias;
}

void NTAPI SixthWardTlsCallback(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DetectDebuggerBias();
    }
}

extern "C" const PIMAGE_TLS_CALLBACK kSixthWardTlsCallbacks[]
    __attribute__((section(".CRT$XLB"), used)) = {SixthWardTlsCallback};
extern "C" const PIMAGE_TLS_CALLBACK kSixthWardTlsCallbacksEnd[]
    __attribute__((section(".CRT$XLZ"), used)) = {nullptr};

}  // namespace

unsigned char GetTlsBias() {
    return g_tls_bias;
}

}  // namespace sixthward
