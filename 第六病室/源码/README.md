# 第六病室

## Build

Use PowerShell from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File challenge/scripts/build.ps1
```

Prerequisites:

- `g++` and `windres` from MinGW-w64 must be available on `PATH`.
- Python must be available either as `python` on `PATH` or via the bundled
  runtime path that `challenge/scripts/build.ps1` checks explicitly.

The build script regenerates `challenge/include/challenge_data.hpp` and
`challenge/generated/challenge_data.json`, compiles the embedded record resources,
and links the final binary to `challenge/dist/第六病室.exe`.

## Key Files

- `challenge/scripts/build.ps1`: organizer build entrypoint.
- `challenge/scripts/generate_data.py`: generates the encrypted target data and
  checked-in artifacts consumed by the native code.
- `challenge/src/main.cpp`: prompt flow, fake-flag rejection, and final compare.
- `challenge/src/crypto.cpp`: room record loading, rolling-hash based key
  derivation, and input transform logic.
- `challenge/src/tls_callback.cpp`: TLS callback anti-debug bias setup.
- `challenge/src/veh.cpp`: vectored exception handler path that reconstructs the
  comparison target at runtime.
- `challenge/resources/records/room1.txt` to `room6.txt`: archive records
  embedded into the binary as resources.

## Organizer Solve Notes

Internal organizer notes. Do not ship this section with the player-facing
description alone.

- The intended path is static reverse plus light runtime confirmation.
- Players should recover the six embedded ward records, notice that only the
  first five are hashed to derive the dynamic key, and mirror the
  `TransformInput` logic from `crypto.cpp`.
- The runtime target is not stored directly. `veh.cpp` rebuilds it by XORing
  `kEncryptedTarget` with `kDecryptXor` when the custom exception is raised.
- `tls_callback.cpp` adds a debugger-dependent bias. Normal execution keeps the
  bias at zero; debugging without compensating for the TLS path will skew the
  target bytes.
- `flag{patient_06_is_gone}` is an intentional fake and should be rejected by
  `IsFakeFlag`.
