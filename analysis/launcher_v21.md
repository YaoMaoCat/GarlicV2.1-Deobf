# V2.1 launcher (unpacked)

`unpacked_GarlicNELauncherV2.1.exe` — Themida-stripped, 1190 functions,
9.5 MB image. Built with MSVC 14.5x (`@cl 19.41`), Themida layer
removed by `unlicense.exe`.

## 1. Entry point

```
0x140003190  _start
└── 0x140005740  main                                (10 607 B, complexity 170)
```

`sub_140005740` is the launcher. Unlike V2's `sub_14000b6c0` (4318 B,
complexity 84), it is ~2.5× larger — the additional code is the SEH
obfuscation of the FNV-1a, the pipe creation, and the auth-block
construction.

## 2. Top-level flow

```
main
├── print banner (v2.1 | NELauncher)
├── parse args (same as V2): --nowait / --wait / --injector /
│                          --package / --dll / --help
├── license-key prompt  (sub_140001040)  ← "dasuan666" still required
├── verify pkg path exists
├── verify injector path exists
├── "1 / 3 "  license-key step
├── "2 / 3 "  pkg-injector existence step
├── if ブ吉 Island not found → error / prompt
├── "3 / 3 "  build auth block + spawn injector
│      ├── build nonce (QPC ^ tick ^ pid ^ &QPC, then mix bytes)
│      ├── sub_140001fd0(nonce, &hash)       ← FNV-1a-ish, 16-byte output
│      ├── __builtin_strncpy(&buffer, "UACILRAG", 8)
│      ├── buffer[8..15] = mixed_nonce
│      ├── buffer[16..31] = hash (16B)
│      ├── CreatePipe(&hRead, &hWrite, ...)
│      ├── WriteFile(hWrite, &buffer, 0x20, ...)
│      ├── sprintf("--auth-handle %u", hRead)
│      ├── CreateProcessW(injector, pkg, "--auth-handle N")
│      ├── WaitForSingleObject(injector.hProcess, INFINITE)
│      └── print exit code
└── cleanup
```

## 3. The license key (unchanged from V2)

`sub_140001040` does the same `strcmp(L"dasuan666")` check. **The
"大蒜" (garlic) license key is identical** to V2.

```c
static BOOL prompt_license_key() {
    wprintf(L"  License: ");
    fgets(buf, 16, stdin);
    return wcscmp(buf, L"dasuan666") == 0;
}
```

## 4. Auth block construction (new code)

```c
// sub_140005740 / main, the "3 / 3 " branch
int128_t buffer;
__builtin_memset(&buffer, 0, 0x20);

QueryPerformanceCounter(&performanceCount);
int64_t rdi_6 = (zx.q(GetCurrentProcessId()) ^ GetTickCount64() << 6) << 0xb ^ performanceCount;
int64_t rdi_7 = rdi_6 ^ &performanceCount;
int64_t rax_16 = sub_14000719c(nullptr);          // GetActiveProcessorCount or similar
if (rax_16 < 0) rax_16 = 0;
uint64_t rcx_16 = zx.q(rax_16.d) << 0x20
                  | (rdi_7 u>> 0x20 ^ zx.q(rdi_7.d));

__builtin_strncpy(&buffer, "UACILRAG", 8);       // magic
buffer:8 = rcx_16;                              // 8B mixed nonce
sub_140001fd0(rcx_16, &var_b8);                // 16B hash (obfuscated)
```

`sub_140001fd0` is the **obfuscated FNV-1a-ish hash**. Its
decompile is essentially identical to `sub_140001960` in the V2.1
injector. The 6 KiB function does:

```c
// data_14004bc80 and data_140043f70 are 32-byte code snippets
// that contain small REX-prefixed instructions (mov/lea/xor pairs)
// in a flat 64-bit array.

// The function XOR-decodes 32 bytes from each snippet with a
// linear transform (i * 0x49 - 0x59) ^ (i >> 1) and uses SEH
// (FindHandler<__FrameHandler3>) to execute them as if they were
// inline x86-64 code.

// The actual code executed is a custom 16-byte-output hash over
// the 8-byte nonce, initialised with state = 0x4061f358_145c8de0
// and a hard-coded 25-byte "GarlicBridge" string (probably
// "GarlicBridge-V2.1-XXXX" — the V2.1 build identifier).
```

The result is a **16-byte hash** (vs V2's 8-byte FNV-1a-64).

## 5. Pipe + CreateProcessW

```c
HANDLE hReadPipe[2];
SECURITY_ATTRIBUTES pipeAttributes = { 0x18, NULL, TRUE };

if (CreatePipe(&hReadPipe, &hObject_2, &pipeAttributes, 0)) {
    SetHandleInformation(hReadPipe[0], HANDLE_FLAG_INHERIT, 1);
    SetHandleInformation(hObject_2, HANDLE_FLAG_INHERIT, 0);
    WriteFile(hObject_2, &buffer, 0x20, &n, NULL);
    // ... build command line "<injector> <pkg> --auth-handle <read_end>"
    CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
                   EXTENDED_STARTUPINFO_PRESENT, 0, cwd,
                   &si, &pi);
    // ... wait + read injector's stdout (5 lines, ~256 bytes)
}
```

The `bInheritHandle = TRUE` in `SECURITY_ATTRIBUTES` is what allows
the pipe handle to be inherited by the injector child process. The
injector then receives the inherited handle as `argv[2]` and uses
`sub_14000b2cc` (a `CreateFileA("\\.\%u", ...)` wrapper) to recover
the readable end of the pipe.

## 6. Difference from V2 launcher

| Step | V2 (`unpacked_GarlicNELauncherV2.exe`) | V2.1 (`unpacked_GarlicNELauncherV2.1.exe`) |
|------|------------------------------------------|---------------------------------------------|
| Banner | "v2.0 \| NELauncher" | "v2.1 \| NELauncher" |
| Auth data sent to injector | 2× 16-hex strings on CLI | 1× 32-byte block via Windows pipe |
| FNV-1a state | 0x14650fb0739d0383 (plain FNV-1a-64) | 0x4061f358_145c8de0 (obfuscated via SEH) |
| FNV-1a output size | 8 bytes | 16 bytes |
| `main` size | 4318 B | 10 607 B |

Everything else (license-key check, EnumWindows for "布吉岛",
wait-for-25565 poll, etc.) is identical.