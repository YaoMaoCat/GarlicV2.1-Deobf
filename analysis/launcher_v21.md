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
│                          --package / --dll / --help   + NEW --no-pause
├── license-key prompt  (PBKDF2 check in main; see §3)  ← "dasuannb666"
├── verify pkg path exists
├── verify injector path exists
├── "1 / 3 "  license-key step
├── "2 / 3 "  pkg-injector existence step
├── if ブ吉 Island not found → error / prompt
├── "3 / 3 "  build auth block + spawn injector
│      ├── build nonce (QPC ^ tick ^ pid ^ &QPC, then mix bytes)
│      ├── sub_140001fd0(nonce, &hash)       ← SHA-256 truncated, 16-byte output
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

## 3. The license key (CHANGED in V2.1)

**V2.1 no longer uses `dasuan666`.** The key is now **`dasuannb666`**
and it is NOT compared in plain text — it is validated with
**PBKDF2-HMAC-SHA256** (max 3 attempts, then exit 3).

```c
// V2.1 launcher (sub_140005740 / main), the license check:
WideCharToMultiByte(CP_UTF8, 0x80, input, -1, utf8, ...);
BCryptOpenAlgorithmProvider(&hAlg, "SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
BCryptDeriveKeyPBKDF2(hAlg, utf8, len - 1, &salt, 0x10, 0x3a980,
                      &derived, 0x20, 0);      // 240 000 iters, 32 B out
// salt      = ab 1a 8f d4 cc 93 e0 c8 df 89 01 f5 9f 35 2b 33   (data_140044050)
// expected  = 57 c7 03 a6 85 dc e0 f7 a3 ea 57 b8 b9 bd 14 3b
//             95 80 7c f5 0f a8 25 a7 7a 28 42 b8 bb c4 90 69   (data_140044030)
// success ⇔ PBKDF2("dasuannb666") == expected   (verified)
```

This is the V2.1 **anti-cracking hardening**: a plaintext `strcmp`
is replaced by a slow KDF comparison, so the key cannot be read out
of the binary and the check cannot be shortcut with a single
conditional branch.

## 4. Auth block construction (new code)

```c
// sub_140005740 / main, the "3 / 3 " branch
int128_t buffer;
__builtin_memset(&buffer, 0, 0x20);

QueryPerformanceCounter(&performanceCount);
int64_t rdi_6 = (zx.q(GetCurrentProcessId()) ^ GetTickCount64() << 6) << 0xb ^ performanceCount;
int64_t rdi_7 = rdi_6 ^ &performanceCount;
int64_t rax_16 = sub_140016ea8(nullptr);          // Unix seconds (see below)
if (rax_16 < 0) rax_16 = 0;
uint64_t rcx_16 = zx.q(rax_16.d) << 0x20          // HIGH 32 bits = unix timestamp
                  | (rdi_7 u>> 0x20 ^ zx.q(rdi_7.d));   // LOW 32 bits = folded entropy

__builtin_strncpy(&buffer, "UACILRAG", 8);       // magic
buffer:8 = rcx_16;                              // 8B nonce (see layout below)
sub_140001fd0(rcx_16, &var_b8);                // 16B hash (obfuscated)
```

### Anti-replay timestamp inside the nonce (NEW in V2.1)

`sub_140016ea8` is a **Unix-seconds clock** (GetSystemTimeAsFileTime
minus the 1601→1970 offset, divided by 10 000 000). Its lower 32 bits
are stored in the **high 32 bits of the nonce**:

```
nonce[0..3]  (low 32)  = (entropy >> 32) ^ (entropy & 0xffffffff)
                         where entropy = QPC ^ tick<<0x11 ^ pid<<0xb ^ &QPC
nonce[4..7]  (high 32) = Unix seconds (sub_140016ea8)
```

The DLL's own verifier (see `dll_v21_verifier` note below) recomputes
the timestamp and rejects any auth block older than **5 seconds** —
a **replay-protection window** that V2 does not have.

`sub_140001fd0` computes the auth token as **SHA-256 truncated to
the first 16 bytes** (NOT an FNV-1a variant, and not a "custom
hash"). Its decompile is identical to `sub_140001960` in the V2.1
injector and `sub_1800019b0` in the V2.1 DLL — all three are the
same function. Structure:

```c
// 1) 32-byte "key" from two obfuscated 32-byte constants:
//      key[i] = data_a[i] ^ data_b[i] ^ (i*0x49 - 0x59) ^ (i >> 1)
// 2) two 128-byte blocks built from the "6666..." backslash run and
//    a second constant; their first 32 bytes are XOR-ed with key.
// 3) message assembly over the 8-byte nonce:
//      "UACILRAG" || nonce(8) || 0x4061f358_145c8de0 || "GARLIC3"
//    plus the XOR-ed blocks.
// 4) SHA-256 compression (the "FindHandler<__FrameHandler3>" calls
//    are Binary Ninja misidentifying the SHA-256 rounds): standard
//    initial IV 6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f
//    9b05688c 1f83d9ab 5be0cd19, 0x80 padding, bit-length <<3, and
//    big-endian output.
// 5) *arg2 = first 16 bytes of the digest  -> the auth token.
```

So `0x4061f358_145c8de0` is an **additional input constant (salt)**
inside the hashed message, NOT a hash state (the real state is the
standard SHA-256 IV). The `"GarlicBridge-V2-20260809"` constant is
GONE in V2.1 (zero hits) — replaced by this SHA-256 construction.

The result is a **16-byte token** = SHA-256 truncation (vs V2's
8-byte FNV-1a-64).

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
launcher formats the read-end handle as **`%016llX` (16 uppercase
hex digits)** and passes it as `--auth-handle <hex>`; the injector
re-parses it with `sub_14000b2cc`, which is
`__crt_strtox::parse_integer<uint64_t>(..., base=0x10)` — NOT a
`CreateFileA` wrapper as previously misreported.

The command line is built as:
`<injector> <pkg-path> --auth-handle <handle-as-16-hex-digits>`.

The pipe read-end handle is also forwarded via the
`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (0x20002) attribute
(`InitializeProcThreadAttributeList` + `UpdateProcThreadAttribute`),
with `EXTENDED_STARTUPINFO_PRESENT` and the injector's directory as
the child working directory — all new in V2.1.

## 6. Difference from V2 launcher

| Step | V2 (`unpacked_GarlicNELauncherV2.exe`) | V2.1 (`unpacked_GarlicNELauncherV2.1.exe`) |
|------|------------------------------------------|---------------------------------------------|
| Banner | "v2.0 \| NELauncher" | "v2.1 \| NELauncher" |
| License key | `dasuan666` (plain `strcmp`) | **`dasuannb666` via PBKDF2-HMAC-SHA256** (240 000 iters, salt `ab1a8f..352b33`) |
| Auth data sent to injector | 2× 16-hex strings on CLI | 1× 32-byte block via Windows pipe |
| Auth CLI arg | `--auth-nonce <hex> --auth-token <hex>` | `--auth-handle <pipe-handle-as-16-hex>` |
| Hash algorithm | FNV-1a-64 (state 0x14650fb0739d0383, prime 0x100000001b3) | **SHA-256 truncated to 16 bytes** (standard IV; 0x4061f358_145c8de0 is an input salt, not state) |
| Hash output size | 8 bytes | 16 bytes |
| "GarlicBridge-V2-20260809" const | present, hashed first | **removed** (0 hits) |
| nonce | `QPC ^ tick<<0x11 ^ pid<<0x20 ^ &QPC` | `PID<<0xb`, plus 32-bit fold + **unix-sec timestamp in high 32 bits** |
| Replay protection | none | **5-second window enforced in DLL verifier** |
| Child spawn | plain CreateProcessW | `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (0x20002) + `EXTENDED_STARTUPINFO_PRESENT` + cwd |
| Extra CLI flag | — | **`--no-pause`** (skip "press any key") |
| `--dll` handling | separate `--dll` arg | merged into `--package` handling |
| Progress steps | "1/2/3" steps | "1/2/3" steps (banner changed) |
| `main` size | 4318 B | 10 607 B |

Everything else (EnumWindows for "布吉岛", wait-for-25565 poll,
SeDebugPrivilege, package existence checks) is identical.