# V2.1 injector (unpacked)

`unpacked_GarlicInjector.exe` — 572 functions, 9.5 MB, Themida-stripped.

## 1. Entry point

```
0x140003DE0  _start
└── 0x140002160  main                                (5 294 B, complexity 94)
    ├── if argc != 4 || argv[2] != "--auth-handle" → usage, exit 2
    ├── sub_14000b2cc(argv[3], &lpFileName, 0x10)   // parse_integer<uint64_t>(base 16)
    ├── GetFileType(lpFileName)                       // must be FILE_TYPE_PIPE
    ├── if not pipe → error, exit 3
    ├── ReadFile(lpFileName, &buffer, 0x20)           // read 32B auth block
    ├── sub_140001db0(&buffer)                        // verify (returns bool)
    ├── if !verified → error, exit 3
    ├── EnumWindows(FindBujiWindow, &pid)
    ├── poll until pid != 0
    ├── "1 / 3 "  license-key + "2 / 3 " file-exists
    ├── build local auth block
    │   ├── QPC ^ tick ^ pid ^ &QPC  →  nonce
    │   ├── sub_140001960(nonce, &hash)  ← SHA-256 truncated to 16B
    │   ├── __builtin_strncpy(&buffer, "UACILRAG", 8)
    │   └── buffer:8 = nonce; buffer+16 = hash
    ├── sub_140001db0(&buffer)  ← re-verify locally-generated
    ├── decrypt pkg (sub_1400021e0)
    │     ├── XOR-recover PBKDF2 password from .rdata
    │     ├── PBKDF2-HMAC-SHA256(salt, 75000)
    │     ├── AES-256-GCM decrypt (header AAD = 84B)
    ├── SeDebugPrivilege
    ├── OpenProcess(pid, 0x43a)
    ├── VirtualAllocEx(0x20 R/W)  →  pAuthBuf
    ├── WriteProcessMemory(pAuthBuf, &buffer, 0x20)
    ├── VirtualAllocEx(dll_size RX)  →  remoteDll
    ├── WriteProcessMemory(remoteDll, decrypted_dll, dll_size)
    ├── sub_1400036f0(decrypted_dll)  ← find ReflectiveLoader export
    ├── CreateRemoteThread(remoteDll + loaderRVA, pAuthBuf)
    ├── WaitForSingleObject(thread, INFINITE)
    ├── GetExitCodeThread
    └── wait_for_proxy_listener(pid)  ← port 0x63DD (25565)
```

NOTE: the launcher does NOT check the license key — that lives in
the launcher only (see `launcher_v21.md`: `dasuannb666` via PBKDF2).
The "1 / 3" step in the injector is file/pipe existence, not a key.

## 2. CLI change

V2:   `GarlicInjector.exe <pkg-path> --auth-nonce <hex16> --auth-token <hex16>`
V2.1: `GarlicInjector.exe <pkg-path> --auth-handle <hex16>`

The hex value is the read-end of the anonymous pipe created by the
launcher, formatted with `%016llX`. `sub_14000b2cc` is
`__crt_strtox::parse_integer<uint64_t>(..., base = 0x10)` — it
parses the hex string back into a HANDLE value. The `ReadFile`
then reads 32 bytes (the auth block) straight from the pipe handle.

## 3. Auth block (32 bytes, read from pipe)

| Offset | Size | Content |
|--------|------|---------|
| 0x00   | 8    | `"UACILRAG"` (= "GARLICAU" LE = 0x4741524c49434155) |
| 0x08   | 8    | nonce: high 32 bits = **Unix seconds** (sub_14000719c), low 32 bits = folded entropy |
| 0x10   | 16   | hash of nonce (sub_140001960) |

The nonce built by the injector (`sub_140002160`) embeds the current
Unix-seconds clock in its high 32 bits:

```c
QueryPerformanceCounter(&performanceCount);
rdi_6 = (zx.q(GetCurrentProcessId()) ^ GetTickCount64() << 6) << 0xb ^ performanceCount;
rax_16 = sub_14000719c(nullptr);          // Unix seconds (same impl as launcher/DLL)
rdi_7  = rdi_6 ^ &performanceCount;
rcx_16 = zx.q(rax_16.d) << 0x20           // high 32 bits = timestamp
       | (rdi_7 u>> 0x20 ^ zx.q(rdi_7.d)); // low 32 bits = folded entropy
```

`sub_14000719c` is byte-for-byte the same Unix-seconds routine as the
launcher's `sub_140016ea8` and the DLL's `sub_18001dda8`
(GetSystemTimeAsFileTime, minus 0x19db1ded53e8000, divided by 0x989680).
This matters because the **DLL verifier rejects any nonce whose
timestamp is more than 5 seconds old** (replay protection).

`sub_140001db0(&buffer)` verifies the 32-byte block read from the
pipe — byte-for-byte the same checks as the DLL's `sub_180002640`:
1. `*buffer == 0x4741524c49434155` (magic)
2. `sub_140001960(buffer[1])` → expected hash
3. byte-wise XOR of expected vs `buffer[0x10..0x1f]` must be 0 (16 B)
4. **replay window**: `nonce>>32 != 0 && now = sub_14000719c() != 0
   && nonce>>32 <= now+1 && now - (nonce>>32) <= 5` (5 seconds)

If all four pass, the injector **rebuilds the block** (see §3) with a
fresh nonce it generated itself and forwards that to the DLL — the
pipe-transferred block is used for validation only, never reused.

## 4. The XOR-obfuscated PBKDF2 password (new!)

V2's injector stored the password in plain `.rdata` at `data_14001a880`
= `4d8a16c35791e22f6bd4097ea538f164b20c73de419f2588fa561bc93467ad02`.

V2.1's injector stores **two code-stub arrays** in `.text` and
reconstructs the password at runtime:

```c
// V2.1 injector (sub_140002160, ~line 850)
for (int64_t i = 0; i < 0x20; i += 1) {
    pbPassword[i] =
        *(uint8_t*)(0x140027aa0 + i)               // code stub A
      ^ *(uint8_t*)(0x1400240d0 + i)               // code stub B
      ^ (uint8_t)((i * 0x49 - 0x59) & 0xFF)
      ^ (uint8_t)((i >> 1) & 0xFF);
}
```

`data_140027aa0` (file offset `0x25EA0`) and `data_1400240d0`
(file offset `0x22ED0`) are **not data tables** — they contain
**32 bytes of 64-bit x86 instructions** (mostly `mov reg, [reg]`
or `lea reg, [reg]` after the deobfuscation, but stored as the raw
instruction bytes that the XOR-decoder reads as if they were data).

After applying the XOR + linear transform, the recovered password is:

```
V2.1 PBKDF2 password (32B):
  7f 91 92 65 68 4c bb a1 cb d5 96 a3 90 68 ef 94
  b5 99 74 3e 4a 21 f6 06 13 8b c7 de 28 98 9c 14
```

**This is different from V2's** `4d8a16c3...349`. Two completely
independent 32-byte keys.

## 5. `sub_140001960` — SHA-256 truncated to 16 bytes

The 16-byte token is computed by `sub_140001960` (5300 B) as
**SHA-256 truncated to the first 16 bytes** — the exact same
function as the launcher's `sub_140001fd0` and the DLL's
`sub_1800019b0`. Structure:

```c
// Step 1: XOR-decode 32 bytes from data_140027a80 and data_1400238e0
//         using (i * 0x49 - 0x59) ^ (i >> 1) as before
for (int64_t i = 0; i < 0x20; i += 1) {
    decoded[i] = data_140027a80[i] ^ data_1400238e0[i]
              ^ ((i * 0x49 - 0x59) & 0xFF)
              ^ ((i >> 1) & 0xFF);
}

// Step 2: build the hashed message. Two 128-byte blocks are filled
//         from the "6666666666666666\\\" run and data_1400238c0,
//         their first 32 bytes XOR-ed with the decoded key; the
//         nonce is surrounded by constants:
//             "UACILRAG" || nonce(8) || 0x4061f358_145c8de0 || "GARLIC3"
// Step 3: SHA-256 compression — the "FindHandler<__FrameHandler3>"
//         calls are Binary Ninja misreading the SHA-256 rounds.
//         Standard IV (6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f
//         9b05688c 1f83d9ab 5be0cd19), 0x80 padding, bit-length <<3,
//         big-endian output.
// Step 4: first 16 bytes of the digest → the token (arg2).
```

The strings `"GARLIC3"`, `"UACILRAG"` and `"6666666666666666\\\"`
are **input constants** of the hashed message, not printable text.
`0x4061f358_145c8de0` is an **input salt constant**, not a hash state.

This is **not FNV-1a**: the SHA-256 IV is the standard one, and the
token is a 128-bit truncation — far stronger than V2's 64-bit FNV-1a.

## 6. PBKDF2 / AES-GCM (unchanged from V2)

```c
BCryptOpenAlgorithmProvider(&hHash, "SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
BCryptDeriveKeyPBKDF2(hHash, &pbPassword, 0x20,
                       &header[0x18], 0x10,    // salt from pkg
                       0x124F8, &key, 0x20, 0);   // 75 000 iters
BCryptOpenAlgorithmProvider(&hAlg, "AES", NULL, 0);
BCryptSetProperty(hAlg, "ChainingMode", "ChainingModeGCM", 0x20, 0);
BCryptGetProperty(hAlg, "ObjectLength", &objLen, 4, ..., 0);
BCryptGenerateSymmetricKey(hAlg, &hKey, obj, objLen, &key, 0x20, 0);
BCryptDecrypt(hKey,
              &ct[0x64], payloadSize,        // ciphertext
              &authInfo, NULL, 0,
              &pt, payloadSize, &res, 0);    // → plaintext DLL
// where authInfo = {
//     .pbNonce = &header[0x28], .cbNonce = 12,
//     .pbAuthData = &header[0x00], .cbAuthData = 0x54,
//     .pbTag = &header[0x54], .cbTag = 16,
// }
```

The AAD (84 bytes of header), nonce (12 bytes), tag (16 bytes) layout
is **byte-for-byte identical to V2**. The only difference is the
**password** baked into the PBKDF2 input.

## 7. Reflective injection (unchanged from V2 / SakuraTools)

```c
// sub_1400036f0 — same as LoadLibraryR.c::GetReflectiveLoaderOffset
LPVOID p = &dll[nt->OptionalHeader.DataDirectory[EXPORT].VirtualAddress];
p = &dll[exp->AddressOfNames];
for (DWORD i = 0; i < exp->NumberOfNames; i++) {
    if (strcmp(&dll[p[i]], "ReflectiveLoader") == 0) {
        rva = exp->AddressOfFunctions[exp->AddressOfNameOrdinals[i]];
        break;
    }
}
return rva;
```

`VirtualAllocEx(pid, NULL, dllSize, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)`
+ `WriteProcessMemory(pid, remote, dll, dllSize)`
+ `CreateRemoteThread(pid, NULL, 1<<20, remote + loader_rva, pAuthBuf, 0, ...)`

`pAuthBuf` is the 32-byte auth block (read from pipe → verified →
re-built locally → re-verified → written to remote). This is the
new lpParameter that the DLL's `ReflectiveLoader` forwards to
`DllMain` as `lpReserved`.

## 8. Anti-tamper gate (unchanged)

V2.1's injector re-verifies the auth block **twice**:
1. Once after `ReadFile` (the launcher-sent block).
2. Once after re-building locally with the injector's own
   QPC-derived nonce.

If either verification fails, the injector exits with code 3
and does NOT spawn the DLL. This is **stricter** than V2 (which
only checked the launcher-sent block).

## 9. Difference from V2 injector

| Step | V2 (`unpacked_GarlicInjector.exe`) | V2.1 (`unpacked_GarlicInjector.exe`) |
|------|------------------------------------|-----------------------------------------|
| CLI | `--auth-nonce <hex> --auth-token <hex>` | `--auth-handle <hex16>` |
| Auth block size | 24 B (8+8+8) | **32 B** (8+8+16) |
| PBKDF2 password storage | plaintext in `.rdata` | **XOR-obfuscated** (code stubs) |
| Hash | plain FNV-1a-64 (8B output) | **SHA-256 truncated to 16B** (identical impl in launcher/injector/DLL) |
| Verification passes | once (from launcher) | **twice** (launcher + locally rebuilt) |
| Replay protection | none | **5-second window in injector AND DLL verifier** |
| Proxy DLL | identical (byte-for-byte to V2) | **new build** (different SHA-256) |

Everything else (EnumWindows "布吉岛" finder, SeDebugPrivilege,
`GetExtendedTcpTable` 0x63DD port poll, BCrypt pipeline structure)
is identical.