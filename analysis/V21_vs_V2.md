# V2.1 vs V2: high-level diff

A side-by-side comparison of the **V2** and **V2.1** GarlicV2
distributions, based on reverse-engineering both `data/GarlicInjector.exe`
binaries, both `GarlicNELauncherV2*.exe` launchers, and the resulting
`GarlicProxy.pkg` files.

| | V2 | V2.1 |
|---|---|---|
| PBKDF2 password (32 B) | `4d8a16c3...349` | **`7f919265...c14`** (different) |
| Salt in `pkg`           | `4a85079f...7f` | `69e1b3c7...22` (per-build) |
| Nonce in `pkg`          | `f646f51c...e6` | `2b19b0d9...40` (per-build) |
| Decrypted DLL SHA-256    | `c3bd4c8a...35` | `802a7f27...ea` (different binary) |
| **License key**          | **`dasuan666`** (plain `strcmp`) | **`dasuannb666`** (PBKDF2-SHA256, 240 000 iters, salt `ab1a8f..352b33`) |
| FNV-1a state init        | `0x14650fb0739d0383` | `0x4061f358` + `0x145c8de0` (obfuscated via SEH) |
| Hash output              | 8 B | **16 B** |
| Auth block size          | 24 B (8+8+8) | **32 B** (8+8+16) |
| Replay protection        | none | **5-second timestamp window in DLL verifier** |
| CLI to injector          | `--auth-nonce <hex> --auth-token <hex>` | **`--auth-handle <hex16>`** (32 B sent via anonymous pipe) |
| Injector `main`  RVA     | 0x140001310 | 0x140002160 (rewritten) |
| Injector PBKDF2 password | plaintext in `.rdata` | **XOR-obfuscated** in `.rdata` via `(A[i] ^ B[i]) ^ linear(i)` |
| Extra launcher flag      | — | **`--no-pause`** |
| "GarlicBridge-V2-20260809" | present | **removed** (0 hits in image) |
| Proxy DLL                | identical (one binary, byte-for-byte) | **new build, different SHA-256** but functionally identical |

**Important:** the V2 password does **not** decrypt the V2.1 pkg. The two
versions are **independently rekeyed**: anyone holding the V2
password cannot decrypt the V2.1 pkg, and vice versa.

## 1. The new CLI: `--auth-handle <hex>`

V2's launcher passed two 16-hex-char strings:

```
GarlicInjector.exe <pkg-path> --auth-nonce <hex16> --auth-token <hex16>
```

V2.1's launcher passes a single **Windows HANDLE value as 16 hex
digits** (`%016llX`) and sends the actual auth block through an
**anonymous pipe**:

```c
// V2.1 launcher (sub_140005740 / main), lines ~799-1057
HANDLE hReadPipe[2];
CreatePipe(&hReadPipe, &hObject_2, &pipeAttributes, 0);
SetHandleInformation(hReadPipe[0], HANDLE_FLAG_INHERIT, 1);
SetHandleInformation(hObject_2, HANDLE_FLAG_INHERIT, 0);

__builtin_strncpy(&buffer, "UACILRAG", 8);   // 8B magic
buffer:8 = rcx_16;                            // 8B nonce (time-stamped, see §2)
sub_140001fd0(rcx_16, &var_b8);              // 16B FNV-1a-ish hash

WriteFile(hObject_2, &buffer, 0x20, ...);     // write 32B auth block to pipe

// build command line: "<injector> <pkg-path> --auth-handle <hex16>"
sprintf(cmd + ..., " --auth-handle %016llX", hReadPipe[0]);
CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
               EXTENDED_STARTUPINFO_PRESENT, 0, cwd, &si, &pi);
```

The read-end handle is ALSO passed through the
`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (0x20002) proc-thread attribute.
The injector re-parses the `--auth-handle` value with
`parse_integer<uint64_t>(base 16)` (`sub_14000b2cc`) to obtain the
pipe handle.

The launcher then **`WaitForSingleObject`** for the injector to finish,
reads the injector's stdout (`"  Auth: passed/failed"`) and
releases the pipe handles.

This change is purely a **packaging tweak** — the underlying
cryptographic protocol is the same (FNV-1a-style hash + AES-GCM). The
reason for switching to pipe is to keep the 32-byte hash opaque in
the command line (which `ps`/`wmic` can scrape on shared hosts).

## 2. The 32-byte auth block (vs V2's 24 bytes)

V2.1 auth block layout (32 B):

| Offset | Size | Content |
|--------|------|---------|
| 0x00   | 8    | `"UACILRAG"` (= "GARLICAU" in LE = `0x4741524c49434155` uint64) |
| 0x08   | 8    | mixed nonce (QPC XORs, see below) |
| 0x10   | 16   | 16-byte "FNV-1a-style" hash (not standard FNV-1a-128) |

V2 used 8-byte FNV-1a-64 hash output. V2.1 uses **16 bytes** of a
custom hash, and the hash is **obfuscated** by the launcher in
`sub_140001fd0` (decompiled as a 6 KiB function with
`FindHandler<__FrameHandler3>` SEH-based virtualisation — see
`launcher_v21.md`).

The DLL side (V2.1 `sub_180002640`) verifies the **full 16 bytes**
of the hash (byte-wise XOR over `0x10` bytes), and additionally
enforces a **5-second replay window**:

```c
// V2.1 DLL verifier (sub_180002640)
if (arg1 == 0 || *arg1 != 0x4741524c49434155) return false;
char hash[0x10];
sub_1800019b0(arg1[1], hash);              // 16B hash of nonce
r8 = 0;
for (i = 0; i < 0x10; i++) r8 |= ((char*)arg1)[0x10 + i] ^ hash[i];
if (r8 != 0) return false;                 // 16-byte compare (NOT 8)
uint64_t stamp = arg1[1] >> 32;            // unix seconds embedded in nonce
uint64_t now = sub_18001dda8(NULL);        // unix seconds (same impl as launcher)
if (stamp == 0 || now == 0 || stamp > now + 1) return false;
return now - stamp <= 5;                   // ≤5s replay window
```

So V2.1's DLL no longer ignores the extra 8 hash bytes — it checks
them, and it rejects any auth block older than 5 seconds.

## 3. Recovered V2.1 PBKDF2 password (XOR-obfuscated)

V2.1's injector does **not** store the PBKDF2 password in plain text.
The password is reconstructed at runtime:

```c
// V2.1 injector, sub_140002160
for (int64_t i = 0; i < 0x20; i += 1) {
    pbPassword[i] =
        *(uint8_t*)(i + 0x140027aa0)      // data_140027aa0 (code snippet in .text)
      ^ *(uint8_t*)(i + 0x1400240d0)      // data_1400240d0 (code snippet in .text)
      ^ (uint8_t)((i * 0x49 - 0x59) & 0xFF)
      ^ (uint8_t)((i >> 1) & 0xFF);
}
```

The two `data_*` addresses contain **code stubs**, not data. The XOR
across the two arrays and the linear transform produces the
plaintext 32-byte password. The result:

```
V2.1 PBKDF2 password:
  7f 91 92 65 68 4c bb a1 cb d5 96 a3 90 68 ef 94
  b5 99 74 3e 4a 21 f6 06 13 8b c7 de 28 98 9c 14
```

The same `7f919265684cbba1cbd596a39068ef94b599743e4a21f606138bc7de28989c14`
is then fed into the same PBKDF2-HMAC-SHA256(75 000, 32 B) and
AES-256-GCM pipeline as V2. Only the **password** and the
**binary** changed.

## 4. What stays the same

* **Package format** is identical (`GNP2PKG!` magic, version 2,
  100-byte header, same AAD/IV/tag fields, same PBKDF2 75 000 iters,
  same SHA-256 post-check, same `MZ` check).
* **Proxy DLL behaviour** is identical (same HookBridge,
  RelayHandler, BServer, channelActive splice).
* **Injector's PID-hunting** is identical (EnumWindows for "布吉岛"
  + java.exe / javaw.exe match, `GetExtendedTcpTable` poll on
  port `0x63DD`).
* **SeDebugPrivilege** acquisition is identical.
* **Reflective-injection core** (LoadLibraryR, GetReflectiveLoaderOffset,
  VirtualAllocEx, WriteProcessMemory, CreateRemoteThread) is
  identical to V2 / SakuraTools.

## 5. Summary

V2.1 is a **defensive-hardening + rekey** of V2:

* **Different license key**: `dasuan666` → **`dasuannb666`**, verified
  by PBKDF2-HMAC-SHA256 instead of a plain `strcmp`.
* Different PBKDF2 password (XOR-obfuscated, not plaintext).
* Different SHA-256 of the proxy DLL (rebuild with different
  compiler stamp / minor code changes).
* Auth protocol upgraded from `--auth-nonce/--auth-token` strings
  to `--auth-handle <hex>` + anonymous pipe (32 B opaque blob).
* FNV-1a implementation obfuscated via SEH FrameHandler3 trick;
  output widened to 16 bytes and the "GarlicBridge-V2-20260809"
  constant removed.
* **New replay protection**: nonce embeds a Unix-seconds stamp; the
  DLL verifier rejects auth blocks older than 5 seconds.
* New `--no-pause` launcher flag; hardened child spawn with
  proc-thread attribute handle list.
* All other internals (proxy DLL, EnumWindows, BServer, etc.) are
  the same code as V2.

The **package format** is byte-for-byte compatible, so the
`decrypt_pkg.py` script needs only a single new constant
(`PBKDF2_PASSWORD`) and a `--input` argument. The updated
`artifacts/decrypt_pkg.py` in this repo decrypts either V2 or V2.1
based on the magic and the password it expects.