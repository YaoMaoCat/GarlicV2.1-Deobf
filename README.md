# GarlicV2.1-Deobf

> **中文版本: [README_CN.md](README_CN.md)**

> **This is not an original project.**
>
> Every C / C++ / PowerShell / CMake file in this tree (everything in
> `injector/`, `mindll/`, `native/`, `proxy/`, `scripts/`, `tests/`,
> `CMakeLists.txt`) is **source from**
> [GzSakura1338/SakuraTools](https://github.com/GzSakura1338/SakuraTools)
> (the "Garlic" / "GarlicV2" Minecraft JVMTI proxy toolchain).
> It is included here **only** so a reader can verify that the DLL
> recovered from `artifacts/GarlicProxy.pkg` matches the source it
> claims to come from.
>
> The only thing this repository actually contributes is:
>
> - `analysis/` — full reverse-engineering notes
>   ([INDEX](analysis/INDEX.md)).
> - `artifacts/` — recovered V2.1 binary, encrypted package, decoder
>   script, PseudoC decompiler dump.
>
> **Do not treat this repository as original work.** All credit for the
> proxy, the launcher, the reflective injector and the build system
> belongs to the SakuraTools authors. The package format and decryption
> keys documented in §1 below were recovered from the publicly
> distributed `V2.1/GarlicNELauncherV2.1.exe` / `V2.1/data/GarlicInjector.exe`
> binaries purely for interoperability analysis.
>
> The GarlicV2 maintainer ("大蒜" / Dev) has previously accused the
> author of this repository of "spreading a virus" and removed them
> from the project's chat for pointing out that the "GarlicV2"
> toolchain is in fact derived from SakuraTools.

This repository contains:

| Path | What it is |
|------|------------|
| `injector/` | **SakuraTools core** + **大蒜's additions.**  `cli.c`, `Inject.c`, `LoadLibraryR.c`, `GetProcAddressR.c`, `inject_ll.c` are verbatim SakuraTools. `garlic_auth.c` (FNV-1a verifier + hex decode), `garlic_injector.c` (auth-block CLI + remote injection) and `garlic_auth.h` were reconstructed from the binary. |
| `mindll/`   | Minimal reflective DLL sample used for testing. **(SakuraTools source, unchanged.)** |
| `native/`   | The Minecraft JVMTI agent itself. **(SakuraTools source; `loader.cpp` DllMain modified — FNV-1a verifier added to match the binary.)** |
| `proxy/launcher.ps1` | The user-facing launcher / injector UI. **(SakuraTools source, unchanged.)** |
| `tests/`    | Build-time Java/C++ self-tests. **(SakuraTools source, unchanged.)** |
| `scripts/`  | Build + inject helper scripts. **(SakuraTools source, unchanged.)** |
| `analysis/` | **New in this repo.** Full reverse-engineering notes (launcher, injector, Themida, proxy DLL internals, BServer, auth mechanism, DLL vs native diff, V2.1 vs V2 diff). |
| `artifacts/` | **New in this repo.** Recovered V2.1 binary, encrypted package, decoder script, PseudoC dump. |
| `artifacts/decrypt_pkg.py` | **Only new code.** Single-file Python decryptor; everything else is documentation / dumped artifacts. |

---

## 1. Restoring `GarlicProxy.dll` from `GarlicProxy.pkg` (V2.1)

The V2.1 launcher (`V2.1/GarlicNELauncherV2.1.exe`) reads
`V2.1/data/GarlicProxy.pkg`, decrypts it into memory, and
reflective-loads the resulting DLL into the target Java process.
The package format is the same as V2 (`GNP2PKG!` magic, version 2,
100-byte header, same AES-256-GCM + AAD layout) but the
**hard-coded PBKDF2 password is different** — recovered in
[`analysis/injector_v21.md`](analysis/injector_v21.md) by XOR-decoding
two `data_xxxx` arrays in `.text` and applying the linear transform
`(i * 0x49 - 0x59) ^ (i >> 1)`.

Recovered V2.1 password (32 B):

```
7f 91 92 65 68 4c bb a1 cb d5 96 a3 90 68 ef 94
b5 99 74 3e 4a 21 f6 06 13 8b c7 de 28 98 9c 14
```

To decrypt the V2.1 pkg, just run:

```
python artifacts\decrypt_pkg.py --input V2.1\data\GarlicProxy.pkg --output artifacts\GarlicProxy.dll
```

The script auto-detects whether the pkg is V2 or V2.1 by trying both
passwords. Verified:
- V2.1 pkg → V2.1 password works, produces MZ PE DLL.
- V1 pkg → V2 password works.
- V2 password on V2.1 pkg → `InvalidTag` (different salt+key).

## 2. V2.1 vs V2: differences

| | V2 | V2.1 |
|---|---|---|
| PBKDF2 password (32 B) | `4d8a16c3...349` | **`7f919265...c14`** (different) |
| Decrypted DLL SHA-256  | `c3bd4c8a...35` | `802a7f27...ea` (different binary) |
| FNV-1a state init        | `0x14650fb0739d0383` | `0x4061f358_145c8de0` (obfuscated via SEH) |
| Auth block size          | 24 B (8+8+8) | **32 B** (8+8+16) |
| CLI to injector          | `--auth-nonce <hex> --auth-token <hex>` | **`--auth-handle <pipe_handle>`** (32 B sent via anonymous pipe) |
| Injector `main` RVA      | 0x140001310 | 0x140002160 (rewritten) |
| PBKDF2 password storage  | plaintext in `.rdata` | **XOR-obfuscated** in `.text` via `(A[i] ^ B[i]) ^ linear(i)` |

Detailed analysis: [`analysis/V21_vs_V2.md`](analysis/V21_vs_V2.md).

## 3. Build & verify

The proxy DLL is built from `native/` (CMake target
`MinecraftProxy_msvc`). `artifacts/GarlicProxy.dll` is the result of
decrypting `V2.1/data/GarlicProxy.pkg` — it is the **V2.1** binary
the source compiles to.

```
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --target MinecraftProxy_msvc --config Release
```

The reflective injector is built from `injector/`:

```
cmake --build build --target reflective_injector --config Release
```

The launcher is a PowerShell script (`proxy/launcher.ps1`); the
V2.1 GUI binary (`V2.1/GarlicNELauncherV2.1.exe`) replaces it.

## 4. License

This repository is released under the **MIT License** (see `LICENSE`).
The C/C++ source in `injector/`, `mindll/`, `native/`, `proxy/`,
`scripts/` and `tests/` is the work of the SakuraTools authors and
remains under whatever license they ship it under; the MIT notice
applies only to the small amount of **new** code in this
repository (the README, this LICENSE file and
`artifacts/decrypt_pkg.py`).

The standard Reflective DLL Injection sources in
`injector/ReflectiveDLLInjection.h` and `native/ReflectiveLoader.c`
are derivative of Stephen Fewer's public-domain
[ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection);
they keep his original public-domain dedication.

The jni.h / jvmti.h headers in `native/include/` are Sun / Oracle
copyrighted header files (Oracle Binary Code License) and remain
under their original licenses; they are reproduced here unmodified
to allow the project to compile without a JDK install.