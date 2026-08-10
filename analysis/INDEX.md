# Analysis

Reverse-engineering notes for the V2.1 GarlicV2 distribution binaries
(`V2.1/GarlicNELauncherV2.1.exe` and `V2.1/data/GarlicInjector.exe`)
and the proxy DLL recovered from `V2.1/data/GarlicProxy.pkg`.

| File | Covers |
|------|--------|
| `decryption.md`  | Package format (identical between V2 and V2.1): `GNP2PKG!`, version 2, 100-byte header, AES-256-GCM, AAD layout. |
| `auth.md`        | FNV-1a session auth (V2: 8-byte FNV-1a-64; V2.1: 16-byte custom hash obfuscated via SEH). |
| `launcher.md`    | `V2.1/GarlicNELauncherV2.1.exe` overview: license-key check, file-existence, pipe-based auth delivery. |
| `launcher_v21.md` | V2.1-specific launcher internals: 32-byte auth block via Windows pipe, SEH-obfuscated FNV-1a, **PBKDF2-verified key `dasuannb666`**, anti-replay timestamp, `--no-pause`. |
| `injector.md`    | `V2.1/data/GarlicInjector.exe` overview: --auth-handle CLI, BCrypt pipeline. |
| `injector_v21.md` | V2.1-specific injector internals: XOR-obfuscated PBKDF2 password, 32-byte auth block re-verification, Unix-seconds nonce. |
| `themida.md`     | Themida protection internals: `.themida`/`.boot`/`.SCY` sections, anti-debug, anti-tamper. |
| `proxy.md`       | Decrypted proxy DLL: HookBridge trampolines, `ClassFileLoadHook` bytecode splice, RelayHandler, BServer on port 25565. |
| `bserver.md`     | Full B-side Netty server lifecycle. |
| `random_name.md` | 96-word vocabulary for synthetic class names. |
| `threat_model.md`| What the tool does and doesn't do. |
| `dll_vs_native.md` | Diff between the decrypted DLL and `native/`. 大蒜 added an FNV-1a verifier to DllMain. |
| `V21_vs_V2.md`   | **Definitive side-by-side comparison of V2.1 and V2** (different passwords, different DLL, different CLI, different FNV-1a). |
| `verify/`        | `build_and_verify.ps1` — compiles `native/` to `MinecraftProxy_msvc.dll` and SHA-256-compares it against the shipped DLL. |

For the decryption tool and the recovered passwords, see
[`artifacts/decrypt_pkg.py`](../artifacts/decrypt_pkg.py) and
[`README.md` §1](../README.md#1-restoring-garlicproxydll-from-garlicproxypkg).