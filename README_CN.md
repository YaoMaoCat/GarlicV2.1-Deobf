# GarlicV2.1-Deobf

> **English version: [README.md](README.md)**

> **本仓库不是原创项目。**
>
> 本仓库内所有 C / C++ / PowerShell / CMake 文件（即 `injector/`、
> `mindll/`、`native/`、`proxy/`、`scripts/`、`tests/`、
> `CMakeLists.txt` 的全部内容）**都是来自**
> [GzSakura1338/SakuraTools](https://github.com/GzSakura1338/SakuraTools)
> 的源码（即"Garlic" / "GarlicV2" Minecraft JVMTI 代理工具链）。
> 唯一的例外是 `native/loader.cpp`：为了与二进制一致，GarlicV2 的
> 维护者在 `DllMain` 里加了一个 FNV-1a 内部鉴权（约 35 行新增代码；
> 详见 [`analysis/dll_vs_native.md`](analysis/dll_vs_native.md)）。
> 其他内容放在这里**仅仅**是为了让读者能验证：从
> `artifacts/GarlicProxy.pkg` 中恢复出来的 DLL 与其所声称的源码一致。
>
> 本仓库**真正新增的内容**：
>
> - `analysis/` — 完整逆向分析笔记（launcher、injector、Themida、
>   代理 DLL、BServer、鉴权、DLL vs native 差异、V2.1 vs V2 差异）。
> - `artifacts/` — 解密出的 V2.1 二进制、加密包、解密脚本、PseudoC dump。
>
> **请不要把本仓库当作原创作品。** 代理、launcher、反射注入器与
> 构建系统的全部功劳都归 SakuraTools 的作者所有。下方 §1 中记录的
> 包格式与解密密钥，是从公开发布的 `V2.1/GarlicNELauncherV2.1.exe` /
> `V2.1/data/GarlicInjector.exe` 中逆向得到的，仅用于互操作性分析。
>
> GarlicV2 的维护者（"大蒜" / Dev）此前曾因为本人指出 GarlicV2 工具链
> 本身就是 SakuraTools 的派生版本，而指控本人"散播病毒"，并把本人
> 从项目群聊里踢出。

本仓库目录：

| 路径 | 作用 |
|------|------|
| `injector/` | **SakuraTools 核心** + **大蒜的修改。** `cli.c`、`Inject.c`、`LoadLibraryR.c`、`GetProcAddressR.c`、`inject_ll.c` 为 SakuraTools 原版，逐字相同。`garlic_auth.c`（FNV-1a 验证器 + 十六进制解码）、`garlic_injector.c`（auth-block 命令行 + 远程注入）和 `garlic_auth.h` 从二进制重建而来。 |
| `mindll/`   | 用于测试的最小反射式 DLL 示例。**（SakuraTools 源码，未改动。）** |
| `native/`   | Minecraft JVMTI 代理本体。**（SakuraTools 源码；`loader.cpp` DllMain 有修改——加入了 FNV-1a 验证器以与二进制一致。）** |
| `proxy/launcher.ps1` | 用户侧的 launcher / 注入器 UI。**（SakuraTools 源码，未改动。）** |
| `tests/`    | 构建期的 Java / C++ 自测。**（SakuraTools 源码，未改动。）** |
| `scripts/`  | 构建 + 注入辅助脚本。**（SakuraTools 源码，未改动。）** |
| `analysis/` | **本仓库新增。** 完整逆向分析笔记（launcher、injector、Themida、代理 DLL、BServer、鉴权机制、DLL vs native 差异分析、V2.1 vs V2 差异）。 |
| `artifacts/` | **本仓库新增。** 解密出的 V2.1 二进制、加密包、解密脚本、PseudoC dump。 |
| `artifacts/decrypt_pkg.py` | **唯一新增的代码。** 单文件 Python 解密器；其他都是文档 / dump 产物。 |

---

## 1. 从 `GarlicProxy.pkg` 还原 `GarlicProxy.dll`（V2.1）

V2.1 launcher（`V2.1/GarlicNELauncherV2.1.exe`）会读取
`V2.1/data/GarlicProxy.pkg`、在内存中解密，然后用反射式加载把得到
的 DLL 注入到目标 Java 进程。包格式与 V2 相同（`GNP2PKG!` 魔数、
版本 2、100 字节头、相同 AES-256-GCM + AAD 布局）但
**硬编码的 PBKDF2 密码不同**——通过 XOR 解码 `.text` 中两个
`data_xxxx` 数组并应用线性变换 `(i * 0x49 - 0x59) ^ (i >> 1)` 恢复
（详见 [`analysis/injector_v21.md`](analysis/injector_v21.md)）。

恢复出的 V2.1 密码（32 字节）：

```
7f 91 92 65 68 4c bb a1 cb d5 96 a3 90 68 ef 94
b5 99 74 3e 4a 21 f6 06 13 8b c7 de 28 98 9c 14
```

解密 V2.1 包：

```
python artifacts\decrypt_pkg.py --input V2.1\data\GarlicProxy.pkg --output artifacts\GarlicProxy.dll
```

脚本自动尝试两个密码（V2 / V2.1）以判断版本。已验证：
- V2.1 包 → V2.1 密码成功，输出 MZ PE DLL
- V2 包 → V2 密码成功
- V2 密码解 V2.1 包 → `InvalidTag`（salt+key 不同）

## 2. V2.1 vs V2：差异

| | V2 | V2.1 |
|---|---|---|
| PBKDF2 密码（32 字节） | `4d8a16c3...349` | **`7f919265...c14`**（不同） |
| 解密 DLL SHA-256 | `c3bd4c8a...35` | `802a7f27...ea`（不同二进制） |
| FNV-1a 状态初值 | `0x14650fb0739d0383` | `0x4061f358_145c8de0`（经 SEH 混淆） |
| Auth block 大小 | 24 字节（8+8+8） | **32 字节**（8+8+16） |
| 给 injector 的 CLI | `--auth-nonce <hex> --auth-token <hex>` | **`--auth-handle <pipe_handle>`**（32 字节经匿名管道发送） |
| Injector `main` RVA | 0x140001310 | 0x140002160（重写） |
| PBKDF2 密码存储 | 明文在 `.rdata` | **XOR 混淆**在 `.text`，公式 `(A[i] ^ B[i]) ^ linear(i)` |

详细分析见 [`analysis/V21_vs_V2.md`](analysis/V21_vs_V2.md)。

## 3. 构建 & 验证

代理 DLL 由 `native/` 编译得到（CMake 目标 `MinecraftProxy_msvc`）。
`artifacts/GarlicProxy.dll` 是解密 `V2.1/data/GarlicProxy.pkg`
得到的结果——它就是源码编译出来的**V2.1**二进制。

```
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --target MinecraftProxy_msvc --config Release
```

反射式注入器由 `injector/` 编译：

```
cmake --build build --target reflective_injector --config Release
```

launcher 是个 PowerShell 脚本（`proxy/launcher.ps1`）；V2.1 的
GUI 二进制（`V2.1/GarlicNELauncherV2.1.exe`）替代了它。

## 4. 许可证

本仓库以 **MIT 许可证**发布（见 `LICENSE`）。
`injector/`、`mindll/`、`native/`、`proxy/`、`scripts/`、`tests/`
中的 C / C++ 源码是 SakuraTools 作者的成果，沿用他们发布时使用的
许可证；上面的 MIT 声明**只适用于本仓库真正新增的少量代码**
（README、LICENSE、`artifacts/decrypt_pkg.py`）。

`injector/ReflectiveDLLInjection.h` 和 `native/ReflectiveLoader.c`
是 Stephen Fewer 的
[ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection)
公有领域项目的派生作品，沿用原作者的公有领域声明。

`native/include/` 下的 `jni.h` / `jvmti.h` 是 Sun / Oracle 的
受版权保护头文件（Oracle Binary Code License），按原始许可证保留，
未做修改。