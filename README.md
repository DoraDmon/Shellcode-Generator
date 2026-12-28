# Shellcode Generator

> 将 Windows DLL 转换为位置无关 shellcode 的命令行工具。
> A command-line tool that converts a Windows DLL into position-independent shellcode.

把任意 x64 / x86 的 PE DLL 打包成一段自包含的 shellcode：

```
[ 加载 stub (.sc, PIC) ][ 21 字节头 ][ 原始 DLL 字节 ]
```

shellcode 被任意方式加载执行后，stub 会自行定位内嵌的 DLL，解析系统 API，完成加载并调用 `DllMain(DLL_PROCESS_ATTACH)`，无需磁盘文件、无需 `LoadLibrary`（默认模式）。

---

## 特性

- **零依赖 stub**：stub 编译进独立 `.sc` 段，无 CRT、无异常、无全局数据对象，纯位置无关代码（PIC），x86 / x64 双架构。
- **API 哈希解析**：通过 PEB → `InLoadOrderModuleList` 遍历模块，ROTR13 哈希匹配函数名（不出现明文字符串），只依赖 `kernel32.dll`。
- **两种加载模式自动分派**：
  - DLL 无 TLS 目录 → **manual-mapping**（手动映射，全程内存，不落盘）
  - DLL 带 TLS 目录 → **drop-load**（临时文件 + `LoadLibraryW`，由系统加载器接管 TLS）
- **手动映射完整管线**：分配映像内存 → 复制头/节 → 基址重定位 → 导入表回填 → TLS（索引 / 线程块 / 回调 / 新建线程 thunk）→ 按节 `VirtualProtect` → 调用 TLS 回调 → 调用入口点。
- **成功自挂起**：加载成功后 stub 线程调用 `Sleep(INFINITE)` 保持存活，兼容「加载线程结束即销毁进程」的第三方 shellcode 加载器，避免 DLL 内部线程被连带杀死。
- **架构校验**：x64 生成器只接受 x64 DLL，x86 生成器只接受 x86 DLL。
- **单文件工程**：VS2022 打开即可编译，无任何外部 include / lib 依赖。

---

## 输出格式

```
偏移 0                      stub 长度           +21
┌───────────────────────┬────────────────────┬──────────────────────┐
│  stub（.sc 段原始字节） │  21 字节元数据头    │   DLL 原始文件字节    │
└───────────────────────┴────────────────────┴──────────────────────┘
```

21 字节头布局（小端）：

| 偏移 | 长度 | 字段 | 说明 |
|---|---:|---|---|
| 0 | 8 | `magic` | 固定为 `"NGLSCDY\0"`，stub 运行时据此反向扫描定位 DLL |
| 8 | 4 | `arch` | 机器类型：`0x8664`（x64）/ `0x014C`（x86） |
| 12 | 8 | `dllSize` | 原始 DLL 文件字节数 |
| 20 | 1 | `mode` | `0` = manual-mapping，`1` = drop-load |

---

## 两种加载模式

| | manual-mapping（mode=0） | drop-load（mode=1） |
|---|---|---|
| 触发条件 | DLL 无 TLS 目录 | DLL 有 TLS 目录（如 /MT 编译的 C++ DLL） |
| DLL 落盘 | 否，只在内存中 | 是，写入临时文件后 `LoadLibraryW` 加载 |
| 内存分配 | `VirtualAlloc(SizeOfImage)` | 系统加载器负责 |
| 重定位 / IAT | stub 自行处理 | 系统加载器处理 |
| TLS / CRT 初始化 | stub 内置简化 TLS 支持 | 系统加载器完整接管 |
| 页面保护 | 按节属性逐节设置 | 系统加载器负责 |
| 后续卸载 | 不支持 | 不支持（DLL 常驻） |

> **为什么带 TLS 的 DLL 走 drop-load？**
> 使用 `/MT` 静态 CRT 的 C++ DLL 依赖 TLS（线程局部存储）完成 CRT 初始化。手动映射环境下自建 TLS 向量与 ntdll 的 TLS 管理器记账无法完全对齐，容易出现初始化崩溃；因此带 TLS 目录的 DLL 自动改走 drop-load，由系统加载器完整接管。这与 sRDI / MemoryModule 等同类方案的取舍一致。`--force-manual` 可强制手动映射（带 TLS 时报错退出）。

---

## 用法

```bat
Shellcode Generator.exe <dll路径> [输出路径=shellcode.bin] [--force-manual]
```

示例：

```bat
:: x64 DLL → shellcode.bin（自动判定模式）
"dist\x64\Shellcode Generator.exe" payload_x64.dll payload_x64.bin

:: x86 DLL（需使用 x86 版生成器）
"dist\x86\Shellcode Generator.exe" payload_x86.dll payload_x86.bin

:: 强制手动映射（DLL 无 TLS 时）
"dist\x64\Shellcode Generator.exe" payload_x64.dll out.bin --force-manual
```

正常输出示例：

```
mode=manual-mapping (zero-drop)
stub=1856 dll=53248 total=55125 arch=8664 mode=0 -> payload_x64.bin
```

### 退出码

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 1 | 用法错误 / 输入不是有效 PE / 找不到 `.sc` 段 / 写出失败 |
| 2 | 架构不匹配（DLL 位数与生成器不一致） |
| 3 | 指定 `--force-manual`，但 DLL 带 TLS 目录 |

---

## 构建

**环境要求**：Visual Studio 2022（MSVC v143）+ Windows 10 SDK。

1. 用 VS2022 打开 `Shellcode Generator.sln`
2. 选择配置：`Release | x64`（生成 x64 版生成器）或 `Release | Win32`（生成 x86 版生成器）
3. 生成解决方案

产物位置：

- `bin\<Configuration>\<Platform>\Shellcode Generator.exe`
- 同时 `PublishDist` 目标会自动复制一份到 `dist\x64\` 或 `dist\x86\`

> 如需同时拥有两个架构的生成器，请分别用 `Release|x64` 和 `Release|Win32` 各生成一次。

---

## 项目结构

```
Shellcode Generator/
├─ Shellcode Generator.sln        VS2022 解决方案
├─ Shellcode Generator.vcxproj    工程文件（v143，Win32/x64 × Debug/Release）
├─ gen_main.cpp                   生成器：提取自身 .sc 段 + 校验 + 拼接输出
├─ sc_stub.c                      .sc 段入口 sc_entry（单独编译单元，保证位于段首）
├─ sc_impl.c                      stub 实现：blob 定位 / API 哈希解析 / 手动映射 / drop-load / TLS
├─ sc_stub.h                      头部格式契约
└─ dist/
   ├─ x64/Shellcode Generator.exe 预编译 x64 生成器
   └─ x86/Shellcode Generator.exe 预编译 x86 生成器
```

### stub 执行流程（manual-mapping）

```
sc_entry
  └─ sc_load_blob
       ├─ sc_find_blob         扫描自身映像，匹配 "NGLSCDY\0" 找到 21B 头与 DLL
       ├─ sc_resolve           解析 kernel32 函数（PEB 遍历 + ROTR13 哈希）
       ├─ [mode=1] sc_drop_load    写临时文件 → LoadLibraryW
       └─ [mode=0] sc_map_and_run
            ├─ VirtualAlloc(SizeOfImage)
            ├─ 复制 PE 头与各节
            ├─ 基址重定位（type 0 / 3 / 10）
            ├─ 导入表回填（LoadLibraryA + GetProcAddress，支持序号导入）
            ├─ TLS：索引 / 向量 / 线程块 / TLS 回调 / CreateThread 包裹 thunk
            ├─ 按节 VirtualProtect
            ├─ 调用 TLS 回调
            └─ 调用 AddressOfEntryPoint（DllMain, DLL_PROCESS_ATTACH）
  └─ 成功：Sleep(INFINITE) 保持 stub 线程存活
```

---

## 已知限制

- **仅支持 Windows / MSVC**：stub 依赖 `#pragma section(".sc")`、`#pragma code_seg` 等 MSVC 特性，生成器本身也是 Win32 程序。
- **带 TLS 的 DLL 会落盘**：drop-load 模式存在毫秒级临时文件窗口（`FILE_SHARE_DELETE`，加载后即删除句柄）。
- **不注册 x64 展开表（`.pdata`）**：手动映射路径未调用 `RtlAddFunctionTable`，依赖 C++ 异常跨帧展开的 DLL 在 manual 模式下可能表现异常，建议改用 drop-load 或避免在 DLL 内抛出异常。
- **只调用 `DLL_PROCESS_ATTACH`**：不处理 `DLL_THREAD_ATTACH/DETACH`、`DLL_PROCESS_DETACH`，不支持卸载。
- **不修改导入表以外的内部逻辑**：shellcode 中内嵌的是 DLL 原始字节，不包含压缩/加密；如需混淆请配合编码器（如 sgn）在生成后处理。
- **生成器不做签名校验**：仅校验 PE 基本结构与位数，请自行确保输入 DLL 可信。
- **x86 / x64 生成器不通用**：两者产物只能处理同位数 DLL。

---

## 免责声明

本项目仅用于安全研究、红队演练、恶意样本分析、EDR/AV 检测能力评估等**经授权的合法场景**。使用者应自行确保对目标系统的测试拥有明确授权，并遵守所在地法律法规。因滥用本工具造成的一切后果由使用者自行承担。

