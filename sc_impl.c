// sc_impl.c — stub 实现：哈希 / 自定位 / magic 双向扫描 / PEB 解析（数据 + 函数）
// 硬约束：无 CRT / 无异常 / 不写自身内存 / x86 全局寻址零容忍（HK_* 哈希值被
// 编译器折叠为立即数操作数，不在模块映像 VA 范围内；复核后 .sc 内已无
// 会生成绝对寻址的数据对象，SC_PROBE 哨兵已由立即数比较替代，见 sc_match_magic）。
// 注：#pragma code_seg(".sc") + #pragma data_seg(".sc") 同名段组合
// 在 MSVC 下编译不过（C2194 文本段）；改为 #pragma section(".sc", read, execute)
// + 代码走 code_seg(".sc")、数据走 __declspec(allocate(".sc"))。
#include <windows.h>   // windows.h 自行定义 _AMD64_/_X86_（106-137 行），并提供建础类型/IMAGE_*
#include <intrin.h>
#include "sc_stub.h"

// 诊断开关（窗口转储调试用：callbacks/XC 表运行期均干净，
// 崩溃为 CRT init 内部 EH/头解析路径问题；
// 默认关闭。sc_trace_buf 窗口转储工具保留备用）
#define SC_TRACE 0

#pragma section(".sc", read, execute)
#pragma code_seg(".sc")

// ---------- 自定义 PEB/LDR 结构（winternl.h 不完整，从旧 api.h 移植） ----------
typedef struct _MY_LIST_ENTRY {
    struct _MY_LIST_ENTRY* Flink;
    struct _MY_LIST_ENTRY* Blink;
} MY_LIST_ENTRY, *PMY_LIST_ENTRY;

typedef struct _MY_UNICODE_STRING {
    unsigned short Length;
    unsigned short MaximumLength;
    unsigned short* Buffer;
} MY_UNICODE_STRING, *PMY_UNICODE_STRING;

typedef struct _MY_PEB {
    unsigned char InheritedAddressSpace;   // +0x00
    unsigned char ReadImageFileExecOptions;
    unsigned char BeingDebugged;
    unsigned char SpareBool;
    void* Mutant;                          // x64 +0x08 / x86 +0x04
    void* ImageBaseAddress;                // x64 +0x10 / x86 +0x08
    struct _MY_PEB_LDR_DATA* Ldr;          // x64 +0x18 / x86 +0x0C
} MY_PEB, *PMY_PEB;

typedef struct _MY_PEB_LDR_DATA {
    unsigned long Length;
    unsigned long Initialized;
    void* SsHandle;
    MY_LIST_ENTRY InLoadOrderModuleList;
    MY_LIST_ENTRY InMemoryOrderModuleList;
    MY_LIST_ENTRY InInitializationOrderModuleList;
} MY_PEB_LDR_DATA, *PMY_PEB_LDR_DATA;

typedef struct _MY_LDR_DATA_TABLE_ENTRY {
    MY_LIST_ENTRY InLoadOrderLinks;
    MY_LIST_ENTRY InMemoryOrderLinks;
    MY_LIST_ENTRY InInitializationOrderLinks;
    void* DllBase;
    void* EntryPoint;
    unsigned long SizeOfImage;
    MY_UNICODE_STRING FullDllName;
    MY_UNICODE_STRING BaseDllName;
} MY_LDR_DATA_TABLE_ENTRY, *PMY_LDR_DATA_TABLE_ENTRY;

// ---------- 哈希（ROTR13，两段式约定：模块、函数各自独立，均不含结尾 0） ----------
static unsigned long sc_rotr(unsigned long v, int s) {
    return (v >> s) | (v << (32 - s));
}
// 【终审 M3】原 sc_hash_module 已删：static 且无调用方（模块哈希在 sc_resolve
// 内对 BaseDllName 内联重算），死代码留在 .sc 段徒增 stub 体积。
static unsigned long sc_hash_func(const char* name) {
    unsigned long h = 0;
    while (*name) { h = sc_rotr(h, 13) + (unsigned char)*name++; }
    return h;
}

// ---------- 数据：.sc 段内，随 stub 一起被生成器 dump ----------
// 哈希常量按 ROTR13 算法手工计算（模块=宽字符|0x20 小写化，函数=窄字符）
// HK_USER32/HK_MESSAGEBOXA 随调试代码删除；保留 HK_VIRTUALALLOC/HK_VIRTUALPROTECT
// （同算法计算并逐一核对）
// 【PIC 复核结论】HK_* 的值在 x86/x64 下均被编译器常量折叠为立即数操作数
// （0x8FECD63F 等不在模块映像 VA 范围内，无绝对寻址违规）；唯一违规是 SC_PROBE
// 对象地址（见 sc_match_magic 内注释），已按立即数比较方案修复并删除该对象。
// 【加固】全部 HK_* 改 static const：原先是非 const 外部全局，
// x86 下「折叠为立即数」的安全性依赖 /O2 常量折叠这一优化行为（若某配置没折叠，
// 就会出现取址+重定位，即 SC_PROBE 同类事故）；const 化让该性质进入语言语义层，
// 任何优化档位下取自身地址都属未定义行为，编译器不会为其生成绝对寻址数据对象。
// static 同时消除外部链接名，dumpbin /symbols 复核 .sc 内无 HK_* 外部符号。
__declspec(allocate(".sc")) static const unsigned long HK_KERNEL32       = 0x8FECD63FUL; // hash_module("kernel32.dll")
__declspec(allocate(".sc")) static const unsigned long HK_LOADLIBRARYA   = 0xEC0E4E8EUL; // hash_func("LoadLibraryA")
__declspec(allocate(".sc")) static const unsigned long HK_GETPROCADDRESS = 0x7C0DFCAAUL; // hash_func("GetProcAddress")
__declspec(allocate(".sc")) static const unsigned long HK_VIRTUALQUERY   = 0xA3C8C8AAUL; // hash_func("VirtualQuery")
__declspec(allocate(".sc")) static const unsigned long HK_VIRTUALALLOC   = 0x91AFCA54UL; // hash_func("VirtualAlloc")
__declspec(allocate(".sc")) static const unsigned long HK_VIRTUALPROTECT = 0x7946C61BUL; // hash_func("VirtualProtect")
// TLS 支持。带 TLS 目录的 DLL（x64 468B 模板 +
// 2 callbacks / x86 276B + 2 callbacks），手动映射不处理 TLS 时 CRT 初始化首个
// __declspec(thread) 访问即 0xC0000005（实测双架构均崩溃）。需要 TlsAlloc。
__declspec(allocate(".sc")) static const unsigned long HK_TLSALLOC       = 0x5D2C361DUL; // hash_func("TlsAlloc")
// 堆分配：TlsVector/TLS 块必须堆分配（ntdll TLS 管理器按堆头接管条目）
__declspec(allocate(".sc")) static const unsigned long HK_HEAPALLOC      = 0x2500383CUL; // hash_func("HeapAlloc")
__declspec(allocate(".sc")) static const unsigned long HK_GETPROCESSHEAP = 0xA80EECAEUL; // hash_func("GetProcessHeap")
// stub 自挂起——成功加载后 sc_entry 调 Sleep(0xFFFFFFFF) 无限挂起 stub 线程，
// 兼容「CreateThread → WaitForSingleObject → 线程结束即退出进程」的第三方加载器
//（否则 stub 映射完即 return → 加载器线程结束 → os.Exit 连带杀死 DLL 内部线程）。
__declspec(allocate(".sc")) static const unsigned long HK_SLEEP          = 0xDB2D49B0UL; // hash_func("Sleep")

// VirtualQuery 动态解析用（MEMORY_BASIC_INFORMATION/FnVirtualQuery 均来自 windows.h）
typedef SIZE_T (WINAPI *FnVirtualQuery)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);

// 前向声明（sc_find_blob 守卫要用 sc_resolve）
void* sc_resolve(unsigned long hMod, unsigned long hFunc);

// ---------- 自定位：拿 .sc 段内任意运行时地址 ----------
#if defined(_WIN64)
void* sc_self(void) {
    return (void*)&sc_entry;   // x64: RIP 相对，天然运行时地址
}
#else
void* sc_self(void) {
    void* addr = 0;   /* 原局部名 `ret` 在 x86 inline asm 里是保留字（C4405），改名消除告警 */
    __asm {
        call _sc_next
    _sc_next:
        pop eax
        mov addr, eax
    }
    return addr;
}
#endif

// ---------- 双向扫描定位 blob ----------
// 从 self 向两侧各扫 256KB（.sc 段总长 << 256KB）。
// 比对 magic 8 字节；arch 位置（+8）单独读出与编译期值比对；dllSize 在 +12。
//
// 【边界守卫（必须）】直接向两侧裸扫，在 VirtualAlloc 精确
// 尺寸 + 跳基址）下实测秒死 0xC0000005：sc_entry 位于分配基址+0，回扫第一格
// p-8 即越出已提交区域。故先用 PEB 解析 kernel32!VirtualQuery 拿 self 所在
// 已提交区域边界，把双向扫描全部夹紧在区域内部（含候选 +20 字节的头部读取）。
// VirtualQuery 解析失败时退化为仅前扫（尽力而为，不回扫）。
//
// 【步长 1（必须）】若按 off += 8 步进，但 magic 头紧跟 stub（.sc
// VirtualSize）之后，VirtualSize 不保证是 8 的倍数——stub=868 字节时 magic 在
// +868，8 字节网格（0,8,...,864,872）永远扫不到（实测复现，返回 0）。
// 改为步长 1 字节 + 首字节粗筛：最坏 256K 次 1 字节比较，亚毫秒级，且无对齐依赖。
static int sc_match_magic(unsigned char* c, unsigned char* hi) {
    unsigned long arch;
    unsigned long long dsz;
    if (c + 21 > hi) {
        return 0;   // 候选 20 字节头部必须整体落在区域内
    }
    // magic "NGLSCDY\0" 用两个立即数 dword 比较（小端：'N','G','L','S'=0x534C474E、
    // 'C','D','Y',0=0x00594443），非对齐读在 x86/x64 均合法。
    // 【PIC 修复：SC_PROBE 自匹配排除】x86 下引用 .sc 内的
    // SC_PROBE 对象会生成 mov reg, imm32 绝对地址（链接期 VA）+ HIGHLOW 重定位，
    // 在任意基址、无加载器重定位的映射布局下解引用即 0xC0000005（实测复现）。
    // 改立即数比较后 .sc 内不再存在哨兵实例：两条 mov imm32 的立即数之间隔着
    // ModRM/位移字节，8 字节连续 "NGLSCDY\0" 模式在 stub 内不可能出现（每次重编
    // 后由 dumpbin/反汇编复核 + 模式搜索双重验证），自匹配排除的目标在根上达成。
    if (*(unsigned long*)(c)     != 0x534C474EUL ||
        *(unsigned long*)(c + 4) != 0x00594443UL) {
        return 0;
    }
    arch = *(unsigned long*)(c + 8);
#if defined(_WIN64)
    if (arch != 0x8664UL) {
        return 0;
    }
#else
    if (arch != 0x014CUL) {
        return 0;
    }
#endif
    // 【dllSize 合法区间】64B~256MB，越界视为假头继续扫
    dsz = *(unsigned long long*)(c + 12);
    if (dsz < 0x40ULL || dsz > 0x10000000ULL) {
        return 0;
    }
    return 1;
}

unsigned char* sc_find_blob(void* self, unsigned long long* outSize, unsigned char* outMode) {
    unsigned char* p = (unsigned char*)self;
    unsigned char* lo = p - 262144;
    unsigned char* hi = p + 262144;
    unsigned char* r;
    FnVirtualQuery vq;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T vqret = 0;

    vq = (FnVirtualQuery)sc_resolve(HK_KERNEL32, HK_VIRTUALQUERY);
    if (vq != 0) {
        vqret = vq(p, &mbi, sizeof(mbi));
    }
    if (vq != 0 && vqret == sizeof(mbi) && mbi.State == MEM_COMMIT) {
        if ((unsigned char*)mbi.BaseAddress > lo) {
            lo = (unsigned char*)mbi.BaseAddress;
        }
        if ((unsigned char*)mbi.BaseAddress + mbi.RegionSize < hi) {
            hi = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
        }
    } else {
        // 【残余风险标注】VQ 解析失败/VQ 返回异常时进入此退化分支：
        // 此时 lo 收紧为 p（禁回扫），但前扫上界 hi 仍是 self+256KB 的编译期值，
        // 没有运行时区域上界——若 self 所在已提交区域不足 256KB，前扫可能触界
        // 0xC0000005。属已知残余风险：实际布局中测试加载器用 VirtualAlloc 精确
        // 尺寸分配，VQ 解析走 PEB 正常路径，此分支仅在极端环境（PEB 损坏）可达。
        // 不引入额外 fallback 是为了保持 stub 极简（无 CRT/无复杂错误路径）。
        lo = p;   // 无守卫能力：退化为仅前扫
    }

    // 前扫优先：生成器布局 [stub][21B 头(magic+arch+size+mode)][DLL]，magic 必在 entry 之后
    for (r = p; r < hi; r += 1) {
        if (r[0] != 'N') {
            continue;   // 首字节粗筛
        }
        if (sc_match_magic(r, hi)) {
            *outSize = *(unsigned long long*)(r + 12);
            if (outMode) {
                *outMode = r[20];   // 模式字节（0=manual 1=drop-load）
            }
            return r + 21;   // 头 21 字节之后即 DLL
        }
    }
    // 回扫（向前没找到才走；已被 lo 夹紧，不会越出分配区）
    for (r = p - 1; r >= lo; r -= 1) {
        if (r[0] != 'N') {
            continue;
        }
        if (sc_match_magic(r, hi)) {
            *outSize = *(unsigned long long*)(r + 12);
            if (outMode) {
                *outMode = r[20];
            }
            return r + 21;
        }
    }
    return 0;
}

// ---------- PEB 遍历解析 API ----------
// 签名: 给定模块哈希+函数哈希，返回函数运行时地址，未命中返回 0。
// 哈希解析 API 的实现要点：
//   (a) 两段式哈希：先模块哈希（BaseDllName 宽字符逐个 |0x20，ROTR13）比对 hMod，
//       不等直接跳下一个模块（不解析导出表）；相等才进函数名窄字符循环，
//       直接 dwFunctionHash == hFunc 比对（不再像原版加 dwModuleHash、也不含结尾 0）。
//   (b) 结构体用上方 MY_* 自定义定义（原 winternl.h 不完整）。
//   (c) PEB 获取: x64 = __readgsqword(0x60)；x86 = __readfsdword(0x30)。
//   (d) 全部变量为函数内局部变量（x86 无全局寻址）。
void* sc_resolve(unsigned long hMod, unsigned long hFunc) {
    PMY_PEB peb;
    PMY_PEB_LDR_DATA ldr;
    PMY_LIST_ENTRY head;
    PMY_LIST_ENTRY cur;

#if defined(_WIN64)
    peb = (PMY_PEB)__readgsqword(0x60);   // 64位通过 GS 寄存器获取 PEB
#else
    peb = (PMY_PEB)__readfsdword(0x30);   // 32位通过 FS 寄存器获取 PEB
#endif
    if (peb == 0 || peb->Ldr == 0) {
        return 0;
    }
    ldr = (PMY_PEB_LDR_DATA)peb->Ldr;
    head = &ldr->InLoadOrderModuleList;
    cur = head->Flink;

    // 终止条件双重保险：回到表头 / DllBase==NULL（蓝本条件），防死循环
    while (cur != 0 && cur != head) {
        PMY_LDR_DATA_TABLE_ENTRY entry = (PMY_LDR_DATA_TABLE_ENTRY)cur;
        void* modBase = entry->DllBase;

        if (modBase == 0) {
            break;   // 蓝本终止条件保留
        }
        // 先取下一个模块，任何后续分支都不可能死循环
        cur = entry->InLoadOrderLinks.Flink;

        if (entry->BaseDllName.Buffer != 0) {
            unsigned long mh = 0;
            unsigned long maxChars = (unsigned long)(entry->BaseDllName.MaximumLength / 2);
            unsigned short* w = entry->BaseDllName.Buffer;
            unsigned long k;

            for (k = 0; k < maxChars && w[k] != 0; k++) {
                mh = sc_rotr(mh, 13) + (unsigned long)(w[k] | 0x20);
            }

            if (mh == hMod) {
                IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)modBase;
                IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((unsigned char*)modBase + dos->e_lfanew);
                unsigned long expRva = nt->OptionalHeader.DataDirectory[0].VirtualAddress;
                unsigned long expSize = nt->OptionalHeader.DataDirectory[0].Size;

                if (expRva != 0) {
                    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)((unsigned char*)modBase + expRva);
                    unsigned long n = exp->NumberOfNames;
                    unsigned long* names = (unsigned long*)((unsigned char*)modBase + exp->AddressOfNames);

                    for (k = 0; k < n; k++) {
                        const char* fn = (const char*)((unsigned char*)modBase + names[k]);
                        if (sc_hash_func(fn) == hFunc) {
                            unsigned short* ords = (unsigned short*)((unsigned char*)modBase + exp->AddressOfNameOrdinals);
                            unsigned long* funcs = (unsigned long*)((unsigned char*)modBase + exp->AddressOfFunctions);
                            unsigned long frva = funcs[ords[k]];
                            // 【转发导出】HeapAlloc 等在 kernel32 是转发项，
                            // RVA 指向导出目录内的 "模块.函数" 字符串（数据页，不可执行）。
                            // 直接当函数地址调用 = DEP-EXEC（实测 kernel32+0xB0385）。
                            // 解析出模块/函数名后递归一次。
                            if (frva >= expRva && frva < expRva + expSize) {
                                const char* fw = (const char*)modBase + frva;
                                unsigned long mlen = 0;
                                unsigned long hm2 = 0;
                                unsigned long k2;

                                while (fw[mlen] != 0 && fw[mlen] != '.') {
                                    mlen++;
                                }
                                if (fw[mlen] != '.' || fw[mlen + 1] == 0) {
                                    return 0;   // 畸形转发串
                                }
                                for (k2 = 0; k2 < mlen; k2++) {
                                    hm2 = sc_rotr(hm2, 13) + ((unsigned char)fw[k2] | 0x20);
                                }
                                // 转发串模块名无 ".dll" 后缀（如 KernelBase.HeapAlloc），
                                // 补上再哈希，与 BaseDllName 口径一致
                                hm2 = sc_rotr(hm2, 13) + ((unsigned char)'.' | 0x20);
                                hm2 = sc_rotr(hm2, 13) + ((unsigned char)'d' | 0x20);
                                hm2 = sc_rotr(hm2, 13) + ((unsigned char)'l' | 0x20);
                                hm2 = sc_rotr(hm2, 13) + ((unsigned char)'l' | 0x20);
                                return sc_resolve(hm2, sc_hash_func(fw + mlen + 1));
                            }
                            return (void*)((unsigned char*)modBase + frva);
                        }
                    }
                }
            }
        }
    }
    return 0;
}

// =====================================================================
// 手动映射反射加载器（节复制 / 重定位 / IAT 回填 / 按节 VirtualProtect /
//     调 PE 入口）——全局部变量，只写自己 VirtualAlloc 的新内存，无 CRT。
// =====================================================================

// 尺寸类型二选一：用条件 typedef（与 SIZE_T 逐位一致），
// 而非「统一 unsigned long long + x86 栈多传 4 字节」——x86 stdcall 传
// 64 位参数会压 2 个 dword 导致调用后栈差 4 字节（靠 ebp 帧虽可恢复，
// 但条件 typedef 零副作用、类型即文档）。
#if defined(_WIN64)
typedef unsigned long long sc_size_t;
#else
typedef unsigned long sc_size_t;
#endif

typedef void* (WINAPI *FnVirtualAllocT)(void*, sc_size_t, unsigned long, unsigned long);
typedef int   (WINAPI *FnVirtualProtectT)(void*, sc_size_t, unsigned long, unsigned long*);
typedef void* (WINAPI *FnLoadLibraryAT)(const char*);
typedef void* (WINAPI *FnGetProcAddressT)(void*, const char*);
typedef int   (WINAPI *FnDllEntry)(void*, unsigned long, void*);

// 手写逐字节复制（volatile 目标指针，防 MSVC /O2 把循环识别成 memcpy 调用
// 而引入 CRT 符号；stub 硬约束：无 CRT）
static void sc_copy_bytes(unsigned char* dst, const unsigned char* src, unsigned long long n) {
    volatile unsigned char* d = (volatile unsigned char*)dst;
    unsigned long long i;
    for (i = 0; i < n; i++) {
        d[i] = src[i];
    }
}

// =====================================================================
// TLS 支持
// 背景：带 TLS 目录的 DLL（任何 /MT CRT DLL 均有）经 LoadLibrary 加载时，
// ntdll LdrpHandleTlsData 负责：TlsAlloc 取槽位号 → 回写 AddressOfIndex →
// 为每个线程构造 ThreadLocalStoragePointer 向量与 per-thread TLS 数据块 →
// 调 TLS callbacks。手动映射缺这一切时，CRT 初始化首个 thread_local 访问
// 走 __tls_index=0 → 撞宿主模块的 TLS 块 → 0xC0000005（实测双架构均崩溃）。
//
// 本实现（全部无 CRT / 局部变量 / 只写自己 VirtualAlloc 的内存）：
//   ① TlsAlloc 取槽位，回写映射副本的 AddressOfIndex（重定位后即运行期指针）；
//   ② per-thread：TEB->ThreadLocalStoragePointer 扩容到 slot+1 项，旧内容
//     （VirtualQuery 夹紧）逐字节搬移，[slot] = 新分配的模板副本；
//   ③ DLL 的 DllMain 起线程（dllmain.cpp 实证）→ 新线程的 TlsVector 由 ntdll
//     按 loader 已注册模块数分配，不含本 DLL 的 slot → 必须拦截 CreateThread
//     补 per-thread TLS：运行期生成小 thunk 换掉 IAT 里的 CreateThread，
//     thunk 把「真 CreateThread + 上下文」交给 .sc 内的 C wrapper；
//   ④ TLS callbacks 在按节保护（代码页可执行）之后、入口之前调用（与真实
//     加载器一致：callbacks 先于 DllMain；而 index/向量写必须在保护前——页面
//     还要可写，两个阶段不可合并）。
// 容错：无 TLS 目录 / TlsAlloc 解析或分配失败 / 字段出映像界 → 跳过对应步骤
// 继续加载（无 TLS 的 DLL 本就不需要；带 TLS 的 DLL 在缺 API 的极端环境下
// 与未启用 TLS 支持时的行为一致）。
// =====================================================================

// x86 专用：算「运行期地址 - 链接期地址」偏置。.sc 被原样 dump 到任意基址后，
// 链接期 imm32（OFFSET/&func）全部失效；call/pop 取同指令运行期地址即可校正。
// 若 ShellCodeFrame 被 ASLR 重定位过，dump 出的 imm32 是其运行期 VA，偏置同样
// 自洽（两边同源）。x64 的 &func 是 RIP 相对，天然运行期正确，无需本函数。
#if !defined(_WIN64)
static unsigned long sc_pic_bias(void) {
    unsigned long rt = 0;
    unsigned long lnk = 0;   /* `ret` 教训：lt 是 MASM LT 运算符（保留字），改名 */
    __asm {
        call _pic_b_next
_pic_b_next:
        pop eax
        mov rt, eax
        mov lnk, OFFSET _pic_b_next
    }
    return rt - lnk;
}
#endif

// TEB->ThreadLocalStoragePointer：x64 @gs:[0x58]，x86 @fs:[0x2C]
static void** sc_tls_array(void) {
#if defined(_WIN64)
    return (void**)__readgsqword(0x58);
#else
    return (void**)__readfsdword(0x2C);
#endif
}
static void sc_tls_set_array(void** v) {
#if defined(_WIN64)
    __writegsqword(0x58, (unsigned long long)v);
#else
    __writefsdword(0x2C, (unsigned long)v);
#endif
}

// TLS 元数据（不可变配置，映射期一次写入；实例都在运行期分配的内存里）
typedef struct _SC_TLS_META {
    void*          realCreateThread;  // kernel32!CreateThread 运行期地址（未导入则 0）
    void*          fnHeapAlloc;       // 堆分配（向量/块必须堆分配，见下）
    void*          heapHandle;        // GetProcessHeap()
    void*          fnVirtualAlloc;    // thunk 分配（需要 RWX，堆不行）
    void*          fnVirtualQuery;    // 旧向量容量探测用
    unsigned char* tlsTemplate;       // 模板起始（映射副本内，raw+zeroFill 已就绪）
    sc_size_t      tlsBlockSize;      // (End-Start) + zeroFill
    unsigned long  slot;              // TlsAlloc 槽位号，0xFFFFFFFF = 未取得
} SC_TLS_META;

// 每次 CreateThread 的独立上下文（并发建线程不共享可变字段）
typedef struct _SC_THREAD_CTX {
    SC_TLS_META* meta;
    void*        origStart;
    void*        origParam;
} SC_THREAD_CTX;

typedef unsigned long (WINAPI *FnTlsAllocT)(void);
typedef unsigned long (__stdcall *FnThreadProcT)(void*);
typedef void* (WINAPI *FnCreateThreadT)(void*, sc_size_t, FnThreadProcT, void*,
                                        unsigned long, unsigned long*);
typedef void (WINAPI *FnTlsCbT)(void*, unsigned long, void*);
typedef void* (WINAPI *FnHeapAllocT)(void*, unsigned long, sc_size_t);

// drop-load 所需哈希（常开）
__declspec(allocate(".sc")) static const unsigned long HK_GETTEMPPATHA = 0x5B8ACA33UL; // hash_func("GetTempPathA")
__declspec(allocate(".sc")) static const unsigned long HK_CREATEFILEA  = 0x7C0017A5UL; // hash_func("CreateFileA")
__declspec(allocate(".sc")) static const unsigned long HK_WRITEFILE    = 0xE80A791FUL; // hash_func("WriteFile")
__declspec(allocate(".sc")) static const unsigned long HK_CLOSEHANDLE  = 0x0FFD97FBUL; // hash_func("CloseHandle")
__declspec(allocate(".sc")) static const unsigned long HK_LOADLIBRARYW = 0xEC0E4EA4UL; // hash_func("LoadLibraryW")
__declspec(allocate(".sc")) static const unsigned long HK_MULTIBYTETOWIDECHAR = 0xEF4AC4E4UL; // hash_func("MultiByteToWideChar")
__declspec(allocate(".sc")) static const unsigned long HK_DELETEFILEA  = 0xC2FFB025UL; // hash_func("DeleteFileA")
__declspec(allocate(".sc")) static const unsigned long HK_GETTICKCOUNT = 0xF791FB23UL; // hash_func("GetTickCount")

#if SC_TRACE
// ---- 临时诊断：单字节标记追加到 %TEMP%\sc_trace.log（全部哈希解析，无 CRT） ----
static void sc_trace_mark(char m) {
    typedef unsigned long (WINAPI *FnGetTempPathAT)(unsigned long, char*);
    typedef void* (WINAPI *FnCreateFileAT)(const char*, unsigned long, unsigned long, void*,
                                           unsigned long, unsigned long, void*);
    typedef int (WINAPI *FnWriteFileT)(void*, const void*, unsigned long, unsigned long*, void*);
    typedef int (WINAPI *FnCloseHandleT)(void*);
    char path[300];
    unsigned long n, wrote = 0;
    char* p;
    void* hFile;
    FnGetTempPathAT fnGTP = (FnGetTempPathAT)sc_resolve(HK_KERNEL32, HK_GETTEMPPATHA);
    FnCreateFileAT  fnCF  = (FnCreateFileAT)sc_resolve(HK_KERNEL32, HK_CREATEFILEA);
    FnWriteFileT    fnWF  = (FnWriteFileT)sc_resolve(HK_KERNEL32, HK_WRITEFILE);
    FnCloseHandleT  fnCH  = (FnCloseHandleT)sc_resolve(HK_KERNEL32, HK_CLOSEHANDLE);
    if (fnGTP == 0 || fnCF == 0 || fnWF == 0 || fnCH == 0) {
        return;
    }
    n = fnGTP(280, path);
    if (n == 0 || n > 270) {
        return;
    }
    p = path + n;
    p[0] = 's'; p[1] = 'c'; p[2] = '_'; p[3] = 't'; p[4] = 'r'; p[5] = 'a';
    p[6] = 'c'; p[7] = 'e'; p[8] = '.'; p[9] = 'l'; p[10] = 'o'; p[11] = 'g'; p[12] = 0;
    hFile = fnCF(path, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hFile == 0 || hFile == (void*)-1) {
        return;
    }
    fnWF(hFile, (const void*)&m, 1, &wrote, 0);
    fnCH(hFile);
}
// 带地址版：标记 + 8 字节原始地址（小端），用于计算崩溃点在映射映像内的 RVA
static void sc_trace_addr(char m, const void* a) {
    typedef unsigned long (WINAPI *FnGetTempPathAT)(unsigned long, char*);
    typedef void* (WINAPI *FnCreateFileAT)(const char*, unsigned long, unsigned long, void*,
                                           unsigned long, unsigned long, void*);
    typedef int (WINAPI *FnWriteFileT)(void*, const void*, unsigned long, unsigned long*, void*);
    typedef int (WINAPI *FnCloseHandleT)(void*);
    char path[300];
    unsigned long n, wrote = 0;
    int k;
    char* p;
    void* hFile;
    unsigned long long v = (unsigned long long)(ULONG_PTR)a;
    FnGetTempPathAT fnGTP = (FnGetTempPathAT)sc_resolve(HK_KERNEL32, HK_GETTEMPPATHA);
    FnCreateFileAT  fnCF  = (FnCreateFileAT)sc_resolve(HK_KERNEL32, HK_CREATEFILEA);
    FnWriteFileT    fnWF  = (FnWriteFileT)sc_resolve(HK_KERNEL32, HK_WRITEFILE);
    FnCloseHandleT  fnCH  = (FnCloseHandleT)sc_resolve(HK_KERNEL32, HK_CLOSEHANDLE);
    if (fnGTP == 0 || fnCF == 0 || fnWF == 0 || fnCH == 0) {
        return;
    }
    n = fnGTP(280, path);
    if (n == 0 || n > 270) {
        return;
    }
    p = path + n;
    p[0] = 's'; p[1] = 'c'; p[2] = '_'; p[3] = 't'; p[4] = 'r'; p[5] = 'a';
    p[6] = 'c'; p[7] = 'e'; p[8] = '.'; p[9] = 'l'; p[10] = 'o'; p[11] = 'g'; p[12] = 0;
    hFile = fnCF(path, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hFile == 0 || hFile == (void*)-1) {
        return;
    }
    fnWF(hFile, (const void*)&m, 1, &wrote, 0);
    for (k = 0; k < 8; k++) {
        unsigned char b = (unsigned char)(v >> (8 * k));
        fnWF(hFile, (const void*)&b, 1, &wrote, 0);
    }
    fnCH(hFile);
}
// 窗口转储：标记 + n 字节原始内存（一次 open/append/close）
static void sc_trace_buf(char m, const void* p, unsigned long nbytes) {
    typedef unsigned long (WINAPI *FnGetTempPathAT)(unsigned long, char*);
    typedef void* (WINAPI *FnCreateFileAT)(const char*, unsigned long, unsigned long, void*,
                                           unsigned long, unsigned long, void*);
    typedef int (WINAPI *FnWriteFileT)(void*, const void*, unsigned long, unsigned long*, void*);
    typedef int (WINAPI *FnCloseHandleT)(void*);
    char path[300];
    unsigned long n, wrote = 0;
    char* q;
    void* hFile;
    FnGetTempPathAT fnGTP = (FnGetTempPathAT)sc_resolve(HK_KERNEL32, HK_GETTEMPPATHA);
    FnCreateFileAT  fnCF  = (FnCreateFileAT)sc_resolve(HK_KERNEL32, HK_CREATEFILEA);
    FnWriteFileT    fnWF  = (FnWriteFileT)sc_resolve(HK_KERNEL32, HK_WRITEFILE);
    FnCloseHandleT  fnCH  = (FnCloseHandleT)sc_resolve(HK_KERNEL32, HK_CLOSEHANDLE);
    if (fnGTP == 0 || fnCF == 0 || fnWF == 0 || fnCH == 0) {
        return;
    }
    n = fnGTP(280, path);
    if (n == 0 || n > 270) {
        return;
    }
    q = path + n;
    q[0] = 's'; q[1] = 'c'; q[2] = '_'; q[3] = 't'; q[4] = 'r'; q[5] = 'a';
    q[6] = 'c'; q[7] = 'e'; q[8] = '.'; q[9] = 'l'; q[10] = 'o'; q[11] = 'g'; q[12] = 0;
    hFile = fnCF(path, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hFile == 0 || hFile == (void*)-1) {
        return;
    }
    fnWF(hFile, (const void*)&m, 1, &wrote, 0);
    if (p != 0 && nbytes != 0) {
        fnWF(hFile, p, nbytes, &wrote, 0);
    }
    fnCH(hFile);
}
// 向量异常处理器：任何异常（含 AV）把异常地址写轨迹后继续搜索（保持崩溃语义）
static LONG WINAPI sc_veh(EXCEPTION_POINTERS* ep) {
    sc_trace_addr('X', ep->ExceptionRecord->ExceptionAddress);
    return EXCEPTION_CONTINUE_SEARCH;
}
typedef void* (WINAPI *FnAddVectoredEH)(unsigned long, void*);
__declspec(allocate(".sc")) static const unsigned long HK_ADDVECTEDEXC = 0x159B3EA0UL; // hash_func("AddVectoredExceptionHandler")
#else
#define sc_trace_mark(m) ((void)0)
#define sc_trace_addr(m, a) ((void)0)
#define sc_trace_buf(m, p, n) ((void)0)
#endif

// =====================================================================
// 落地模式（drop-load）：带 TLS 的 DLL 写临时文件 + LoadLibraryW，
// 系统 loader 完整接管 TLS/CRT init/异常表（对比：手动映射对 /MT C++ DLL
// 的静态 TLS 无法自洽，详见 README 已知限制）。
// 全哈希解析、PIC、无 CRT、XP 级 API；FILE_SHARE_DELETE 是关键
// （缺它则 LoadLibrary 打开时 ERROR_SHARING_VIOLATION）。
// =====================================================================
typedef unsigned long (WINAPI *FnGetTempPathAT)(unsigned long, char*);
typedef void* (WINAPI *FnCreateFileAT)(const char*, unsigned long, unsigned long, void*,
                                       unsigned long, unsigned long, void*);
typedef int (WINAPI *FnWriteFileT)(void*, const void*, unsigned long, unsigned long*, void*);
typedef int (WINAPI *FnCloseHandleT)(void*);
typedef void* (WINAPI *FnLoadLibraryWT)(const wchar_t*);
typedef int (WINAPI *FnMultiByteToWideCharT)(unsigned int, unsigned long, const char*,
                                             int, wchar_t*, int);
typedef int (WINAPI *FnDeleteFileAT)(const char*);
typedef unsigned long (WINAPI *FnGetTickCountT)(void);

static void* sc_drop_load(const unsigned char* dll, unsigned long long len) {
    char pathA[300];
    wchar_t pathW[300];
    unsigned char hdr[8];
    unsigned long n, wrote = 0;
    unsigned long s;
    int i, wlen;
    void* hFile;
    void* hMod;
    FnGetTempPathAT       fnGTP = (FnGetTempPathAT)sc_resolve(HK_KERNEL32, HK_GETTEMPPATHA);
    FnCreateFileAT        fnCF  = (FnCreateFileAT)sc_resolve(HK_KERNEL32, HK_CREATEFILEA);
    FnWriteFileT          fnWF  = (FnWriteFileT)sc_resolve(HK_KERNEL32, HK_WRITEFILE);
    FnCloseHandleT        fnCH  = (FnCloseHandleT)sc_resolve(HK_KERNEL32, HK_CLOSEHANDLE);
    FnMultiByteToWideCharT fnMMWC = (FnMultiByteToWideCharT)sc_resolve(HK_KERNEL32, HK_MULTIBYTETOWIDECHAR);
    FnLoadLibraryWT       fnLLW = (FnLoadLibraryWT)sc_resolve(HK_KERNEL32, HK_LOADLIBRARYW);
    FnDeleteFileAT        fnDF  = (FnDeleteFileAT)sc_resolve(HK_KERNEL32, HK_DELETEFILEA);
    FnGetTickCountT       fnGTC = (FnGetTickCountT)sc_resolve(HK_KERNEL32, HK_GETTICKCOUNT);
    if (fnGTP == 0 || fnCF == 0 || fnWF == 0 || fnCH == 0 || fnMMWC == 0 ||
        fnLLW == 0 || fnDF == 0 || fnGTC == 0) {
        return 0;
    }
    if (dll == 0 || len == 0 || len > 0x7FFFFFFFUL) {
        return 0;
    }
    n = fnGTP(260, pathA);
    if (n == 0 || n > 240) {
        return 0;
    }
    // 随机 8 字符名（GetTickCount 播种 xorshift32，映射 a-z0-9），无 CRT 依赖
    s = fnGTC();
    if (s == 0) {
        s = 1;
    }
    for (i = 0; i < 8; i++) {
        unsigned long r;
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        r = s % 36;
        pathA[n + i] = (char)((r < 26) ? ('a' + r) : ('0' + (r - 26)));
    }
    pathA[n + 8] = '.';
    pathA[n + 9] = 'd';
    pathA[n + 10] = 'l';
    pathA[n + 11] = 'l';
    pathA[n + 12] = 0;
    // 写临时文件：FILE_SHARE_DELETE 必带，否则 LoadLibrary 打开即 SHARING_VIOLATION
    hFile = fnCF(pathA, 0x40000000UL /*GENERIC_WRITE*/, 7UL /*READ|WRITE|DELETE*/,
                 0, 2 /*CREATE_ALWAYS*/, 0x80 /*NORMAL*/, 0);
    if (hFile == 0 || hFile == (void*)-1) {
        return 0;
    }
    // 逐段写（len 拆 32 位步进，避免 64 位拆分依赖）
    {
        unsigned long long done = 0;
        while (done < len) {
            unsigned long chunk = (unsigned long)((len - done > 0x40000000ULL)
                                                  ? 0x40000000ULL : (len - done));
            if (fnWF(hFile, dll + done, chunk, &wrote, 0) == 0 || wrote != chunk) {
                fnCH(hFile);
                return 0;
            }
            done += chunk;
        }
    }
    fnCH(hFile);
    // ANSI → 宽字符（CP_ACP）
    wlen = fnMMWC(0, 0, pathA, -1, pathW, 300);
    if (wlen <= 0 || wlen > 299) {
        fnDF(pathA);
        return 0;
    }
    hMod = fnLLW(pathW);
    // 经典 self-delete：文件处于映射态，DeleteFile 标记 delete-pending，
    // 进程退出时真正消失；失败无害（保留文件，不影响已加载模块）
    fnDF(pathA);
    return hMod;
}

// 新线程 / 主线程通用的 per-thread TLS 展开：
//   新向量 = slot+1 项；旧向量内容按 min(VirtualQuery(old).RegionSize, slot*指针宽)
//   搬移；[slot] = 模板副本；最后一次性发布到 TEB。
// 【分配器必须是进程堆（HeapAlloc+HEAP_ZERO_MEMORY），禁 VirtualAlloc】：
//   ntdll 的 TLS 管理器（LdrpHandleTlsData，任何后续真实 LoadLibrary 带 TLS 目录
//   的 DLL 都会触发）会按堆头遍历/释放 TlsVector 条目——堆分配的条目带合法堆头
//   可被安全接管，VirtualAlloc 页首 [blk-8] 读堆头直接 AV（实测崩溃点
//   ntdll+0xA561E `mov r8,[r8-8]`）。
static void sc_tls_thread_setup(SC_TLS_META* m) {
    void** oldArr;
    void** newArr;
    void* blk;
    sc_size_t ptrsz, need, copyBytes;
    FnHeapAllocT pHA;
    FnVirtualQuery  pVQ;
    MEMORY_BASIC_INFORMATION mbi;

    if (m == 0 || m->slot == 0xFFFFFFFFUL) {
        return;
    }
    pHA = (FnHeapAllocT)m->fnHeapAlloc;
    pVQ = (FnVirtualQuery)m->fnVirtualQuery;
    if (pHA == 0 || m->heapHandle == 0) {
        return;
    }
#if defined(_WIN64)
    ptrsz = 8;
#else
    ptrsz = 4;
#endif
    oldArr = sc_tls_array();
    sc_trace_mark('a');
    need = ((sc_size_t)m->slot + 1) * ptrsz;
    newArr = (void**)pHA(m->heapHandle, 0x08UL /*HEAP_ZERO_MEMORY*/, need);
    sc_trace_mark('b');
    if (newArr == 0) {
        return;
    }
    if (oldArr != 0) {
        copyBytes = need - ptrsz;   // slot * ptrsz
        if (pVQ != 0 && pVQ((LPCVOID)oldArr, &mbi, sizeof(mbi)) == sizeof(mbi)
            && (sc_size_t)mbi.RegionSize < copyBytes) {
            copyBytes = (sc_size_t)mbi.RegionSize;
        }
        sc_copy_bytes((unsigned char*)newArr, (const unsigned char*)oldArr, copyBytes);
    }
    sc_trace_mark('c');
    blk = pHA(m->heapHandle, 0x08UL /*HEAP_ZERO_MEMORY*/,
              m->tlsBlockSize ? (sc_size_t)m->tlsBlockSize : (sc_size_t)16);
    sc_trace_mark('d');
    if (blk != 0) {
        if (m->tlsBlockSize) {
            sc_copy_bytes((unsigned char*)blk, m->tlsTemplate, m->tlsBlockSize);
        }
        ((void**)newArr)[m->slot] = blk;
    }
    sc_trace_mark('e');
    sc_trace_addr('W', (const void*)(ULONG_PTR)m->slot);
    sc_tls_set_array(newArr);
    sc_trace_mark('f');
}

// 新线程主体：先补本线程 TLS，再调 DLL 真正的线程入口；返回值经内核
// RtlExitUserThread 变成线程退出码（无需显式 ExitThread）。
static unsigned long __stdcall sc_thread_body(void* ctxv) {
    SC_THREAD_CTX* ctx = (SC_THREAD_CTX*)ctxv;
    sc_tls_thread_setup(ctx->meta);
    return ((FnThreadProcT)ctx->origStart)(ctx->origParam);
}

// 冒充 CreateThread（IAT thunk 把 meta 作为插入的第一参传入，其余参数原样透传）。
// x86 stdcall 7 参 ret 0x1C 恰好清掉调用者 6 参 + thunk 插入的 meta（栈自平衡）。
static void* __stdcall sc_ft_create(SC_TLS_META* meta, void* sa, sc_size_t stack,
                                    void* start, void* param, unsigned long flags,
                                    unsigned long* tid) {
    FnCreateThreadT ct;
    FnHeapAllocT pHA;
    SC_THREAD_CTX* ctx;
    if (meta == 0 || meta->realCreateThread == 0) {
        return 0;
    }
    ct = (FnCreateThreadT)meta->realCreateThread;
    pHA = (FnHeapAllocT)meta->fnHeapAlloc;
    if (pHA == 0) {
        return 0;
    }
    ctx = (SC_THREAD_CTX*)pHA(meta->heapHandle, 0x08UL /*HEAP_ZERO_MEMORY*/,
                              (sc_size_t)sizeof(SC_THREAD_CTX));
    if (ctx == 0) {
        return 0;
    }
    ctx->meta = meta;
    ctx->origStart = start;
    ctx->origParam = param;
    return ct(sa, stack, sc_thread_body, ctx, flags, tid);
}

// IAT 名字比对： CreateThread\0（逐字符立即数比较，零字符串/数据对象进 .sc）
static int sc_name_is_create_thread(const unsigned char* p) {
    return p != 0
        && p[0] == 'C' && p[1] == 'r' && p[2] == 'e' && p[3] == 'a' && p[4] == 't'
        && p[5] == 'e' && p[6] == 'T' && p[7] == 'h' && p[8] == 'r' && p[9] == 'e'
        && p[10] == 'a' && p[11] == 'd' && p[12] == 0;
}

// 运行期生成 IAT thunk：给 CreateThread 插入 meta 第一参后尾跳 sc_ft_create。
// 立即数全是运行期值（meta / wrapper 运行期地址），无 PIC 问题；
// x64 用 mov reg,imm64 绝对跳（两块 VirtualAlloc 可能相距超 2GB，禁 rel32）。
//   x86 (14B): 58              pop eax          ; 返回地址
//              68 <meta32>     push imm32 meta  ; 插入第一参
//              50              push eax         ; 压回返回地址
//              B8 <f32>        mov eax, f32     ; wrapper 运行期地址
//              FF E0           jmp eax
//   x64 (54B): 48 83 EC 10     sub rsp,10h      ; 移位空间 + 保持 rsp≡8 (mod 16)
//              4C 89 C8        mov rax,r9       ; param
//              48 89 44 24 28  mov [rsp+28h],rax
//              48 8B 44 24 38  mov rax,[rsp+38h]; flags（原第 5 参）
//              48 89 44 24 30  mov [rsp+30h],rax
//              48 8B 44 24 40  mov rax,[rsp+40h]; tid（原第 6 参）
//              48 89 44 24 38  mov [rsp+38h],rax
//              48 B9 <m64>     mov rcx,imm64    ; 第一参 = meta
//              48 B8 <f64>     mov rax,imm64
//              FF E0           jmp rax
static unsigned char* sc_build_create_thunk(FnVirtualAllocT pVA, SC_TLS_META* meta) {
    unsigned char* t;
#if defined(_WIN64)
    unsigned long long fRt = (unsigned long long)&sc_ft_create;
    unsigned long long mRt = (unsigned long long)meta;
    t = (unsigned char*)pVA(0, (sc_size_t)64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (t == 0) {
        return 0;
    }
    {
        unsigned char* w = t;
        int k;
        unsigned long long v;
        *w++ = 0x48; *w++ = 0x83; *w++ = 0xEC; *w++ = 0x10;
        *w++ = 0x4C; *w++ = 0x89; *w++ = 0xC8;
        *w++ = 0x48; *w++ = 0x89; *w++ = 0x44; *w++ = 0x24; *w++ = 0x28;
        *w++ = 0x48; *w++ = 0x8B; *w++ = 0x44; *w++ = 0x24; *w++ = 0x38;
        *w++ = 0x48; *w++ = 0x89; *w++ = 0x44; *w++ = 0x24; *w++ = 0x30;
        *w++ = 0x48; *w++ = 0x8B; *w++ = 0x44; *w++ = 0x24; *w++ = 0x40;
        *w++ = 0x48; *w++ = 0x89; *w++ = 0x44; *w++ = 0x24; *w++ = 0x38;
        *w++ = 0x48; *w++ = 0xB9;
        v = mRt;
        for (k = 0; k < 8; k++) { *w++ = (unsigned char)(v >> (8 * k)); }
        *w++ = 0x48; *w++ = 0xB8;
        v = fRt;
        for (k = 0; k < 8; k++) { *w++ = (unsigned char)(v >> (8 * k)); }
        *w++ = 0xFF; *w++ = 0xE0;
    }
    return t;
#else
    unsigned long fRt;
    unsigned long mRt = (unsigned long)meta;
    t = (unsigned char*)pVA(0, (sc_size_t)32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (t == 0) {
        return 0;
    }
    fRt = sc_pic_bias() + (unsigned long)(void*)&sc_ft_create;
    {
        unsigned char* w = t;
        int k;
        unsigned long v;
        *w++ = 0x58;
        *w++ = 0x68;
        v = mRt;
        for (k = 0; k < 4; k++) { *w++ = (unsigned char)(v >> (8 * k)); }
        *w++ = 0x50;
        *w++ = 0xB8;
        v = fRt;
        for (k = 0; k < 4; k++) { *w++ = (unsigned char)(v >> (8 * k)); }
        *w++ = 0xFF; *w++ = 0xE0;
    }
    return t;
#endif
}

// 手动映射 + 执行 DllMain。返回 0 成功，非 0 失败码：
//   1 = 入参/PE 头非法（null / dllSize 越界 / 非 MZ / e_lfanew 越界 / 非 PE 签名 /
//       NT 头越界 M1-a / SizeOfHeaders > SizeOfImage M1-b）
//   2 = VirtualAlloc 失败
//   3 = 导入解析失败（LoadLibraryA / GetProcAddress 返回 0）
// VirtualProtect 失败不中断。
static unsigned long sc_map_and_run(unsigned char* dll, unsigned long long dllSize,
                                    void* fnVirtualAlloc, void* fnVirtualProtect,
                                    void* fnLoadLibraryA, void* fnGetProcAddress,
                                    void* fnVirtualQuery, void* fnTlsAlloc,
                                    void* fnHeapAlloc, void* heapHandle) {
    FnVirtualAllocT     pVA  = (FnVirtualAllocT)fnVirtualAlloc;
    FnVirtualProtectT   pVP  = (FnVirtualProtectT)fnVirtualProtect;
    FnLoadLibraryAT     pLLA = (FnLoadLibraryAT)fnLoadLibraryA;
    FnGetProcAddressT   pGPA = (FnGetProcAddressT)fnGetProcAddress;

    IMAGE_NT_HEADERS* nt;
    IMAGE_SECTION_HEADER* sec;
    unsigned long e_lfanew, nSec, i;
    unsigned long long hdrCopy;
    unsigned char* base;
    ULONG_PTR delta;
    // TLS 支持跨步状态：写类操作在按节保护前完成（页面需 RW），
    // callbacks 调用在保护后、入口前（代码页需 X）。
    SC_TLS_META* tlsMeta = 0;
    void* tlsCallbacks = 0;

    // ---- 第 1 步：入参校验（映射入口再验一次 dll/dllSize） ----
    if (dll == 0) {
        return 1;
    }
    if (dllSize < 0x40ULL || dllSize > 0x10000000ULL) {
        return 1;
    }
    if (dll[0] != 'M' || dll[1] != 'Z') {
        return 1;
    }
    e_lfanew = *(unsigned long*)(dll + 0x3C);
    if (e_lfanew < 0x40UL || (unsigned long long)e_lfanew >= dllSize - 0x18ULL) {
        return 1;
    }
    // 【边界校验 M1-a】NT 头整体（含可选头 SizeOfImage/SizeOfHeaders/数据目录）
    // 必须完整落在 dllSize 内，后续对 nt-> 的所有解引用才有边界保证
    if ((unsigned long long)e_lfanew + sizeof(IMAGE_NT_HEADERS) > dllSize) {
        return 1;
    }
    nt = (IMAGE_NT_HEADERS*)(dll + e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 1;
    }
    // 【边界校验 M1-b】SizeOfHeaders 不得大于 SizeOfImage：头复制步（第 4 步）
    // 以 SizeOfHeaders 为长度向 base 写入，该不变量被破坏时头部越写越界
    if (nt->OptionalHeader.SizeOfHeaders > nt->OptionalHeader.SizeOfImage) {
        return 1;
    }

    // ---- 第 2 步：解析 NT/可选头关键字段 ----
    nSec = nt->FileHeader.NumberOfSections;
    sec  = IMAGE_FIRST_SECTION(nt);

    // ---- 第 3 步：分配 sizeOfImage 的 RW 内存（映射的唯一写入目标） ----
    base = (unsigned char*)pVA(0, (sc_size_t)nt->OptionalHeader.SizeOfImage,
                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (base == 0) {
        return 2;
    }
#if SC_TRACE
    sc_trace_addr('M', base);   // 基址记录在分配完成瞬间（外部取证窗口最大化）
#endif

    // ---- 第 4 步：复制头（min(SizeOfHeaders, dllSize)） ----
    hdrCopy = (unsigned long long)nt->OptionalHeader.SizeOfHeaders;
    if (hdrCopy > dllSize) {
        hdrCopy = dllSize;
    }
    sc_copy_bytes(base, dll, hdrCopy);

    // ---- 第 5 步：复制节（含越界防护：双向越界任一触发即整节跳过） ----
    for (i = 0; i < nSec; i++) {
        unsigned long long raw = sec[i].SizeOfRawData;
        unsigned long long vaEnd  = (unsigned long long)sec[i].VirtualAddress   + raw;
        unsigned long long fileEnd = (unsigned long long)sec[i].PointerToRawData + raw;
        if (raw == 0) {
            continue;   // 零原始数据节（.bss 类）无可复制
        }
        if (vaEnd > (unsigned long long)nt->OptionalHeader.SizeOfImage) {
            continue;   // 目标侧越界防护
        }
        if (fileEnd > dllSize) {
            continue;   // 源侧越界防护
        }
        sc_copy_bytes(base + sec[i].VirtualAddress, dll + sec[i].PointerToRawData, raw);
    }

    // ---- 第 6 步：基址重定位（DIR64 / HIGHLOW / ABSOLUTE 跳过，其余类型跳过） ----
    delta = (ULONG_PTR)base - (ULONG_PTR)nt->OptionalHeader.ImageBase;
    {
        IMAGE_DATA_DIRECTORY* relDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (relDir->VirtualAddress != 0 && relDir->Size >= sizeof(IMAGE_BASE_RELOCATION)) {
            IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)(base + relDir->VirtualAddress);
            unsigned char* relEnd = (unsigned char*)block + relDir->Size;
            while ((unsigned char*)block + sizeof(IMAGE_BASE_RELOCATION) <= relEnd
                   && block->SizeOfBlock != 0) {
                // 【终审 M2】块下限防护：SizeOfBlock 不足块头大小即结构畸形，
                // 不设防时 SizeOfBlock-sizeof 的无符号下溢会把 cnt 算成巨值
                if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
                    break;
                }
                unsigned long cnt = (unsigned long)((block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2);
                unsigned short* ent = (unsigned short*)((unsigned char*)block + sizeof(IMAGE_BASE_RELOCATION));
                unsigned char* page = base + block->VirtualAddress;
                unsigned long j;
                if ((unsigned char*)block + block->SizeOfBlock > relEnd) {
                    break;   // 块越出目录：防护性终止
                }
                for (j = 0; j < cnt; j++) {
                    unsigned short w = ent[j];
                    unsigned long type = (unsigned long)(w >> 12);
                    unsigned long off  = (unsigned long)(w & 0xFFF);
                    unsigned char* tgt = page + off;
                    // 【条目级越界防护】tgt_off = block->VirtualAddress + off，
                    // DIR64 要写 8 字节、HIGHLOW 要写 4 字节，目标必须完整落在
                    // sizeOfImage 内；不满足跳过该条目（不中断整块/整个重定位）。
                    unsigned long long tgtOff =
                        (unsigned long long)block->VirtualAddress + (unsigned long long)off;
                    if (type == IMAGE_REL_BASED_ABSOLUTE) {
                        continue;   // 填充对齐项
                    }
                    if (type == IMAGE_REL_BASED_DIR64) {
                        if (tgtOff + 8ULL > (unsigned long long)nt->OptionalHeader.SizeOfImage) {
                            continue;   // 越界条目跳过
                        }
                        *(unsigned long long*)tgt += (unsigned long long)delta;
                    } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                        if (tgtOff + 4ULL > (unsigned long long)nt->OptionalHeader.SizeOfImage) {
                            continue;   // 越界条目跳过
                        }
                        *(unsigned long*)tgt += (unsigned long)delta;
                    }
                    // 其他类型：本管线 DLL 只会有 0/3/10，跳过
                }
                block = (IMAGE_BASE_RELOCATION*)((unsigned char*)block + block->SizeOfBlock);
            }
        }
    }

    // ---- 第 7 步：导入表回填（LoadLibraryA + GetProcAddress，thunk 数组在 base 内） ----
    {
        IMAGE_DATA_DIRECTORY* impDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (impDir->VirtualAddress != 0 && impDir->Size != 0) {
            IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(base + impDir->VirtualAddress);
            IMAGE_IMPORT_DESCRIPTOR* descEnd =
                (IMAGE_IMPORT_DESCRIPTOR*)((unsigned char*)desc + impDir->Size);
            for (; desc < descEnd && desc->Name != 0; desc++) {
                void* hMod = pLLA((const char*)(base + desc->Name));
                IMAGE_THUNK_DATA* thunk;
                if (hMod == 0) {
                    return 3;
                }
                thunk = (IMAGE_THUNK_DATA*)(base + desc->FirstThunk);
                while (thunk->u1.AddressOfData != 0) {
                    ULONG_PTR t = (ULONG_PTR)thunk->u1.AddressOfData;
                    void* fn;
                    if (IMAGE_SNAP_BY_ORDINAL(t)) {
                        fn = pGPA(hMod, (const char*)IMAGE_ORDINAL(t));
                    } else {
                        IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + t);
                        fn = pGPA(hMod, (const char*)ibn->Name);
                    }
                    if (fn == 0) {
                        return 3;
                    }
                    thunk->u1.Function = (ULONG_PTR)fn;
                    thunk++;
                }
            }
        }
    }

    // ---- 第 7.5 步：TLS 支持（写类部分：index 回写 / 槽位 / 向量 / IAT 包裹） ----
    // 页面此时仍全 RW；按节保护（第 8 步）之后才能执行 callbacks（第 8.5 步）。
    {
        IMAGE_DATA_DIRECTORY* tlsDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        unsigned char* imgEnd = base + nt->OptionalHeader.SizeOfImage;
        if (tlsDir->VirtualAddress != 0 && tlsDir->Size >= sizeof(IMAGE_TLS_DIRECTORY)
            && fnTlsAlloc != 0 && fnVirtualQuery != 0 && fnHeapAlloc != 0 && heapHandle != 0) {
            sc_trace_mark('G');
            IMAGE_TLS_DIRECTORY* tls = (IMAGE_TLS_DIRECTORY*)(base + tlsDir->VirtualAddress);
            unsigned char* tStart = (unsigned char*)(ULONG_PTR)tls->StartAddressOfRawData;
            unsigned char* tEnd   = (unsigned char*)(ULONG_PTR)tls->EndAddressOfRawData;
            unsigned char* tIndex = (unsigned char*)(ULONG_PTR)tls->AddressOfIndex;
            unsigned char* tCbs   = (unsigned char*)(ULONG_PTR)tls->AddressOfCallBacks;
            // 重定位后这些字段是运行期 VA，必须全部落在映射映像内才可信；
            // 越界视为畸形 PE，跳过 TLS（容错：与无 TLS 目录同路径）。
            if (tStart >= base && tEnd > tStart && tEnd <= imgEnd
                && tIndex >= base && tIndex + sizeof(unsigned long) <= imgEnd
                && tCbs   >= base && tCbs   <= imgEnd) {
                FnTlsAllocT pTA = (FnTlsAllocT)fnTlsAlloc;
                unsigned long slot = pTA();
                if (slot != 0xFFFFFFFFUL) {
                    sc_trace_mark('S');
                    tlsMeta = (SC_TLS_META*)pVA(0, (sc_size_t)sizeof(SC_TLS_META),
                                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (tlsMeta != 0) {
                        tlsMeta->realCreateThread = 0;   // IAT 扫描后回填
                        tlsMeta->fnHeapAlloc = fnHeapAlloc;
                        tlsMeta->heapHandle = heapHandle;
                        tlsMeta->fnVirtualAlloc = fnVirtualAlloc;
                        tlsMeta->fnVirtualQuery = fnVirtualQuery;
                        tlsMeta->tlsTemplate = tStart;
                        tlsMeta->tlsBlockSize = (sc_size_t)(tEnd - tStart)
                                              + (sc_size_t)tls->SizeOfZeroFill;
                        tlsMeta->slot = slot;
                        // __tls_index 回写（此页仍 RW，必须在第 8 步前完成）
                        *(unsigned long*)tIndex = slot;
                        sc_trace_mark('I');
                        // 主线程（stub 所在线程）先展开；DLL 起的新线程走 IAT 包裹
                        sc_tls_thread_setup(tlsMeta);
                        sc_trace_mark('V');
                        // 记录 callbacks 数组（第 8.5 步执行；此时页面尚不可执行）
                        tlsCallbacks = (void*)tCbs;
                        // IAT 扫描 CreateThread → 运行期 thunk 包裹（新线程 TLS）
                        if (fnVirtualAlloc != 0) {
                            IMAGE_DATA_DIRECTORY* impDir2 =
                                &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
                            if (impDir2->VirtualAddress != 0 && impDir2->Size != 0) {
                                IMAGE_IMPORT_DESCRIPTOR* d2 =
                                    (IMAGE_IMPORT_DESCRIPTOR*)(base + impDir2->VirtualAddress);
                                IMAGE_IMPORT_DESCRIPTOR* d2End =
                                    (IMAGE_IMPORT_DESCRIPTOR*)((unsigned char*)d2 + impDir2->Size);
                                for (; d2 < d2End && d2->Name != 0; d2++) {
                                    IMAGE_THUNK_DATA* iN = (IMAGE_THUNK_DATA*)(base +
                                        (d2->OriginalFirstThunk ? d2->OriginalFirstThunk
                                                                : d2->FirstThunk));
                                    IMAGE_THUNK_DATA* iA = (IMAGE_THUNK_DATA*)(base + d2->FirstThunk);
                                    int done = 0;
                                    for (; iN->u1.AddressOfData != 0; iN++, iA++) {
                                        ULONG_PTR t = (ULONG_PTR)iN->u1.AddressOfData;
                                        if (!IMAGE_SNAP_BY_ORDINAL(t)) {
                                            IMAGE_IMPORT_BY_NAME* ibn =
                                                (IMAGE_IMPORT_BY_NAME*)(base + t);
                                            if (sc_name_is_create_thread(ibn->Name)) {
                                                tlsMeta->realCreateThread =
                                                    (void*)(ULONG_PTR)iA->u1.Function;
                                                iA->u1.Function =
                                                    (ULONG_PTR)sc_build_create_thunk(pVA, tlsMeta);
                                                done = 1;
                                                break;
                                            }
                                        }
                                    }
                                    if (done) {
                                        break;
                                    }
                                }
                            }
                        }
                        sc_trace_mark('F');
                    }
                }
            }
        }
    }

    // ---- 第 8 步：按节属性 VirtualProtect（头部页只读；失败不中断） ----
    {
        unsigned long old;
        pVP(base, (sc_size_t)nt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &old);
        for (i = 0; i < nSec; i++) {
            sc_size_t rsz = (sc_size_t)sec[i].Misc.VirtualSize;
            unsigned long ch = sec[i].Characteristics;
            unsigned long prot;
            if (rsz == 0) {
                continue;   // 零大小节跳过
            }
            if (ch & IMAGE_SCN_MEM_EXECUTE) {
                prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
            } else {
                prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_READWRITE : PAGE_READONLY;
            }
            pVP(base + sec[i].VirtualAddress, rsz, prot, &old);
        }
    }
    sc_trace_mark('P');

    // ---- 第 8.5 步：TLS callbacks（代码页已可执行；先于入口，与真实加载器一致） ----
#if SC_TRACE
    if (tlsCallbacks != 0) {
        sc_trace_buf('1', tlsCallbacks, 64);   // 窗口：callbacks 数组前 64B
    }
#endif
    if (tlsCallbacks != 0) {
        void** cb = (void**)tlsCallbacks;
        unsigned long guard = 0;
        while (*cb != 0 && guard < 32) {   // 上限防畸形表死循环
            ((FnTlsCbT)(void*)*cb)(base, DLL_PROCESS_ATTACH, 0);
            cb++;
            guard++;
        }
    }
    sc_trace_mark('C');

    // ---- 第 9 步：调用 PE 入口（_DllMainCRTStartup → CRT 初始化 → DllMain） ----
    if (nt->OptionalHeader.AddressOfEntryPoint != 0) {
        FnDllEntry ep = (FnDllEntry)(base + nt->OptionalHeader.AddressOfEntryPoint);
#if SC_TRACE
        sc_trace_addr('M', base);   // 记录映射基址，供崩溃 RVA 计算
        // 窗口：.CRT$XC* 表（__xc_a 起 400B，RVA 0x119880 来自 .map，调试用）
        sc_trace_buf('2', base + 0x119880UL, 400);
#endif
        sc_trace_mark('E');
        ep(base, DLL_PROCESS_ATTACH, 0);
        sc_trace_mark('D');
    }

    // ---- 第 10 步：成功返回 ----
    return 0;
}

// 非 static 驱动（sc_entry 经它进映射器；sc_map_and_run 本体保持 static）：
// blob 定位 + 模式分派 + API 解析 + 映射/落地执行，全部收口在 .sc 段内。
// outSleep 出参带回已解析的 kernel32!Sleep（HK_SLEEP 的 static const 哈希
// 不出 TU，指针只能经参数交接给 sc_stub.c 的 sc_entry 挂起）；仅成功路径写，
// 失败路径不动出参（调用方预清 0，保持「失败即返回」语义）。
unsigned long sc_load_blob(void* self, void** outSleep) {
    unsigned char* dll;
    unsigned long long dllSize = 0;
    unsigned char mode = 0;
    void* va, *vp, *la, *gpa, *vq, *ta, *ha, *hh;
    void* fnSleep;
    typedef void* (WINAPI *FnGetProcessHeapT)(void);

    dll = sc_find_blob(self, &dllSize, &mode);
    sc_trace_mark('B');
    if (dll == 0) {
        return 0xE1UL;   // blob 未定位（与映射失败码区分）
    }
    // Sleep 解析（两种模式共用，故放模式分派前——drop-load 路径不走下方
    // 手动映射的 VirtualAlloc 解析批）。解析失败时 *outSleep 带回 0，sc_entry
    // 不挂起直接返回（kernel32!Sleep 与同批 API 同源，实测不可达）。
    fnSleep = sc_resolve(HK_KERNEL32, HK_SLEEP);
    // 模式分派：mode=1（带 TLS 的 DLL）走落地加载——系统 loader 接管 TLS，
    // 返回值为 HMODULE 低 32 位（仅诊断用途；sc_entry 挂起后本线程不再返回）；
    // mode=0 走手动映射。失败码沿用既有约定，落地失败新增 0xE4。
    if (mode == 1) {
        sc_trace_mark('L');
        {
            void* hMod = sc_drop_load(dll, dllSize);
            if (hMod == 0) {
                return 0xE4UL;   // 落地加载失败（写入/LoadLibrary 任一步）
            }
            if (outSleep != 0) {
                *outSleep = fnSleep;   // 成功：sc_entry 随即 Sleep(0xFFFFFFFF) 自挂起
            }
            return 0;   // 成功：DLL 已由系统 loader 加载并常驻
        }
    }
    va  = sc_resolve(HK_KERNEL32, HK_VIRTUALALLOC);
    vp  = sc_resolve(HK_KERNEL32, HK_VIRTUALPROTECT);
    la  = sc_resolve(HK_KERNEL32, HK_LOADLIBRARYA);
    gpa = sc_resolve(HK_KERNEL32, HK_GETPROCADDRESS);
    // TLS 支持所需的 API 解析失败不致命（TLS 步骤自动跳过）
    vq  = sc_resolve(HK_KERNEL32, HK_VIRTUALQUERY);
    ta  = sc_resolve(HK_KERNEL32, HK_TLSALLOC);
    if (va == 0 || vp == 0 || la == 0 || gpa == 0) {
        return 0xE2UL;   // API 解析失败
    }
    sc_trace_mark('R');
    {
        FnGetProcessHeapT gph = (FnGetProcessHeapT)sc_resolve(HK_KERNEL32, HK_GETPROCESSHEAP);
        ha = (gph != 0) ? gph() : 0;
    }
    {
        // 手动映射成功才算成功——rc==0 时才带回挂起指针，失败照旧返回错误码
        unsigned long rc = sc_map_and_run(dll, dllSize, va, vp, la, gpa, vq, ta, ha, hh);
        if (rc == 0 && outSleep != 0) {
            *outSleep = fnSleep;   // 成功：sc_entry 随即 Sleep(0xFFFFFFFF) 自挂起
        }
        return rc;
    }
}
