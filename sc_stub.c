// sc_stub.c — 位置无关 stub 入口（本 TU 只含 sc_entry 一个函数）
// 硬约束：无 CRT / 无异常 / 不写自身内存 / x86 全局寻址零容忍。
// 布局契约：stub 第 0 字节 = sc_entry。
// 为什么单独一个 TU：链接器按 obj 命令行顺序拼接同名段；单 TU 内数据段贡献会被
// 编译器排到函数之前（实测 x86/x64 均如此），入口无法稳定落在 .sc 第 0 字节。
// 本文件排在 vcxproj ClCompile 首位 → 其 .sc 贡献（仅 sc_entry）是全段第 0 字节。
// 实现与数据全部在 sc_impl.c。
#include <windows.h>
#include "sc_stub.h"

// sc_impl.c 提供的内部管线（不进 sc_stub.h 对外契约）
extern void* sc_self(void);
extern unsigned long sc_load_blob(void* self, void** outSleep);   // 出参带回已解析 Sleep

#pragma section(".sc", read, execute)
#pragma code_seg(".sc")

void sc_entry(void) {
    // blob 定位 + VirtualAlloc/VirtualProtect/LoadLibraryA/GetProcAddress
    // 解析 + 手动映射（节复制/重定位/IAT 回填/按节保护/调 DllMain）全部在
    // sc_impl.c 的 sc_load_blob（内含 static sc_map_and_run）完成。
    // 不依赖 user32：stub 只解析 kernel32 导出。
    // 成功路径（返回 0）不 return——调 sc_load_blob 解析带回的
    // kernel32!Sleep(0xFFFFFFFF) 无限挂起 stub 线程，兼容「执行完就退出进程」的
    // 第三方加载器（CreateThread → WaitForSingleObject → 线程结束即 os.Exit(0)，
    // 实测 14ms 杀死 LoadLibrary 刚创建的 DLL 内部线程）；失败路径保持 return。
    // Sleep 指针在 sc_load_blob 的 API 解析区解析（HK_SLEEP，static const 哈希
    // 不出 TU，经 outSleep 出参交接）。Sleep 的 0xFFFFFFFF 为常量立即数，
    // 无字符串/无数据对象/不写自身内存，PIC 约束不变。
    void* fnSleep = 0;
    if (sc_load_blob(sc_self(), &fnSleep) == 0 && fnSleep != 0) {
        ((void(WINAPI*)(unsigned long))fnSleep)(0xFFFFFFFFUL);   // 无限挂起，永不返回
    }
}
