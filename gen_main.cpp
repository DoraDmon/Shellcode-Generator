// gen_main.cpp — ShellCodeFrame 生成器（正常 PE，可用 CRT）
// 用法: ShellCodeFrame.exe <dll路径> [输出路径=shellcode.bin] [--force-manual]
// 退出码: 0=成功  1=用法/格式错  2=架构不匹配  3=--force-manual 且带 TLS（用默认模式）
// 模式自动分派：无 TLS → manual-mapping（真零落地）；带 TLS → drop-load
//（临时文件+LoadLibrary，系统 loader 接管 TLS）。模式写入头 21 字节（0x14 处 1B）。
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <vector>
static std::vector<unsigned char> ReadAll(const char* path) {
    std::vector<unsigned char> v; FILE* f = fopen(path, "rb");
    if (!f) return v; fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    v.resize(n); if(n>0) fread(v.data(), 1, n, f); fclose(f); return v;
}
int main(int argc, char* argv[]) {
    if (argc < 2) { printf("usage: %s <dll> [out=shellcode.bin]\n", argv[0]); return 1; }
    const char* out = argc >= 3 ? argv[2] : "shellcode.bin";

    // 1. dump 自身 .sc 段
    HMODULE self = GetModuleHandleA(nullptr);
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)self;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)self + dos->e_lfanew);
    PIMAGE_SECTION_HEADER sc = nullptr;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(nt) + i;
        if (memcmp(s->Name, ".sc", 3) == 0) { sc = s; break; }
    }
    if (!sc) { printf(".sc section not found\n"); return 1; }
    std::vector<unsigned char> stub(sc->Misc.VirtualSize);
    if (stub.empty()) { printf(".sc section empty\n"); return 1; }
    memcpy(stub.data(), (BYTE*)self + sc->VirtualAddress, sc->Misc.VirtualSize);

    // 2. 读 DLL + 架构校验
    std::vector<unsigned char> dll = ReadAll(argv[1]);
    if (dll.size() < 0x40 || dll[0] != 'M' || dll[1] != 'Z') { printf("not a PE\n"); return 1; }
    // 【终审 M1】e_lfanew 边界校验：畸形文件把 NT 头指到文件外时，
    // 后续 dllNt-> 解引用读越界（生成器自身被恶意 DLL 崩溃/信息泄露面）
    long e_lfanew = *(long*)(dll.data() + 0x3C);
    if (e_lfanew < 0x40 || (unsigned long long)e_lfanew + sizeof(IMAGE_NT_HEADERS) > dll.size()) {
        printf("bad PE layout\n"); return 1;
    }
    PIMAGE_NT_HEADERS dllNt = (PIMAGE_NT_HEADERS)(dll.data() + e_lfanew);
    WORD want = dllNt->FileHeader.Machine;
#if defined(_WIN64)
    WORD selfArch = 0x8664;
#else
    WORD selfArch = 0x014C;
#endif
    if (want != selfArch) { printf("arch mismatch: dll=%04X self=%04X\n", want, selfArch); return 2; }

    // 2.5 TLS 检测 → 模式自动分派：带 TLS 的 /MT C++
    // DLL 无法手动映射（ntdll TLS 管理器记账与自建向量独立，详见 README 已知限制；
    // 业界 sRDI/MemoryModule 同限）——自动走落地加载（临时文件+LoadLibrary，系统
    // loader 完整接管 TLS/CRT init/异常表）。--force-manual 保留强制手动（带 TLS
    // 时报错 exit 3）；--allow-tls 已被 drop-load 取代并移除。
    int mode = 0;
    int forceManual = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--force-manual") == 0) forceManual = 1;
    }
    {
        IMAGE_DATA_DIRECTORY* tlsDir = &dllNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        if (tlsDir->VirtualAddress != 0 && tlsDir->Size != 0) {
            if (forceManual) {
                printf("TLS directory present (rva=%08X size=%X): --force-manual with a "
                       "TLS-bearing DLL is unsupported\n  (/MT C++ DLL needs CRT static TLS; "
                       "same limitation as sRDI/MemoryModule).\n  Use the default drop-load "
                       "mode instead.\n",
                       tlsDir->VirtualAddress, tlsDir->Size);
                return 3;
            }
            mode = 1;
            printf("mode=drop-load (temp+LoadLibrary, ms-level exposure)\n");
        } else {
            printf("mode=manual-mapping (zero-drop)\n");
        }
    }

    // 3. 写 [stub][21B 头: magic+arch+size+mode][dll]
    FILE* o = fopen(out, "wb"); if (!o) { printf("write failed\n"); return 1; }
    fwrite(stub.data(), 1, stub.size(), o);
    char magic[8] = { 'N','G','L','S','C','D','Y',0 };
    fwrite(magic, 1, 8, o);
    DWORD arch = selfArch; fwrite(&arch, 1, 4, o);
    unsigned long long dsz = dll.size(); fwrite(&dsz, 1, 8, o);
    unsigned char modeByte = (unsigned char)mode; fwrite(&modeByte, 1, 1, o);
    fwrite(dll.data(), 1, dll.size(), o);
    fclose(o);
    printf("stub=%zu dll=%zu total=%zu arch=%04X mode=%u -> %s\n",
           stub.size(), dll.size(), stub.size() + 21 + dll.size(), selfArch, mode, out);
    return 0;
}
