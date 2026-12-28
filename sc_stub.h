// sc_stub.h — 位置无关 stub 对外契约
#pragma once
// magic 头（生成器拼接 + stub 扫描共用）
// [8B "NGLSCDY\0"][4B arch][8B dllSize][DLL bytes]
void sc_entry(void);   // .sc 段第 0 字节入口
