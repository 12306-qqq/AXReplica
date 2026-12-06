//
//  KRW.c
//  内核读写层实现（对接 ClearSword）
//

#include "KRW.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

// 来自 clearsword_bridge.c
extern int  CSBridgeInit(void);
extern int  CSBridgeRead(uint64_t kaddr, void *buf, size_t len);
extern int  CSBridgeWrite(uint64_t kaddr, const void *buf, size_t len);
extern void CSBridgeDeinit(void);
extern int  CSBridgeIsReady(void);

// ── 全局状态 ──
static KRWOffsets g_off = {0};
static int        g_ready = 0;

// 供 MemoryReader.c 用
uint64_t g_krw_kvirt_base = 0;
uint64_t g_krw_kphys_base = 0;
uint64_t g_krw_kphys_size = 0;
uint64_t g_krw_pointer_mask = 0x0000FFFFFFFFFFFFULL;

// ── 结构体字段偏移 ──
//
// ⚠ 这些是 iOS 17.x 的参考值，需要按实际内核版本校准。
//   校准方法：
//     ① 从 ipsw 提取 kernelcache，用 jtool2 / ipsw 分析
//     ② 或者对照 XNU 源码 + 版本
//     ③ 或者运行时试探（读出来看是否合理）
//
//   ClearSword 自己的 common.h 里也有 offsets 结构体，可以参考：
//     inpcb_icmp6filt / inpcb_inp_socket / socket_so_count
//     thread_t_ro / thread_ro_proc / proc_p_ro / proc_ro_task
//     task_map / map_pmap
//
static void setup_offsets(void)
{
    // proc 结构体
    g_off.proc_p_list_next = 0x00;    // proc.p_list.le_next
    g_off.proc_p_pid       = 0x60;
    g_off.proc_p_comm      = 0x2BD;   // iOS 17 约 0x2BD（需要校准）
    g_off.proc_task        = 0x10;

    // task 结构体
    g_off.task_vm_map      = 0x28;
    g_off.task_itk_space   = 0x2E0;

    // vm_map
    g_off.vm_map_pmap            = 0x48;
    g_off.vm_map_hdr_links_next  = 0x10;
    g_off.vm_map_entry_next      = 0x00;
    g_off.vm_map_entry_start     = 0x08;
    g_off.vm_map_entry_end       = 0x10;

    // pmap
    g_off.pmap_ttep        = 0x08;
}

// ── 生命周期 ──
KRWStatus KRWInit(const char *kernelcachePath)
{
    (void)kernelcachePath;   // ClearSword 不需要 kernelcache（它自己找符号）

    if (g_ready) return KRW_OK;

    // 1) 建立漏洞原语
    if (CSBridgeInit() != 0) {
        fprintf(stderr, "[KRW] ✗ ClearSword 初始化失败\n");
        return KRW_ERR_INIT_FAILED;
    }
    printf("[KRW] ✓ kernel R/W 原语已建立\n");

    // 2) 填结构体偏移
    setup_offsets();

    // 3) 尝试解析内核基址（从 allproc 符号推断）
    //    ClearSword 没有导出符号表，这里先留空，
    //    让 ProcFinder 直接用偏移（失败时说明需要校准）
    g_off.kernel_base  = 0;
    g_off.kernel_slide = 0;

    g_ready = 1;
    return KRW_OK;
}

bool KRWIsReady(void) { return g_ready != 0; }

const KRWOffsets *KRWGetOffsets(void) { return &g_off; }

void KRWDeinit(void)
{
    CSBridgeDeinit();
    memset(&g_off, 0, sizeof(g_off));
    g_ready = 0;
}

// ── 原语 ──
KRWStatus KRWRead(uint64_t kaddr, void *buf, size_t len)
{
    if (!g_ready)  return KRW_ERR_NOT_READY;
    if (!kaddr || !buf || !len) return KRW_ERR_BADADDR;
    if (CSBridgeRead(kaddr, buf, len) != 0) return KRW_ERR_READ;
    return KRW_OK;
}

KRWStatus KRWWrite(uint64_t kaddr, const void *buf, size_t len)
{
    if (!g_ready)  return KRW_ERR_NOT_READY;
    if (!kaddr || !buf || !len) return KRW_ERR_BADADDR;
    if (CSBridgeWrite(kaddr, buf, len) != 0) return KRW_ERR_WRITE;
    return KRW_OK;
}
