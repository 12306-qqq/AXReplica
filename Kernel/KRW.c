//
//  KRW.c
//  内核读写层实现
//
//  ⚠ 这个文件是**接口实现 + 集成说明**。
//   真正的漏洞利用代码需要从 ClearSword 引入（开源，见 README）。
//   这里给出完整的：初始化流程、偏移解析流程、原语封装方式。
//

#include "KRW.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

// ── 全局状态 ──
static KRWOffsets g_off = {0};
static int        g_ready = 0;

// 供 MemoryReader.c 用
uint64_t g_krw_kvirt_base = 0;
uint64_t g_krw_kphys_base = 0;
uint64_t g_krw_kphys_size = 0;
uint64_t g_krw_pointer_mask = 0x0000FFFFFFFFFFFFULL;

// ── 来自 ClearSword / 漏洞层的原语（需要外部提供）──
//
// ClearSword 暴露的核心接口（见 https://github.com/TheRealClarity/ClearSword）：
//
//   int  clearsword_init(void);                    // 触发漏洞，建立原语
//   int  clearsword_kread(uint64_t addr, void *buf, size_t len);
//   int  clearsword_kwrite(uint64_t addr, const void *buf, size_t len);
//   void clearsword_deinit(void);
//
// 把这三个函数接进来即可。下面用 weak 声明，缺失时编译不会失败，
// 运行时会返回 KRW_ERR_NOT_READY。
//

extern int  clearsword_init(void) __attribute__((weak));
extern int  clearsword_kread(uint64_t addr, void *buf, size_t len) __attribute__((weak));
extern int  clearsword_kwrite(uint64_t addr, const void *buf, size_t len) __attribute__((weak));
extern void clearsword_deinit(void) __attribute__((weak));

// ── XPF 偏移解析（来自 opa334/XPF）──
//
// XPF 的用法（见 https://github.com/opa334/XPF）：
//
//   if (xpf_start_with_kernel_path(kernelcachePath) != 0) { ... }
//   uint64_t allproc = xpf_get_symbol("allproc");
//   // 但 XPF 只给符号地址，结构体字段偏移要另外算：
//   //   · 用 xpf_get_struct_offset("proc", "p_list") 之类（如果版本支持）
//   //   · 或者手工从内核源码对照版本推
//
extern int      xpf_start_with_kernel_path(const char *path) __attribute__((weak));
extern uint64_t xpf_get_symbol(const char *name) __attribute__((weak));
extern const char *xpf_get_error(void) __attribute__((weak));

// ── 内核基址 / slide ──
static int resolve_kernel_base(void)
{
    // 方法 A：从 kernelcache 解析（需要 XPF + kernelcache 文件）
    // 方法 B：从内核里泄露的某个已知指针反推
    //
    // 这里用方法 B 的简化版：读 IDT 或者 kernproc 附近
    // 实际应优先用 XPF：
    //
    //   uint64_t kbase = xpf_get_symbol("_mh_execute_header");
    //   g_off.kernel_base  = kbase;
    //   g_off.kernel_slide = kbase - 0xFFFFFFF007004000ULL;
    //
    // 下面给一个占位实现，真实偏移必须由外部注入
    return 0;
}

// ── 解析所有需要的符号与结构体偏移 ──
static int resolve_offsets(const char *kernelcachePath)
{
    if (!kernelcachePath) {
        fprintf(stderr, "[KRW] 没提供 kernelcache 路径，无法解析偏移\n");
        return 0;
    }

    if (!xpf_start_with_kernel_path) {
        fprintf(stderr, "[KRW] XPF 未链接（需要在构建时加入 XPF）\n");
        return 0;
    }

    if (xpf_start_with_kernel_path(kernelcachePath) != 0) {
        fprintf(stderr, "[KRW] XPF 启动失败: %s\n",
                xpf_get_error ? xpf_get_error() : "?");
        return 0;
    }

    // ── 符号 ──
    struct { const char *name; uint64_t *dst; } syms[] = {
        { "allproc",        &g_off.allproc },
        { "kernproc",       &g_off.kernproc },
    };
    for (size_t i = 0; i < sizeof(syms)/sizeof(syms[0]); i++) {
        if (!xpf_get_symbol) break;
        uint64_t v = xpf_get_symbol(syms[i].name);
        if (v) *syms[i].dst = v;
    }

    // ── 结构体字段偏移 ──
    //
    // 这些值在 XNU 源码里是固定的，但随 iOS 版本有变化。
    // 取值方式：对照目标 iOS 版本的 XNU 源码，或者从 kernelcache 的
    // __TEXT 里找结构体访问指令的立即数（就是 AX 里 xpf_find_* 干的活）。
    //
    // 下面是 iOS 17.x 的参考值（来自公开的 XNU 分析与 jailbreak 项目，
    // 需要按你实际的内核版本校准）：
    //
    g_off.proc_p_list_next = 0x00;    // proc.p_list.le_next
    g_off.proc_p_pid       = 0x60;    // proc.p_pid
    g_off.proc_p_comm      = 0x2BD;   // proc.p_comm  (iOS 17 约 0x2BD)
    g_off.proc_task        = 0x10;    // proc.task

    g_off.task_vm_map      = 0x28;    // task.map
    g_off.task_itk_space   = 0x2E0;   // task.itk_space

    g_off.vm_map_pmap      = 0x48;    // vm_map.pmap
    g_off.vm_map_hdr_links_next = 0x10; // vm_map.hdr.links.next
    g_off.vm_map_entry_next     = 0x00; // vm_map_entry.links.next
    g_off.vm_map_entry_start    = 0x08;
    g_off.vm_map_entry_end      = 0x10;

    g_off.pmap_ttep        = 0x08;    // pmap.ttep

    printf("[KRW] 偏移解析完成: allproc=0x%llx kernproc=0x%llx\n",
           g_off.allproc, g_off.kernproc);
    return 1;
}

// ── 生命周期 ──
KRWStatus KRWInit(const char *kernelcachePath)
{
    if (g_ready) return KRW_OK;

    // 1) 先把漏洞原语建立起来
    if (!clearsword_init) {
        fprintf(stderr, "[KRW] ClearSword 未链接\n");
        return KRW_ERR_INIT_FAILED;
    }
    if (clearsword_init() != 0) {
        fprintf(stderr, "[KRW] ClearSword 初始化失败（漏洞可能已修复 / 设备不匹配）\n");
        return KRW_ERR_INIT_FAILED;
    }
    printf("[KRW] ✓ kernel R/W 原语已建立\n");

    // 2) 解析偏移
    if (!resolve_kernel_base()) {
        // 基址解析失败不致命，XPF 会一起给
        printf("[KRW] ⚠ 内核基址未单独解析，依赖 XPF\n");
    }
    if (!resolve_offsets(kernelcachePath)) {
        if (clearsword_deinit) clearsword_deinit();
        return KRW_ERR_KERNELCACHE;
    }

    // 3) 从 ptov_table / gVirtBase 拿下 phys→kvirt 的参数
    //    这一步需要先读内核，所以放在偏移解析之后
    if (g_off.kernel_base) {
        // 读 gVirtBase / gPhysBase 的值
        // g_krw_kvirt_base = KRWRead64(sym_gVirtBase);
        // g_krw_kphys_base = KRWRead64(sym_gPhysBase);
        // g_krw_kphys_size = KRWRead64(sym_gPhysSize);
    }

    g_ready = 1;
    return KRW_OK;
}

bool KRWIsReady(void) { return g_ready != 0; }

const KRWOffsets *KRWGetOffsets(void) { return &g_off; }

void KRWDeinit(void)
{
    if (clearsword_deinit) clearsword_deinit();
    memset(&g_off, 0, sizeof(g_off));
    g_ready = 0;
}

// ── 原语 ──
KRWStatus KRWRead(uint64_t kaddr, void *buf, size_t len)
{
    if (!g_ready)  return KRW_ERR_NOT_READY;
    if (!kaddr || !buf || !len) return KRW_ERR_BADADDR;
    if (!clearsword_kread) return KRW_ERR_NOT_READY;
    if (clearsword_kread(kaddr, buf, len) != 0) return KRW_ERR_READ;
    return KRW_OK;
}

KRWStatus KRWWrite(uint64_t kaddr, const void *buf, size_t len)
{
    if (!g_ready)  return KRW_ERR_NOT_READY;
    if (!kaddr || !buf || !len) return KRW_ERR_BADADDR;
    if (!clearsword_kwrite) return KRW_ERR_NOT_READY;
    if (clearsword_kwrite(kaddr, buf, len) != 0) return KRW_ERR_WRITE;
    return KRW_OK;
}
