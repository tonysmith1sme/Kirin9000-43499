# SamTimer（CVE-2026-98260 LPE）对本机适配性评估

评估日期：2026-11-13　目标：`NOP-AN00` / HarmonyOS 3.0 / `5.10.43`
参考：`SamTimer`（RiosWesley fork，面向 SM-S928B / `6.1.162-android14-11`）

## 结论：**不能直接适配**，存在三个硬阻断（每个都足以否决）

| # | 硬阻断 | 依据 | 后果 |
|---|---|---|---|
| **B1** | `CONFIG_STATIC_USERMODEHELPER=y` + `CONFIG_STATIC_USERMODEHELPER_PATH=""` | 本机 `kernel.config` | SamTimer 的最后一跳是 **fake workqueue → `call_usermodehelper_exec_work` → 执行 `uhexec`**。UMH 被编译期钉死（空路径），`call_usermodehelper` 一族**全部失效**；同理 `modprobe_path`、`core_pattern` 注入也一并失效 |
| **B2** | tracefs `events/kmem/*/enable` 对 uid 2000 **不可写** | 设备实测：`tracing_on`(0666) 可写、`trace`/`trace_pipe` 可读，但 `echo 1 > events/kmem/kmalloc/enable` → `Permission denied` | SamTimer 的**全部泄漏**（KASLR slide、cred/task/pipe 地址、page pfn）都来自 ftrace `kmem` 记录（`scan_timer_allocs/scan_cred_allocs/scan_task_allocs/scan_pipe_alloc/scan_page_alloc_pfns`），**没有 kmem 事件就无法起链** |
| **B3** | `CONFIG_MODULE_SIG_FORCE=y` + `huawei_signing_key.pem` | 本机 `kernel.config` | 即使拿到 root，也**加载不了** SamTimer 自带的 KDP-patched KernelSU `ksud`（LKM 需华为私钥签名）；`CONFIG_MODULES=y` 但只认华为签名 |

## 移植工作量（若忽略上面三条，仍需重做的部分）

SamTimer 的 `timer.c`（4028 行）是**机型写死**的，静态量与 6.1.162-e3q 绑定：

| 类别 | SamTimer（6.1.162-e3q） | 本机（5.10.43） | 说明 |
|---|---|---|---|
| 镜像基址 | `KERNEL_VA_BASE=0xffffffc008000000` | `0xffffffc010000000` | 我们已从 kallsyms 取到 |
| 线性映射基址 | `LINEAR_MAP_BASE=0xffffff7f80000000` | `0xffffff8000000000` | 布局不同 |
| `VMEMMAP_BASE` | `0xfffffffe00000000` | `0xfffffffeffe00000` | 已在 `target.h` |
| `OFF_TASK_CRED` | `0x838` | **`0x800`** | 已实测 |
| `struct k_itimer` 尺寸 | 该构建实测值 | **需重新测**（5.10 布局不同） | UAF 回收几何依赖它 |
| `pipe_buffer` / `pipe->bufs` | 6.1 形态 | 5.10 形态（`head/tail/max_usage`、`1<<pipe_bufs` 增长） | 读写台需要重写 |
| `system_unbound_wq` / `dfl_pwq` / `worker_pool` | 6.1 布局 + **实测堆地址**（`UMH_WQ_ADDR`/`UMH_POOL_ADDR`） | 5.10 布局完全不同，且这些地址来自"上次成功运行的 dump" | 机型不可迁移 |
| `call_usermodehelper_exec_work` | `0xffffffc0080d3be0` | — | B1 已废 |
| `selinux_state` / `panic_on_warn` | 有静态址 | 本机 `selinux_state=0xffffffc013ebb068`；`panic_on_warn` 不可读 | |
| `ANON_PIPE_BUF_OPS` | `0xffffffc00922ad50` | 我们 `target.h` 已有 `ANON_PIPE_BUF_OPS=0x305fe88` | |
| 硬化项 | KASAN 编译但关闭 | `HARDENED_USERCOPY=y`、`SLAB_FREELIST_RANDOM=y`、`SLAB_FREELIST_HARDENED=n` | 需重验 pipe 读写台是否被 usercopy 拦 |

## 值得拿走的部分

1. **pipe_buffer 读 + pipe merge 写** 这套"读写台"设计，可作为我们 43499 计划里 L2b 的替代方案
   —— 它不依赖 `ashmem_misc.fops`/configfs/CFI 桩，只需一次受控 8B 写就能改 `pipe->bufs`。
2. **"先泄漏 slide，再用 8B 写改 pipe 结构"** 的顺序，与我们 43499 的 L1/L2′ 一一对应，
   可作为"写原语 → 通用读写台"的参考实现。
3. 它的触发形态（timer + 非 leader exec + mmap 锤击）与 `CVE-2026-98260-Analysis` 一致，
   而后者已在本机跑通（8 万轮未命中，但 syscall 全可用）。

## 若真要在这台机器上走 98260 路线，正确组装方式是

```
触发器：CVE-2026-98260-Analysis 的 poc（本机已验证可跑，需按方案 A 提高命中率）
泄漏  ：不用 ftrace（B2），改用我们已有的 KernelSnitch（mm_struct, 直接映射）
        + perf_find_task（task 指针）+ slide 由 8B 写 random_table[4].data 反推
读写台：取 SamTimer 的 pipe_buffer 思路，按 5.10 结构重写
最终  ：不走 UMH（B1），改 cred 直改（cap_effective + uid/SID），即 43499 的 L4/L5
持久化：不走 LKM（B3），只能进程内提权 / 或另寻 boot 镜像方案
```

## 与现役 43499 路线的取舍

| | CVE-2026-43499（当前主攻） | CVE-2026-98260 |
|---|---|---|
| 触发可靠性 | 每轮必中（`errno=35`） | 概率性（本机 8 万轮未命中） |
| 写原语 | PI 链 `rb_erase`，已能命中且可控（卡在链后续崩溃） | `timerqueue_del` 的 `rb_erase`，需先命中 |
| 泄漏 | KernelSnitch + slide 已通 | 依赖 ftrace（本机阻断） |
| 终局 | cred 直改（UMH 不可用） | 同左 |

**建议**：98260 暂不作为主线；把 SamTimer 的 pipe 读写台与 43499 的 L2b 并列，作为
"若 fops 路线彻底失败"的备选实现。SamTimer 本身在本机不可用（B1/B2/B3）。
