# CVE-2026-43499 (GhostLock) — HUAWEI NOP-AN00 复现工作区

目标设备：`NOP-AN00`（Kirin 9000 / `hisilicon,baltimore`），HarmonyOS 3.0.0，
内核 `Linux 5.10.43 #1 SMP PREEMPT Thu Aug 20 18:03:37 CST 2026`，`uname -r = 5.10.43`。

本仓库只保存**可复现的代码、配置、脚本与分析结论**；厂商全量包、解包镜像、
内核源码 tar、NDK 与外部 clone 都在 `.gitignore` 里。

## 目录

| 路径 | 内容 |
|---|---|
| `work/nop-an00-exploit/` | 自 CyberMeowfia 参考实现复制并移植到本机的 exploit 工程（含 `REPORT_nop-an00.md`） |
| `work/ghostlock-profile/` | GhostLock-App 的机型 profile：`5.10.43.conf`(v2 HOCON)、`offsets.json`(v1)、`profileN.bin`(GLK1 wire v2)、生成器与说明 |
| `_work/py/` | kallsyms 解析、反汇编、偏移校验、profile/`.bin` 生成、各阶段 patch 脚本 |
| `_work/dev/` | 设备侧探针（`test_prereq`、`diag_ks*`、`ks_selftest`、`test_pi_sattr`）、二分/日志脚本、`logsink.so` 源码（`fflush` 后 `fsync` 的可存活日志垫片） |
| `_work/patches/` | 对 `ghostlock-app` 的本地改动统一导出为 patch（该目录本身被忽略） |
| `work/ghostlock-profile/README.md` | profile 字段来源、导入步骤、两个待确认项 |

## 关键结论（实测，不可回退）

| 项 | 值 | 依据 |
|---|---|---|
| `KIMAGE_TEXT_BASE` | `0xffffffc010000000` | kallsyms `_text` |
| 物理 delta | `0`（`PAGE_OFFSET｜image_off`） | 写 `&random_table[4].data` 命中 |
| `waiter_shift`（app 约定） | **`-2`** | 毒化 `waiter->task` 必 panic 证伪 `+4` |
| 路由字段表 | **`compact_waiter=1`** | 其 tree/pi_tree/task/lock 0x00/0x18/0x30/0x38 与本机逐字段吻合 |
| `rt_mutex_waiter` | tree 0x00 / pi_tree 0x18 / task 0x30 / lock 0x38 / major_prio 0x40 / prio 0x48 / deadline 0x50 | Image 反汇编 |
| `task_struct` | prio 0x124, pi_lock 0x8d4, pi_waiters 0x8e8, pi_top_task 0x8f8, pi_blocked_on 0x900, cred 0x800, comm 0x810, atomic_flags 0x608, usage 0x28, seccomp 0x8b0 | 反汇编 + `init_task` 校验 |
| `cred` | size 168, uid 4, securebits 36, caps 40（`cap_effective` = **+0x38**）, security 120 | `init_cred` 数据 |
| `mm_struct` slab 步长 | `960`（0x3c0，order 3） | `mm_size` 0x3a8 + `SLAB_HWCACHE_ALIGN` |
| SELinux | 无 `selinux_enforcing` 变量（`get_selinux_enforcing()` = `mov w0,#1; ret`） | 反汇编 |
| 泄漏锚点 | `slide_boot_id = &random_table[4].data`（可写 `.data`） | kallsyms 扫描 |

## 当前状态（L0–L6 分阶段）

- **L0 部署**：`adb push` + profile 下发；`stage` 由 profile/env 控制 ✅
- **L1 定位**：perf `perf_find_task` 可用（`79/256 votes`）；text slide 由 rb_erase 写 `random_table[4].data` 取回 ✅
- **L2 触发**：`CMP_REQUEUE_PI → EDEADLK` 稳定复现（`errno=35`）✅
- **L3 布荷**：sigreturn/fpsimd 路线在本机**不成立**（`__arm64_sys_rt_sigreturn` 仅 3 个 `bl`、无 512B 栈拷贝）；
  改用 pselect，`waiter_shift=-2` 已证盖章进 waiter ✅
- **L2' 首写**：`pc = target-8`、值放子节点（`__rb_change_child` 的 else 分支写 `parent->rb_right` = `*target`）✅ 代数对齐
- **L2b 读写台**：首写目标已改为 `ashmem_misc.fops`（`_text+0x3b97708` 的线性别名）✅ 落点正确
- **L4/L5/L6**：`cap_effective(+0x38)` + `setuid(0)` + `cred->security→u:r:init:s0` + `root_child` handoff：待打通首写后接

## 阻塞点

`sched_setattr` 驱动的 PI 链在本机 panic（`sys.boot.reason=kernel_panic`，Huawei 抹掉了 oops 文本）。
二分结论：不做 requeue → 存活；requeue 但不驱动 `sched_setattr` → 存活；两者都做（盖章或不盖章）→ panic。
按本机 `kernel/locking/rtmutex.c` 推演，我们这套取值**本应安全**，说明仍有字段/地址假设不成立。
设备无 root、无 console，`/proc/sys/*`、`dmesg`、`pstore` 均不可读，只能靠"存活/panic"做粗粒度二分。

## 2026-11-13：改走 CVE-2026-98260 的写原语（`work/timer-98260/`）

43499 的 PI 链在本机被厂商代码堵死，改用 98260：同样是 `rb_erase()`，但擦除点在
`release_task()` 里（`cleanup_timerqueue → timerqueue_del`），不经 rt-mutex。本轮打通的：

- **KASLR slide 已能在无 root 下解出** ✅ 本机 `perf_event_paranoid = -1`，内核只读
  `PERF_COUNT_SW_CPU_CLOCK` + `PERF_SAMPLE_IP` 给出的 `regs->pc` 未做 PAC 签名；
  `.text` 边界把 slide 收敛到 128 KiB 窗口，再由 512 个采样点全部落在已知符号内唯一定解
  （`_work/dev/perfips.c` + `_work/py/get_slide.py`）。
- **免 ftrace 拿到 `posix_timers_cache` 几何** ✅ `/proc/slabinfo` 本机世界可读：
  `objsize 280 / 29 objs / 2 pages`（order-1），并用镜像反汇编交叉验证
  `it.cpu.node = +0x78`、`cpu_timer.head = +0x98`、`bases[i].rb_leftmost = 0x7b0/0x7c8/0x7e0`。
- **写原语代数离线穷举证明** ✅ 伪节点 `pc=0, rb_right=0, rb_left=T` ⇒ `*(u64*)T = 0`，
  无 WARN、清理循环一次即止、猜错则无害（`work/timer-98260/payload_model.py`）。
- **触发器在本机确定性命中** ✅ 用 `tgkill(tgid,etid)` 的 ESRCH 精确判定"已过 `de_thread()`
  的 `exchange_tids()`"，`waitid(WNOWAIT)` 扣住僵尸再回收；40000 VMA 碎片区实测
  `mprotect` 持写锁 44–130 ms，exec 必阻塞在可中断读锁。

**仅剩卡点**：受害者 slab 始终没成为"空且被丢弃"的页（把目标设成 `0x1` 也不崩，说明擦除
从未落到我们的 payload）。详见 `work/timer-98260/README.md` §2–§3。

## 复现用法

```sh
# 生成 profile.bin（GLK1 wire v2）
python _work/py/gen_bin.py work/ghostlock-profile/profileN.bin -2 1

# 编译 app native（无需 make/JDK）
python _work/py/build_ghostlock_native.py

# 设备侧：可存活日志 + 二分开关
adb push build/native/ghostlock /data/local/tmp/ghostlock
adb push _work/dev/logsink.so /data/local/tmp/logsink.so        # 先按源码重编
adb shell 'LD_PRELOAD=/data/local/tmp/logsink.so \
  /data/local/tmp/ghostlock --load-prebuilt-profile /data/local/tmp/profileN.bin'
# 二分：GLK_NO_REQUEUE=1 / GLK_NO_CONSUMER=1 / GLK_NO_STAMP=1 / GLK_POISON=1
```

运行前确认 `free -m` 可用 ≥ ~1G，否则 native 静默 `rc=0`、零输出。
