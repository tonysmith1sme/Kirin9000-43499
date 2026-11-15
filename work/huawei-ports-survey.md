# 华为 / HarmonyOS 侧 CVE-2026-43499 移植调研（第 88 轮，2026-11-15）

目的：为我们这台 NOP-AN00（Kirin 9000 / HarmonyOS 3.0.0 / 5.10.43 / HKIP）找同族机型的
现成思路，重点解决两个卡点：**slab 目标 store 不落地** 与 **HKIP 的 uid/gid 位墙**。

检索方式：GitHub Search API（`CVE-2026-43499` 共 213 个仓库；`ghostlock+harmonyos`、
`CVE-2026-43499+huawei`、`ghostlock+kirin`、`kirin9000+OR+NOP-AN00` 逐一筛）+ GitLab API。

---

## 1. 华为/HarmonyOS 相关仓库（按对我们的价值排序）

| 仓库 | 机型 / SoC / 系统 / 内核 | 状态 | 对我们的价值 |
|---|---|---|---|
| [`zzzxxxxxxxxxx/GhostLock-GOT-W29`](https://github.com/zzzxxxxxxxxxx/GhostLock-GOT-W29) | MatePad Pro 11 GOT-W29 / SM8250 / HarmonyOS 4.0 / 4.19.157-perf+ | **A 路线真机已 root**：`uid=0 euid=0`，SELinux 仍 `u:r:shell:s0`；常驻 `@gl_su` broker + PTY shell | ★★★★★ `TECHNICAL.md` 是我们目前见过最完整的一份：载体几何、fake lock 槽账本、TIF 缓解、失败率、SELinux 放行点、A 路线写法 |
| [`SkipM4/android_kernel_huawei_kirin9000`](https://github.com/SkipM4/android_kernel_huawei_kirin9000) | **Mate 40 Pro NOH-AL00 / Kirin 9000 / HarmonyOS 3.0.0**（与 NOP-AN00 同 SoC 同 OS 代） | 完整内核源码树 | ★★★★★ `security/hkip_atkinfo`、`hw_root_scan`、`check_root`、`kshield`、`include/platform_include/see/hkip_hhee.h`：HKIP 的**权威实现与 HVC ID 表** |
| [`0ch4/mrx-w09-ghostlock`](https://gitlab.com/0ch4/mrx-w09-ghostlock)（GitLab） | MatePad Pro 10.8 MRX-W09 / Kirin 990 / EMUI 11 / 4.14.116 | 完整提权（uid 0 + 全 caps） | ★★★★☆ `METHOD.md` 讲清“park 线程把盖章窗口钉住”、scratch 写读回自检、“enforcing 报告不可信，用写 errno 判断” |
| [`Eknight-Eutopia/GhostLock-Huawei-HWWLZ`](https://github.com/Eknight-Eutopia/GhostLock-Huawei-HWWLZ) | nova6 / Kirin 990 / HarmonyOS 4.2 / **5.10.43** | 移植方案 | ★★★★☆ 已在用：`task->pid=0` 绕 HKIP、ROWM 位图、`do_exit` panic 警告 |
| [`moliapiyyds/MoLi-Kernel-Kirin9000`](https://github.com/moliapiyyds/MoLi-Kernel-Kirin9000) | NOH-AN00/01 HarmonyOS 3.0（SukiSU-Ultra + SUSFS） | 另一份 Kirin 9000 内核源码 | ★★★☆☆ 与 SkipM4 互为交叉验证；还能看第三方是怎么在内核里改 ours 的 |
| [`zychen027/CVE-2026-43499_HW-CLT-AL01`](https://github.com/zychen027/CVE-2026-43499_HW-CLT-AL01)（分支 `beta`） | P20 Pro HW-CLT-AL01 | 通用适配框架（`generate_target.py` 从 boot.img 生成 target.h） | ★★★☆☆ 可用来交叉校验我们手推的偏移（cred 0x800 / comm 0x810 / pid 0x640） |
| [`gitchw/ghostlock-cve-2026-43499`](https://github.com/gitchw/ghostlock-cve-2026-43499) | Huawei Watch 4 Pro MDS-AL00 / SW5100 / 5.4.210 **ARM32** | 全链跑通（代码执行路线） | ★★☆☆☆ 思路是 `fops->unlocked_ioctl` → 内核栈 shellcode → `commit_creds(&init_cred)`；arm64 + PXN/HKIP 下不可直接搬，但“cred 由 rb_insert_color 顺带伪造”的巧劲可借鉴 |
| XDA [MRX-W09 GhostLock port](https://xdaforums.com/t/root-ghostlock-cve-2026-43499-port-for-mrx-w09.4802876/) | 同上 4.14 线 | 讨论帖 | ★★☆☆☆ 4.14 时代的现场记录 |

非华为但同内核版本、值得对照：

| 仓库 | 说明 |
|---|---|
| [`sarabpal-dev/IonStack-S22U`](https://github.com/sarabpal-dev/IonStack-S22U) | Galaxy S22 Ultra，**Android 5.10 内核**的完整链（与我们同代，偏移/寄存器语义最近） |
| [`YuKongA/ghostlock-app`](https://github.com/YuKongA/ghostlock-app) | 一键执行 App（3k star，699 fork）——我们 `ghostlock-app` 的上游形态 |
| [`JoinChang/ghostlock-oneplus`](https://github.com/JoinChang/ghostlock-oneplus) | 一加/ColorOS，锁 BL 前提 |
| [`R0rt1z2/GhostLock`](https://github.com/R0rt1z2/GhostLock)（分支 `4.14`） | Amazon 设备 4.14 |
| [`snothin/GhostSam`](https://github.com/snothin/GhostSam) | 三星临时 root（Ghostlock + dirtyfrag 链 + 管理器） |
| [`mobilehackinglab/ghostlock-a17`](https://github.com/mobilehackinglab/ghostlock-a17) | Galaxy A17 移植 |
| [`x-spy/CVE-2026-43499-popsicle`](https://github.com/x-spy/CVE-2026-43499-popsicle) | 6.12.23-android16 参考实现（上游 PoC 之一） |

---

## 2. 直接可搬的六条（按预期收益排序）

### 2.1 fake lock 必须每笔一笔新槽（最可能解释我们的“success=1 但不落地”）

GOT-W29 `TECHNICAL.md`：

> fake `rt_mutex` **不能跨 walk 复用同一个槽**：walk 结束会把 `waiters.root/leftmost`
> 留在锁里指向本次 waiter，第二次 walk 读到旧节点就会解引用上一轮已释放的内核栈，
> 触发 `rt_mutex_top_waiter()` 的 `BUG_ON(w->lock != lock)`。

他们的做法：每笔取 `empty_zero_page + n*0x20`（128 槽），天然全零且互不污染，
槽号记在 `/data/local/tmp/gl.slot`（以 boot_id 为界），耗尽时干净报错而不是回绕。

⇒ 我们的现状完全符合“复用”症状：第一笔（`.data`）能落地，第二笔（`child_task+0x800`）
`success=1` 但目标不变、也不崩。**这比“slab 页写不进去”更可能**，因为
`__rb_change_child` 的写地址来自 `waiters.root`，root 被上一轮残留污染就写到别处去了。

### 2.2 投递前后各一步 TIF 缓解

> 载体前 TIF 缓解：触 FPU（清 `TIF_FOREIGN_FPSTATE`）→ `sched_yield`（清
> `TIF_NEED_RESCHED`）→ 触 FPU → 立即 `setsockopt`，其间不得有任何 syscall。
> 不缓解时 `do_notify_resume/schedule` 的帧把 `waiter->lock`（W+0x38）写成残留 LR。

我们目前是 pselect fd_set 盖章，`waiter->lock` 被写成残留 LR 的症状就是
walk 里 `lock` 解引用野指针（崩）或 trylock 到假锁（不崩但走空）。值得照抄。

### 2.3 载体换成 `setsockopt(SOL_IP, MCAST_BLOCK_SOURCE)`

> `__arm64_sys_setsockopt` 对 `level != SOL_SOCKET` **直接 `blr ops->setsockopt`**，
> 因此 `do_ip_setsockopt` 拷贝深度 = 0x210（dest `sp+0x20`），`group_source_req`(0x108)
> 合身；fake waiter 放 buf+0x60 恰好落在 W。

比 pselect 的 fd_set 更可控（pselect 在 `nfds>320` 会走 kvmalloc，fd_set 就离开本栈）。
他们明确排除了 pselect/select 作载体（“w7(lock) 落 `res_in[0]` 被 `zero_fd_set` 清零，差一格无解”）。

### 2.4 A 路线：不要 `cred = &init_cred`

GOT-W29 的 A 路线（真机验证）：

1. perf 泄露 current task（我们已有）；
2. 用独立 `random/uuid` ctl_table 读 `task->cred`；
3. **leaf-zero 清零 live cred 的 uid/gid**，再调 `setresuid(0,0,0)`；
4. 走 `prepare_creds() → commit_creds()` 生成**合法 private root cred**，SELinux 上下文保持 `u:r:shell:s0`。

他们明确记录 B 路线（`cred=&init_cred`）的代价：`put_cred_rcu → kmem_cache_free` panic、
kernel 域不能 exec、broker socket/mount 受限。我们 `do_exit` 时的 panic 正是这个。

对照本机源码 `security/check_root/check_root.c`：

```c
static int checkroot_risk_id(int curr_id, unsigned int flag)
{
        if ((curr_id < ANDROID_THIRD_PART_APK_UID) && (curr_id != AID_SHELL))
                return 0;               /* 目标 uid<10000 且 !=2000 ⇒ 直接放行 */
        ...
#ifdef CONFIG_CHECKROOT_FORCE_STOP
        if (curr_id >= ANDROID_THIRD_PART_APK_UID) {
                force_sig(SIGKILL, current);   /* 只有目标 >=10000 才杀 */
```

⇒ `setresuid(0,0,0)` **不会**被 check_root 杀（目标 uid=0 < 10000）。这条路在我们机型上没有
“华为 root 检测”挡着，只剩 HKIP 的 uid/gid 位。

### 2.5 SELinux 一键放行点（不是 policy 页，不碰 HKIP-RO）

> `selinux_state.initialized`（+2）leaf 零写 ⇒ `security_compute_av()` 直接
> `allowed=0xffffffff`；再零写 `avc_cache.avc_cache_threshold` 让 AVC 自清空（否则历史
> deny 缓存仍拒）。本内核 `CONFIG_SECURITY_SELINUX_DEVELOP` 未开、`enforce` 读成常量 1 —— 与我们
> 实测一致。

关键差别：这两个都是 `.data`（可写），**不是** policy 页（我们此前判定被 HKIP 保护的 ROWM 页）。
并且他们给了正确判据：**enforcing 查询恒为 1，不能用它判断**；要看实际写的 errno
（`EACCES` = 窗口关、`EPERM` = 窗口开）。我们 §71 的结论在这里得到了独立确认。

### 2.6 失败策略：`attempts 1` + 永不 kill

> 真机 `panic_on_oops=1`，一次失败就结束这个 boot；消费过悬空 waiter 的进程不能 `kill -9`
> （`futex_exit_release` 会再走悬空 `pi_blocked_on`），要停用 `kill -STOP`，清理靠重启。

与我们 §73/§86 的现象一致（retire-kill 触发 `do_exit ← get_signal` panic）。L5 成功分支必须
把 victim 永久 park，不能 retire。

---

## 3. Kirin 9000 源码给出的 HKIP 事实（新）

`include/platform_include/see/hkip_hhee.h`：

```c
#define HHEE_LKM_UPDATE                 0xC6001082
#define HHEE_GET_STAGE2_PGTAB           0xC6001083
#define HKIP_HVC_ROWM_SET_BIT           0xC6001050   /* ROWM 位图置位！ */
#define HKIP_HVC_XO_REGISTER            0xC6001060
#define HHEE_HVC_LIVEPATCH              0xC6001088
#define HHEE_HVC_DISABLE_LIVEPATCH      0xC600108B
#define HHEE_HVC_ROX_TEXT_REGISTER      0xC6001090
#define HHEE_HVC_VMMU_ENABLE            0xC6001091
/* 测试/HKIP 专用 */
#define HHEE_PERMISIVE                  0xC9000004   /* “安全级别设置” */
#define HHEE_MONITORLOG_RESET_COUNTERS  0xC900000C
#define HHEE_MONITORLOG_INFO            0xC900000D
```

HKIP 本体在 **EL2**（`hkip_atkinfo.h`：*“When the kernel encounters integrity damage, it can
obtain the type of destruction from the HKIP EL2 space”*），事件类型里就有
`HHEE_EV_OS_TEXT_OVERWRITE = 0x201`（“Attempt to overwrite kernel code”）——
我们写 ROWM 位图页拿到的 `ESR 0x9600004e` 就是这套机制上报的 violation。

两条新线索：

1. **`HKIP_HVC_ROWM_SET_BIT (0xC6001050)`** 就是“往 HKIP 的 ROWM 位图里置位”的官方 HVC。
   我们找到的 `hkip_uid_root_bits` / `hkip_gid_root_bits` 十有八九就是这张位图的宿主。
   若能在 EL1 发起一次该 HVC（一次就够），gid 位墙直接消失。
2. **`HHEE_PERMISIVE (0xC9000004)`** 名为“安全级别设置”，若是全局放行开关，价值更高。

问题：EL0 不能直接发 HVC。需要找**把用户参数透传给 HVC 的内核驱动**。已知的
`hkip_atkinfo` 只做上传/展示（debugfs 全 0444，只有 `attack` 写 `ttbr1_el1` 这种测试钩子），
所以下一站是 `platform_source/see/drivers/` 与 `security/kernel_stp`、`security/sop`：
搜 `arm_smccc_hvc` / `hhee_fn_hvc` 的调用者里有没有 ioctl/procfs 透传。

---

## 4. 下一步（可执行，按顺序）

> **状态（第 90 轮更新）**：第 1、2 项已实现并通过本地验证（详见 master log §90），
> 第 3、4、5 项的代码也已落地，但都依赖新加的 `GLK_LEAF_ZERO` 叶形零写臂，
> 真机未验证前保持 opt-in。

1. ✅ **改 fake lock 分配**：`GLK_LOCK_ZEROSLOT` / `GLK_R_ZEROSLOT`，
   `empty_zero_page` 128 个 0x20 窗口 + `/data/local/tmp/gl.slot` 账本（btime 归零），
   耗尽即 `fail(36, ENOSPC)`，L5 默认开启（`GLK_NO_ZEROSLOT` 可回退）。
2. ✅ **TIF 缓解**：`GLK_TIF_FIX`（触 FPU → `sched_yield` → 触 FPU → 立刻进载体），
   L5 默认开启（`GLK_NO_TIF_FIX` 可回退）。
3. ✅（待真机）**A 路线**：`GLK_LEAF_ZERO` 叶形臂 + `GLK_A_ROUTE`（kread cred →
   四次零写 → victim `S` 命令 `setresuid(0,0,0)` → 回读判读）。
4. ⬜ **翻 HVC 透传接口**（§3）：`platform_source/see/drivers`、`security/kernel_stp`、
   `security/sop`，目标拿到 `0xC6001050` 的可达路径。
5. ✅（待真机）**SELinux 放行点**：`GLK_SELINUX_RELAX`（叶形零写 `selinux_state+off`，
   再用写 errno 判读窗口），确认后搬到 `VICTIM IS uid 0` 之后。
