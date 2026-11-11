# GhostLock-App profile — HUAWEI NOP-AN00 (Kirin 9000)

设备：`NOP-AN00` / `hisilicon,baltimore` / HarmonyOS 3.0.0
内核：`Linux 5.10.43 #1 SMP PREEMPT Thu Aug 20 18:03:37 CST 2026`
`uname -r` = **`5.10.43`**（App 用这个字符串精确匹配）

## 文件

| 文件 | 用途 |
|---|---|
| `5.10.43.conf` | **推荐**。v2 HOCON profile。App：`添加内核 profile → 导入 offsets.conf (v2)`，或直接放进 `app/src/main/assets/kernel_profiles/` 并在 `index.conf` 登记 |
| `offsets.json` | 旧 v1 JSON。App：`导入 offsets.json (v1)`，由 `LegacyProfileConverter` 归一成 v2 |

两份内容等价，都通过 App 文档里的必填矩阵/边界校验。

## 数据来源

全部来自 `BASE整理/boot_unpacked/BOOT/kernel_Image`（出厂镜像本体），不是 2022 年的开源
源码包 —— 该包的 `task_struct` 与出厂 2026-08-20 内核**不一致**（`cred` 差 0x118）：

* 符号偏移：自解析 `kallsyms`（`kallsyms_relative_base = 0xffffffc010000000`）。
* 结构体偏移：对同一镜像反汇编得出（`rt_mutex_adjust_prio_chain`、
  `task_blocks_on_rt_mutex`、`__secure_computing`、`sched_show_task` 等），
  并用 `init_task` / `init_cred` / `init_mm` 的静态初始化数据交叉验证。
* `mm_struct_sz = 960`：`mm_size = sizeof(mm_struct)+cpumask_size() = 0x3a8`，
  再被 `SLAB_HWCACHE_ALIGN` 对齐到 64B → `s->size = 0x3c0`，slab order 仍为 3。
* `waiter_shift = -6`：`do_futex` 的栈上 `rt_mutex_waiter` 在 `S-0x1d0`，
  `core_sys_select` 的 `stack_fds` 在 `S-0x200`，差 0x30 字节 = 6 个字
  （已在真机用"毒化 waiter->task"验证：命中即 panic）。
* `kernel_phys_load = kernel_phys_offset = 0x80000000`：实测线性映射别名是
  `PAGE_OFFSET | image_off`，即 delta 为 0。

## 两个已确认的本机特性（写进注释里了）

1. **没有 `selinux_enforcing`**：`get_selinux_enforcing()` 编译成 `mov w0,#1; ret`，
   `CONFIG_SECURITY_SELINUX_DEVELOP` 关闭。`offset.selinux_enforcing` 指向
   `selinux_state + 0`（`checkreqprot` 字节），写 0 即默认值，无副作用；
   真正的提权靠 cred SID 改写（`selinux_blob_sizes.lbs_cred = 24`）。
2. **`ashmem_fops` 在 `.rodata`**：任何"经 pc 派生写目标"的路径都不能落在它上面，
   否则写只读页 panic。泄漏锚点用的是 `slide_boot_id = &random_table[4].data`
   （可写 `.data`）。

## 如果 select_stack 路线在真机上崩溃

App 里 `FAKE_WAITER_*` 的假 waiter 布局是编译期常量（按 6.x：`task@0x50 / lock@0x58`），
而本机 5.10 的布局是 `tree 0x00 / pi_tree 0x18 / task 0x30 / lock 0x38 /
major_prio 0x40 / prio 0x48 / deadline 0x50`。若 App 崩溃在这里，改用
`multicast_waiter` 路线（它从 profile 读 task/lock 偏移）。本次实测的该路线几何：

```hocon
route {
  multicast_waiter {
    waiter_off = 208      # greq @ S-0x2a0，waiter @ S-0x1d0
    buffer_size = 264     # struct group_source_req 拷贝长度 0x108
    task_offset = 48      # waiter->task
    lock_offset = 56      # waiter->lock
    compact_waiter = 0
  }
}
```

注意：`waiter_off + lock_offset + 8 = 272 > 264`，会触发 App 的边界校验
（说明该路线的缓冲区在 lock 之前就结束了）；此时应把
`route.select_stack.waiter_shift` 的符号从 `-6` 试成 `+6`（App 高位覆盖页可直接改）。

## 导入步骤（手机端）

1. `adb push` 已放好：`/sdcard/Download/ghostlock-nop-an00/{offsets.json,5.10.43.conf}`
2. 打开 GhostLock App → 添加内核 profile
   * 选 **导入 offsets.conf（v2）** → 选 `5.10.43.conf`（推荐）
   * 或选 **导入 offsets.json（v1）** → 选 `offsets.json`
3. 确认状态卡显示 `5.10.43` 且无红色 invalid 字段，再点 **执行**。
4. 需要临时改值时用**参数覆盖页 / 高级配置覆盖页**，不必重装 App。
