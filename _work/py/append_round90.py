#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 90 (code batch: zero windows + TIF fix + A route + SELinux) to the log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §90 第 90 轮：按调研结论把代码改完（零槽轮转 / TIF 缓解 / A 路线 / SELinux 通道）

用户要求“先把所有代码改动做完再上机测试”，本轮只改代码 + 本地验证，不动设备。

### 90.1 `select_stack_route.cpp`：每笔写一个新零窗

`take_zero_window()` / `take_zero_window_alias()`：

* 从 `empty_zero_page`（镜像偏移 `0x03d27000`）切 **128 个 0x20 窗口**，一笔写取一个，
  与 GOT-W29 的 `empty_zero_page + n*0x20` 完全同构（0x20 正好覆盖
  `wait_lock / waiters.rb_root / rb_leftmost / owner`）。
* 账本 `GLK_SLOT_FILE`（默认 `/data/local/tmp/gl.slot`）写 `<btime> <next>`，
  **用 `/proc/stat` 的 btime 而不是 boot_id 作 boot 标识**——oracle 路径会把
  boot_id 的 `data` 指针重定向，boot_id 不再可信。
* 进程内计数器只增不减：账本不可写时损失跨进程安全，但**永不发同一个窗口**。
* 耗尽返回 0，route 记 `step=36 / ENOSPC` 并**拒绝走链**（回绕就是
  `BUG_ON(w->lock != lock)`）。

开关：`GLK_LOCK_ZEROSLOT`（锁窗口）、`GLK_R_ZEROSLOT`（`GLK_CLEAN_SAFE_R` 的 R 节点）。
`prepare()` 与 execute 的重试分支都会在耗尽时 `fail(36, ENOSPC)`。

### 90.2 `GLK_TIF_FIX`：载体前的 TIF 缓解

`apply_tif_fix()` = 触 FPU → `sched_yield` → 触 FPU，然后**立刻**进载体 syscall
（`pselect`）。放在 `pselect pre-select` 日志之后、`errno = 0` 之前，
中间不再有任何进内核的操作。对应 GOT-W29 “不缓解时 `do_notify_resume`/`schedule`
的帧把 `waiter->lock`（W+0x38）写成残留 LR”。

### 90.3 `GLK_LEAF_ZERO`：补上叶形零写臂

原来 select 路由只能表达“值臂”，叶形（`*(T)=0`）只在 compact/其它路径出现。
新分支把三词盖章改成 `{pc=(T-8)|1, right=0, left=0}`，即 GOT-W29 的 leaf 形状，
只写目标本身；因为父节点是从 `pc` 解出来的，**打偏就 fault 而不是写错地方**，
所以保持 opt-in。

### 90.4 `GLK_A_ROUTE`：合法 private root cred（A 路线）

顺序：`kread64(child_task + cred_off)` 取 cred 指针 → 4 次叶形零写清
`cred+0x04/0x0c/0x14/0x1c`（uid/gid、suid/sgid、euid/egid、fsuid/fsgid）→
给 victim 发新命令 `S` → victim `setresuid(0,0,0)` + `setresgid(0,0,0)`
→ 回读 `uid/gid/两个 errno`，打印 `LEGAL ROOT` 或 `not root`。

victim 协议新增 `S`（`victim_process.cpp`）：报告
`(uid & 0xff) | (gid & 0xff) << 8 | (errno_uid & 0xff) << 16 | (errno_gid & 0xff) << 24`，
并打一行 `victim S: setresuid rc=… errno=…`。

### 90.5 `GLK_SELINUX_RELAX`：运行期放行通道

叶形零写 `selinux_state + GLK_SELINUX_OFF`（默认 `0x03ebb068 + 2`，即
`initialized`），随后按 GOT-W29 的判据用 **写操作的 errno** 判断窗口
（探针 `/data/misc/gl_selinux_probe`：`EACCES` = 仍在 enforcing、
`EPERM`/成功 = 窗口已开）。注意本块位于 cred 写之前，它验证的是
**零写通道 + errno 判据**，不是“提权后放行”的最终形态；真机确认后再搬到
`VICTIM IS uid 0` 之后。

### 90.6 L5 默认接线

`GLK_L5` 块开头默认 `setenv(GLK_LOCK_ZEROSLOT=1)`、`GLK_TIF_FIX=1`
（`GLK_CLEAN_SAFE_R` 时再加 `GLK_R_ZEROSLOT=1`）；
`GLK_NO_ZEROSLOT` / `GLK_NO_TIF_FIX` 保留旧行为做 A/B，
`GLK_SLOT_RESET` 手动清账本。

### 90.7 本地验证（真机门禁待插机）

| 项 | 结果 |
|---|---|
| NDK 编译 | ✅ `build/native/ghostlock` 1084224 B，**0 warning** |
| `cmp_disasm` 6 个在场函数 | 指令数/形状全同，仅**注解地址**位移（waiter_thread 5、consumer_thread 3、run_main_route_threads 4、do_kernel5_fake_lock_route 4）；`owner_thread`/`do_one_write` **strict IDENTICAL** |
| `multicast_owner_worker` / `multicast_waiter_worker` | 基线自比也 MISSING ⇒ 既有问题，非本轮引入 |
| 主机单测 | ⛔ 本机无 `make`，未跑（记录为门禁缺口） |

### 90.8 真机脚本（插上即跑）

| 脚本 | 用途 |
|---|---|
| `_work/dev/l5_round90.sh` | 主路径：零槽 + TIF + `GLK_CRED_RB`，看 `zero window index=N` 是否逐笔递增、`STORE EXECUTED` 是否出现 |
| `_work/dev/l5_a_route.sh` | A 路线：`L5 a:` / `victim S:` / `LEGAL ROOT` |
| `_work/dev/l5_selinux.sh` | SELinux 通道：`L5 selinux: probe … errno=` |
'''

s = io.open(P, encoding='utf-8').read()
assert '## §90' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 90')
