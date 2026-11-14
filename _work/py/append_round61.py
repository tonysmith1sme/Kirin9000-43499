#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §61 (round 61): ORDERED shape matrix, the disassembly of
rt_mutex_adjust_prio_chain+0x1f8, and the chwalk/requeue source analysis."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §61 第 61 轮：为什么 25 次写都没落地 —— 链在 `waiter->lock` 上就断了

### 61.1 结论速览

1. `GLK_ORDERED=1` 的所有变体都在**同一条指令**上死：
   `rt_mutex_adjust_prio_chain+0x1f8` 的 `ldar w8, [x25]`，而
   `x25 = *(x27+0x38)` 是一个**用户态范围**的指针（ESR `0x96000004`，
   “address between user and kernel address ranges”，pstate `+PAN`）。
2. 反汇编定位到 `+0x1e8..+0x1fc`：
   ```
   +0x1e8  ldr  x25, [x27, #0x38]     ; x25 = waiter->lock（compact waiter 的 +0x38）
   +0x1ec  ldar w8, [x20]             ; get_task_struct(x20) 的引用计数 +1
   +0x1f0  add  w8, w8, #1
   +0x1f4  str  w8, [x20]
   +0x1f8  ldar w8, [x25]             ; ← fault：raw_spin_trylock(&lock->wait_lock)
   ```
   ⇒ **链确实跑到了我们伪造的 waiter**（否则不会读 `+0x38`），但
   `waiter->lock` 这一格**没有被盖章**，里面留着**已释放栈帧里的用户态残留**
   （pselect 的 `fd_set __user *` 之类），于是 `raw_spin_trylock` 在 PAN 下 abort。
3. 盖章窗口只覆盖了 waiter 的 `0x00–0x30`（`tree_entry`/`pi_tree`/`task`）与 `0x40` 以后，
   **恰好漏掉 `0x38`**：5 word/组 × 3 组 = 15 槽，`global_word = shift + 2 + off/8`，
   `off=0x38` → word 9，落在**第二组（out 集）**，而三组在内核栈上是三个独立缓冲，
   相对偏移与第一组不一致。
4. 顺带确认了 `chwalk` 语义（决定了链到底会不会走到 `rt_mutex_dequeue()`）：
   `__rt_mutex_start_proxy_lock`（`CMP_REQUEUE_PI` 走这里）在
   `CONFIG_HW_FUTEX_PI && is_hw_futex_pi_enabled()` 时用 `RT_MUTEX_MIN_CHAINWALK`，
   否则 `RT_MUTEX_FULL_CHAINWALK`；`rt_mutex_adjust_prio_chain` 里
   `detect_deadlock = (chwalk == FULL)`，而**只有 `requeue == true` 才会执行
   `rt_mutex_dequeue()`（rtmutex.c:680）**。全检测模式（FULL）下代码在
   rtmutex.c:624-629 明确写着“不做任何 requeue 操作”，直接走 `!requeue` 分支。

### 61.2 本轮真机实验（全部 `GLK_CLEAN+OWNER_ZERO+RELEASE_PIPE+FAKE_TOP+ONE_CALL+NO_FALLBACK+TASK_OWNER+ONE_SHOT+DRIVE+ARM_CHILD`，`T = ffffff8003f6ac44`，判据 `boot_id`）

| cell | 变化 | 结果 |
|---|---|---|
| m2 | 去掉 `ONE_SHOT`/`ONE_CALL` | `NOCHANGE`，进程在 T+1717ms 就死了（链路尾巴） |
| m3 | `ORDERED` + `LOCK_ZEROPAGE` | panic（同一条 `+0x1f8`，野指针 `0x23d9a461c0f700`） |
| m4 | `ORDERED` + `OWNER_INIT` | panic（同上） |
| m5 | `ORDERED` + `NO_LOCK` | panic（同上）⇒ 不盖章 `0x38` 时，残留值本身就是用户态指针 |
| sn1 | `GLK_SHIFT=-1` | `NOCHANGE`，T+2025ms 早死 |
| s0 | `GLK_SHIFT=0` | `NOCHANGE`，跑满 12s（2 次 attempt 全跑完） |
| s2 | `GLK_SHIFT=2` | panic |
| s4 | `GLK_SHIFT=4` | panic |
| s8 | `GLK_SHIFT=8` | `NOCHANGE`，跑满 10.7s |

累计：§59 那一次成功之后，**25 次写 0 落地**。而 §59 自身是同形状 2 次里中 1 次
（B 中、D 未中，见 §59.2），说明命中依赖“已释放栈帧的残留内容”，不是稳定几何。

### 61.3 新发现的硬约束：内存压力会伪装成“写没落地”

`MemFree` 掉到 ~250 MB 以下时，`attack_write` 会在 **post-spray settle 的 500 ms 内**被 OOM 杀掉
（日志停在 `heap spray done`，没有 `post-spray settle ok`），看起来像“写没落地”。
冷启后 `MemFree ≈ 2.9 GB` 时全部能跑满。**以后每批实验前要么冷启，要么先确认 `MemFree > 1 GB`。**

### 61.4 为什么“链跑到 waiter”还不够

三组 `fd_set` 在 `core_sys_select()` 的内核栈上各自是一块独立缓冲，栈帧里三者的相对位置
**不是等距**的。exploit 目前假设“三组连续、等距 5 word”，`waiter->lock`(0x38) 落在第二组，
于是它的落点比第一组偏了整整一格以上 —— 这正好解释了：
* `0x00–0x30`（第一组）盖章成功 ⇒ 链读到了我们的 `tree/pi_tree/task`；
* `0x38`（第二组）盖章失败 ⇒ `waiter->lock` 是残留的用户态指针 ⇒ `raw_spin_trylock` PAN。

下一步要么把 `0x38` 挪回第一组（`GLK_SHIFT` 往负方向、让 `0x38` → word ≤ 6），
要么在一次 pselect 里做**两组不同 shift 的盖章**（`GLK_TWO_PASS` 目前第二遍用 shift 8，
应当改成“让 0x38 落进已验证过的那一组”的 shift）。

### 61.5 下一步（按优先级）

1. **让 `0x38` 盖章**：先算出 `shift` 使 `0x38 → word ≤ 6`（即 `shift ≤ -3`），
   再 sweep `shift = -3, -4, -5, -6`；判据用“是否 panic”而不是 `boot_id`
   （panic 说明链又跑到了 waiter，不 panic 说明 windows 全错）。
2. **`GLK_TWO_PASS` 改造**：第二遍不要固定 `shift=8`，改成“补盖章 0x38 所在组”。
3. 一旦 `+0x1f8` 不再 fault，链就能走到 `rt_mutex_dequeue()`（rtmutex.c:680），
   那时的写才真正发生，再用 `boot_id` 判落地。
4. 落地稳定后回到 `GLK_L5`（§60）：pid0 → cred=init_cred → victim 报 uid 0。

### 61.6 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/py/dump_win.py` | 按 image offset 打印任意窗口的反汇编（`llvm-objdump` + `kernel_image.elf`） |
| `_work/dev/mx_one.sh` / `mx_cell.ps1` | 矩阵单元驱动（整串 env 注入 + panic/重启自愈 + 判决落盘） |
| `_work/matrix.log` | 各单元判决（`CELL <tag> rc/NOCHANGE/LANDED last=T+...`） |
| `_work/pstore_m4.txt` / `_work/pstore_m5.txt` | 两次 ORDERED 变体 panic 的完整 ramoops |
| `_work/mx_m3.log` / `mx_m4.log` / `mx_m5.log` | 对应运行的 app 日志 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
