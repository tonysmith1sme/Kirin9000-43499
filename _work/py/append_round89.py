#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 89 (Huawei ports survey) to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §89 第 89 轮：华为/HarmonyOS 同族机型调研 —— fake lock 复用假设 + HKIP 的 HVC 表

外部检索（GitHub Search API `CVE-2026-43499` 213 个仓库、`ghostlock+harmonyos`、
`+huawei`、`+kirin`；GitLab API）后写成独立文档：`work/huawei-ports-survey.md`。

### 89.1 最有价值的三份

| 来源 | 为什么 |
|---|---|
| [`zzzxxxxxxxxxx/GhostLock-GOT-W29`](https://github.com/zzzxxxxxxxxxx/GhostLock-GOT-W29) | MatePad Pro 11 / HarmonyOS 4.0 真机 A 路线已 root（`u:r:shell:s0` 不变）；`TECHNICAL.md` 给出 fake lock 槽账本、TIF 缓解、失败率、SELinux 放行点 |
| [`SkipM4/android_kernel_huawei_kirin9000`](https://github.com/SkipM4/android_kernel_huawei_kirin9000) | **Kirin 9000 / HarmonyOS 3.0.0 内核源码**（NOH-AL00），含 `security/hkip_atkinfo`、`check_root`、`hw_root_scan` 与 `hkip_hhee.h` 的 HVC ID 表 |
| [`0ch4/mrx-w09-ghostlock`](https://gitlab.com/0ch4/mrx-w09-ghostlock) | MatePad Pro 10.8 / Kirin 990 / 4.14 完整提权；`METHOD.md` 的 park 窗口与读回自检 |

### 89.2 当前卡点的新解释：fake lock 不能复用

GOT-W29 记录：walk 结束会把 `waiters.root/leftmost` 残留指向本次 waiter，
复用同一 fake lock 槽时，第二笔 `rb_erase` 读到旧节点 ⇒ 写落到别处 / `BUG_ON(w->lock != lock)`。
他们每笔从 `empty_zero_page + n*0x20` 取**新零槽**（128 槽，槽号账本按 boot_id 归零）。

这与我们 §84/§87 的观测完全吻合：**第一笔（`.data`）落地，第二笔（`task+0x800`）
`success=1` 但目标不变、也不崩**。⇒ “slab 页写不进去”这个假设降级，
“fake lock 复用导致写错地址”升为首要假设。

### 89.3 源码侧新事实（Kirin 9000）

* HKIP 在 **EL2**，kernel 只有上传接口；事件 `HHEE_EV_OS_TEXT_OVERWRITE = 0x201`
  即我们打 ROWM 页时看到的 violation 上报。
* HVC ID：`HKIP_HVC_ROWM_SET_BIT = 0xC6001050`（**往 ROWM 位图置位**）、
  `HHEE_PERMISIVE = 0xC9000004`、`HHEE_MONITORLOG_RESET_COUNTERS = 0xC900000C`。
  ⇒ 新的旁路设想：找“把用户参数透传给 HVC”的内核驱动，直接置位/放行，
  不必硬碰 ROWM 页（EL0 不能直接发 HVC，下一站翻
  `platform_source/see/drivers`、`security/kernel_stp`、`security/sop`）。
* `security/check_root/check_root.c`：`setuid/setresuid` 的目标 id `< 10000 且 != 2000`
  时**直接放行**，只有 `>= 10000` 才 `force_sig(SIGKILL)` ⇒ `setresuid(0,0,0)` 不会被华为
  root 检测杀，A 路线在本机没有额外障碍。

### 89.4 A 路线改法（准备中）

不写 `task->cred = &init_cred`（GOT-W29 记录了 `put_cred_rcu → kmem_cache_free` panic），
改为 leaf-zero 清 live cred 的 uid/gid，再 `setresuid(0,0,0)` 走 `prepare_creds/commit_creds`
生成合法 private root cred —— 这正是我们 `do_exit` panic 的根因级修法。

### 89.5 本轮产物

| 文件 | 内容 |
|---|---|
| `work/huawei-ports-survey.md` | 调研全文：仓库表、六条可搬技术、HKIP 源码事实、下一步 |
'''

s = io.open(P, encoding='utf-8').read()
assert '## §89' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 89')
