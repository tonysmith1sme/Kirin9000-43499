#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Rewrite README section 8 with the re-directed plan (HKIP-first, 98260 paused)."""
import io

P = r'E:\Kirin9000-43499\README.md'
s = io.open(P, encoding='utf-8').read()

START = '## 8. 卡点与下一步（按代价排序）'
END = '## 9. 复现'
i = s.index(START)
j = s.index(END)

NEW = '''## 8. 卡点与下一步（按代价排序）

> 路线已在 §71 重定：`work/timer-98260/`（CVE-2026-98260）暂停，主攻 43499 + HKIP，
> 按两篇外部资料（nova6 的 GhostLock 移植、京东獬豸 CVE-2025-21479）给出的 HKIP 事实推进。

1. **P0 gid 位（当前唯一硬约束）**：uid 位可以由 `unshare(CLONE_NEWUSER)` 合法点亮
   （`cap_permitted` 全域 ⇒ `commit_creds` 里 HVC 置位，实测不崩不杀），gid 位不行。
   唯一缺口是“**uid=0 但 gid/sgid/egid 全非 0**”的 cred：值写的副作用already 会改
   `init_cred+8`（`gid|suid`），还差打到 `+0x10`（`sgid|euid`）与 `+0x18`（`egid|fsuid`）。
   **下一轮先验这条假设**，它是 L5 的最后一道门。
2. **P1 写入落地**：`.data` 目标见过落地（`boot_id` 的 ctl_table 条目、文件 `mode` 探针），
   但 task 相对目标从未落地；`GLK_ORDERED` 会把链推到 `rb_erase` 然后崩。
   `value` 臂不崩也不落地、`leaf` 臂 4/4 崩 ⇒ 需要一条能“看”落地的判据（§65 记录了几次尝试）。
3. **P2 slide 通道换成 tracefs**：`tracing_on`(0666)、
   `events/sched/sched_blocked_reason/enable`(0666)、`per_cpu/*/trace_pipe_raw`(世界可读)
   在本机都可用（§71.6），比 perf 投票硬（后者有时给出 2 个候选）。
4. **P3 每个新任务都要重新置 pid0**：参考实现的做法（文件握手让父进程按请求重置）；
   我们的 L5 只要求单个长驻进程，暂时不需要。
5. **P4 页归属（L4）**：43499 与 98260 共用这个前置。98260 那边已把
   “phase 3 丢弃 → 页回 order-1 UNMOVABLE 链表 → `new_slab()` 抓取”推到最后只剩
   pageblock 标签不可观测（§70）。

'''
s = s[:i] + NEW + s[j:]
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('README section 8 rewritten')
