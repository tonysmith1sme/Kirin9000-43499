#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §65 (round 65): struct ctl_table is __randomize_layout, the slot scan,
and the disproof of the "value class decides the landing" hypothesis."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §65 第 65 轮：`struct ctl_table` 是 `__randomize_layout` —— kread 的偏移必须实测

### 65.1 根因：字段顺序是随机化的

开源树 `include/linux/sysctl.h`：

```c
struct ctl_table {
	const char *procname;		/* Text ID for /proc/sys, or zero */
	void *data;
	int maxlen;
	umode_t mode;
	struct ctl_table *child;
	proc_handler *proc_handler;
	struct ctl_table_poll *poll;
	void *extra1;
	void *extra2;
} __randomize_layout;          /* ← 关键 */
```

`__randomize_layout`（RANDSTRUCT）会在**编译期随机重排字段**，所以
"`data` 在 +0x08、`mode` 在 +0x14"这种 mainline 假设在本机根本不成立 ——
这解释了 §62/§63 里所有"读回时灵时不灵"和"写 +8 却改了 mode"的矛盾。
已知锚点：条目步长 **0x40**（boot_id 的 `mode` slot 与 uuid 的 `mode` slot 相差 0x40），
且 **`maxlen`+`mode` 这一对在条目 +0x08**（写 +0x08 会让 `cat` 变 EACCES）。

### 65.2 槽位扫描（每次写 8 字节，值 = `init_cred` 别名 `0xffffff80037848d0`）

命中 `data` 的话，`boot_id` 会读回 init_cred 的头 16 字节
（`usage=4`、`uid=gid=0`），字符串形如 `04000000-0000-0000-…`；命中 `mode` 则会 EACCES。

| 槽位 | 结果 |
|---|---|
| +0x08 | **MODE_CLOBBERED**（§63 已见，第一次就中） |
| +0x10 | NOCHANGE |
| +0x18 | NOCHANGE（跑了 3 次） |
| +0x20 | NOCHANGE（跑了 3 次） |
| +0x28 | NOCHANGE |
| +0x30 | NOCHANGE |
| +0x38 | NOCHANGE |

⇒ 六个候选槽位都没命中 `data`，而 `+0x00` 只能是 `procname`（改了 /proc 路径就找不到）。
两种可能：**(a)** `data` 就在其中之一，只是这几轮全 miss；**(b)** 条目基址
`0xffffff8003bde6f0` 不是 boot_id 条目的起点（`mode` 在 +0x08 这个锚点也可能只是巧合）。

### 65.3 否证："值的类别决定落地率"

§64 里看起来很有希望的一条规律（V 落在低端线性映射/slab 时能落地、落在 `.data` 时全 miss）
**本轮被否证**：用 o1 的原配置（`V=0xffffff80000000c2`、`T=entry+8`）重跑，
这次直接 **panic**（重启后 `boot_id` 是新的随机 UUID、`mode` 完好）。

⇒ 落地率不是由"值属于哪类内存"决定的，`o1/m1/u1` 的三次成功更像是**低概率下的连续好运**。
这条对 L5 的含义很不妙：`cred` 那一笔必须写 `V = &init_cred`（`.data`），
如果写 `.data` 值的成功率本来就很低，cred 换指针就要靠大量重试。

### 65.4 现状与建议

已经确认的事实：触发确定、盖章偶发命中、命中时链能走到 `rt_mutex_dequeue()`，
但**命中率不稳定且失败会 panic**；task 相对目标至今无法判读（探针在写阶段就崩）。
六轮下来，L5 的四项前置（cred 落地、pid0 落地、task 地址可信、失败不致命）里
只有"触发"是稳的。

下一代建议（按性价比）：

1. **优先做"失败不致命"**：只要 `panic_on_oops` 能被清 0，所有"盖章没命中"就只杀掉进程，
   落地率立刻变成可测量量，后面的迭代才有意义。清 0 本身用 leaf 零写（`|1` 修复后安全），
   目标是 `.data` 的 `panic_on_oops`（image off `0x36fd318`，别名 `0xffffff800377d318`）。
2. **换写原语**：仓库里还有 CVE-2026-98260（`release_task()` 的 `rb_erase`）那条独立原语
   （`work/timer-98260/`）。它不依赖 futex PI 竞争，若能稳定落地，L5 的四项前置会同时解开。
3. 若继续在这条原语上做：先解决"盖章命中率"的可观测性（例如用 `mode` 探针量 20 次，
   得到真实命中率），再谈双写。

### 65.5 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/dev/kread_slot.sh` / `_work/dev/slot_scan.ps1` | 槽位扫描器（值/目标都可注入，自动判 MODE/CONTENT/NOCHANGE） |
| `_work/...` | 槽位扫描与 vlow 否证实验的设备日志 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
