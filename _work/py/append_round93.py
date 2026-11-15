#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 93 (thread_pid discovery) to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §93 第 93 轮：`task->pid` 旁路在这颗核上**不成立**（HKIP 读的是 `thread_pid`）

### 93.1 决定性反证

`hkip.h` 的位查询是 `hkip_get_bit(bits, task_pid_nr(task), PID_MAX_DEFAULT)`，
而 5.10 的 `task_pid_nr()` 是 `pid_nr(task_pid(task))`，即
**`task->thread_pid->numbers[PIDTYPE_PID].nr`**，不是 `task_struct.pid`。
所以我们写 `task+0x640` 只改了缓存字段（printk 用的那个），
HKIP 的索引根本没变：

```
L5: pid0-first verdict=1 value=0xffffff8000000001 pid=1
[ghostleaf_01234] UID root escalation!
kernel BUG at .../hkip/critdata.c:156
```

写 pid=1 是刻意选的：pid 1 的 uid/gid 位本该是 1，若索引真的变成了 1，
检查就该放行。结果照样抓人 ⇒ **索引没变**，§60.3/§73 的“pid=0 绕过”
在本机（HarmonyOS 3.0.0 / 5.10.43）**不适用**，只对 nova6 那种核成立。

结论：要拿默认值只能让 `thread_pid->numbers[].nr == 0`，
即把 `task->thread_pid` 指向一个 `nr == 0` 的 `struct pid`（多一次指针写 +
一页 fake `struct pid`），或者走合法置位。

### 93.2 合法置位现状

| 位 | 状态 |
|---|---|
| uid_root_bits | ✅ `unshare(CLONE_NEWUSER)` 点亮（`hkip_compute_uid_root` 把非空 `cap_permitted` 当 root） |
| gid_root_bits | ❌ 需要一次 creds `gid==0` 的 `commit_creds()`；userns 内 `setresgid(0,0,0)` 返 **EINVAL**（没有 gid_map），而交换成功后 victim 手持 `init_cred`（`user_ns = init_user_ns`、全 cap），此时 `S` 命令应当合法、一次把两位都点亮 |

实测样本：`L5 gid commit: uid=254 gid=254 errno_uid=22 errno_gid=22` ⇒ 那一轮
**交换没落地**（uid 还是 65534），所以 EINVAL 是 userns 的，不是 init_cred 的。

⇒ 通关链条定型为：`U` → cred 交换（必须落地）→ `S`（commit 点亮 gid 位）→ `C` 验证。

### 93.3 当前唯一的不确定性：落地率

| 观察 | 数据 |
|---|---|
| 交换落地 | §91 出现 1 次（HKIP uid 抓人）；其后多轮未再复现 |
| 链自身 fault（`+0x1f8`） | 约一半 |
| 干净 miss（uid 65534，不崩） | 约 1/3 |

⇒ 需要“跨重启重复”的扫描才有统计意义；已备 `_work/dev/sweep_gid.ps1`。

### 93.4 本轮代码

| 开关 | 作用 |
|---|---|
| `GLK_HKIP_UNSHARE` | victim 侧 `unshare(CLONE_NEWUSER)`（`U` 命令），点亮 uid 位 |
| `GLK_GID_COMMIT` | 交换后立刻让 victim 发 `S`（setresgid/setresuid），用合法 commit 点亮 gid 位 |
| `GLK_PID0_VALUE` | pid 写的值（低 32 位=pid；兼作 rb 颜色位），默认 `0xffffff8000000000` |
| `GLK_L5_ATTEMPTS` | 同 boot 内重试次数（只在上面的位已点、miss 无害时用） |
'''

s = io.open(P, encoding='utf-8').read()
assert '## §93' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 93')
