#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 92 (unshare route, gid-bit wall) to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §92 第 92 轮：`unshare(CLONE_NEWUSER)` 点亮 uid 位 ⇒ 只剩 **gid 位**

第 91 轮把“写不执行”解决之后，本轮把 HKIP 的两道检查拆开做掉了第一道。

### 92.1 从源码读出的位图语义（决定性）

`include/platform_include/see/hkip.h`：

```c
static inline bool hkip_get_bit(const u8 *bits, size_t pos, size_t max)
{
        if (unlikely(pos >= max)) return false;      /* 越界 ⇒ false，不是默认值 */
        return ((unsigned int)READ_ONCE(bits[pos / 8]) >> (pos % 8)) & 1;
}
static inline bool hkip_get_task_bit(const u8 *bits, struct task_struct *task, bool def)
{
        pid_t pid = task_pid_nr(task);
        if (pid != 0) return hkip_get_bit(bits, pid, PID_MAX_DEFAULT);
        return def;                                   /* 只有 pid==0 才给默认值 */
}
static inline void hkip_set_bit(u8 *bits, size_t pos, size_t max, bool value)
{
        if (hkip_get_bit(bits, pos, max) == value) return;
        if (unlikely(hkip_hvc4(HKIP_HVC_ROWM_SET_BIT, bits, pos, value))) BUG();
}
```

⇒ 位图**只能**通过 HVC 改（EL1 直写就是 ROWM 抓的那件事），
⇒ `pid` 越界只给 `false`，所以“pid 写个离谱值”这条歪路不通，**只有 pid==0 或合法置位**。

### 92.2 合法置位：`unshare(CLONE_NEWUSER)`

`hkip_compute_uid_root()` 把 `!cap_isclear(cap_inheritable/cap_permitted)` 也算 root，
而 userns 里的新 cred 拿满 cap ⇒ `commit_creds()` 时 `hkip_update_xid_root()`
走 HVC 把 **uid_root_bits[pid] 置 1**。

真机（victim 内发 `U` 命令）：

```
L5 unshare: uid=254 rc=0 errno=0        # 254 = 65534 & 0xff，unshare 成功
```

之后 cred 交换若落地，崩溃点从 `critdata.c:156`（uid 检查）**变成 `critdata.c:187`（gid 检查）**：

```
[pid:18364,ghostleaf_01234] kernel BUG at platform_source/see/drivers/hhee/hkip/critdata.c:187!
Internal error: Oops - BUG: f2000800 [#1]
```

⇒ **uid 位已经合法点亮**（这是本轮最重要的确认），剩下的墙就是
`hkip_compute_gid_root()`：`gid==0 || sgid==0 || in_egroup(0)`，
而 `init_cred` 的 gid 就是 0，位却没被更新（因为置换指针不触发 commit）。

### 92.3 通关方案（下一轮）

置换后 victim 手里已是 `init_cred`（uid 0 + 全 cap），因此它**有权**调
`setresgid(0,0,0)` / `setresuid(0,0,0)`：这两个 syscall 走
`prepare_creds() → commit_creds()`，`hkip_update_xid_root()` 会用新 creds
把 **uid 与 gid 两个位一起置上**（HVC，合法）。之后任何 `copy_process()` 都不再抓人。

顺序要求：`U`（点 uid 位）→ cred 交换 → **立刻** `G`（setresgid/setresuid），
中间不能有 fork；一旦中间有 `copy_process()`，gid 检查就会按 92.2 的方式 BUG。

### 92.4 本轮真机统计（`sweep_unshare.ps1`）

| 配置 | 干净样本 | 结果 |
|---|---|---|
| `GLK_HKIP_UNSHARE=1`，1 次写 | 2/5 | `child uid = 65534`（交换没落地，但**不崩**，说明位已点） |
| 同上，panic | 3/5 | `rt_mutex_adjust_prio_chain+0x1f8`（链自身 fault，老问题） |
| 加 `GLK_L5_VERIFY=1`（多 2 次 kread 写） | 0/3 | 三连 panic ⇒ 每多一笔写就多一份 +0x1f8 风险 |

另有 3 次运行在 `PI route done` 后**静默消失**（设备不重启、无 oops）：
这是 `force_sig(SIGKILL)` 形态——说明那一轮交换打到了**不是 victim** 的 task
（`child_task` 判错），或 HKIP 走了只杀不崩的分支。

### 92.5 本轮产物

| 文件 | 内容 |
|---|---|
| `src/core/session/victim_process.cpp` | victim `U` 命令（unshare + errno 回报） |
| `.../cve_2026_43499_backend.cpp` | `GLK_HKIP_UNSHARE`、`GLK_L5_ATTEMPTS`（同 boot 内重试）、`GLK_PID0_FIRST` |
| `_work/dev/l5_unshare.sh` / `sweep_unshare.ps1` | 真机脚本与跨重启扫描 |
'''

s = io.open(P, encoding='utf-8').read()
assert '## §92' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 92')
