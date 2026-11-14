p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.6 标定结果与**由此得到的重要结论**

对 `empty_zero_page`（本应必然可写）做 `GLK_SLIDE_ADJ = +2M / −2M / +4M / −4M`
四发标定，**全部 DIED**。

结合下面这组对照：

| 目标 | 类型 | 结果 |
|---|---|---|
| `0xdead…`（非映射） | — | DIED（写执行） |
| `base+0xE60`（payload 页，**线性映射**） | 堆 | **SURVIVED** ✓ |
| `sysctl_bootid` / `pid_max` / `uinput_misc.fops` / `empty_zero_page`（**内核镜像内**） | 镜像 | 全部 "write to read-only memory" |

⇒ 本机（HarmonyOS 3.0 / 5.10.43）的**内核镜像映射基本是只读的**，
**可写的只有线性映射（直接映射区）里的页**。

这不是 slide 的问题（否则不可能连 `empty_zero_page` 都只读、也不可能
`base+0xE60` 稳稳存活）。

### 22.7 战略含义：目标必须改成**堆对象**

这条结论直接改写 L2b 的方案：

* 参照流程打的是 `misc.fops`（镜像里的 `.data.rel.ro`）——**在我们这台机上不可写** ✗；
* 我们能写的是**堆页**，而我们恰好已经掌握两个**确定的堆地址**：
  1. `base` —— payload 页（线性映射、可写、内容我们完全控制）；
  2. `task_struct` —— `attack::perf_find_task()` 直接泄漏（`race.owner_task`）。

⇒ **最直接的提权路线变成"改自己的 cred 指针"**：

1. 在 payload 页里构造一个**假 cred**（`usage` 大、`uid/gid=0`、`cap_*` 全满、
   `security` 指向页内一块清零的 LSM blob）；
2. 用本漏洞的 8 字节写把 `task->cred` / `task->real_cred` 指向这个假 cred；
3. `getuid()` 应立即为 0；随后 `setuid(0)`（`cap_task_fix_setuid` 恒返 0）巩固。

这条路**完全绕开内核镜像**（不需要 slide、不需要 `misc.fops`、不需要 configfs 台），
而且两个地址都已在我们手上。

### 22.8 下一步（全新方向，明确）

1. 从 profile 取出 `task_struct` 里 `cred` / `real_cred` 的偏移；
2. 在 payload 页里按 `struct cred` 布局构造假 cred（页内偏移固定、地址 `base+X`）；
3. `GLK_TARGET_PAGE_OFF` 只能打页内，因此新增 `GLK_TARGET_TASK_CRED=1`：
   目标 = `race.owner_task + cred_off`，值 = `parent`（= `base + 假cred偏移`）；
4. 验证：`getuid()` / `id` 是否变成 0。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.6' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.6-22.8')
else:
    print('already')
