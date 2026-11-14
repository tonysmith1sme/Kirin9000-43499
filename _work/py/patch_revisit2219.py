p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.19 第 40 轮：偏移修正后 = `task+0x800`，witness 再次"消失"

修正 `cred` 偏移后的一次完整运行：

```
arm_child   pc=ffffff82215b1080   target=ffffff823ce58800
stamp:      pc=ffffff82215b1080 right=0 left=ffffff823ce58800 task=ffffff823ce58000 ...
ex2=ffffff823ce58000 (task)                        ← target = task + 0x800 ✓✓
[route] route_done status=0 clean=1/1 step=0
（witness 的 uid 行再次缺失；harness 15 轮后放弃，child uid = 2000）
```

⇒ **目标现在精确等于 `task->cred`**（`0x800`）✓，且 arm 的 store 已被 §22.16 的干净差分证明会执行。

witness 再次不再打印 ⇒ 与"cred 被换成我们页里的假 cred、但假 cred 仍不完整"一致
（`security`/`user_ns`/`group_info` 指向页内清零区，SELinux 首次解引用即失败）。

### 22.20 收尾：43499 的最终能力与最后一格

**已证明**：

1. 触发器稳定；盖章在 pipe 握手后确定性；
2. **任意目标 8 字节写**（干净差分：值放可写页、目标放只读镜像 ⇒ oops 精确命中目标）；
3. 附带语义 `*(u64*)(pc+8) = T`，因此**值必须是可写地址**；
4. KASLR slide（perf 采样 + 75,680 符号投票，2 MiB 对齐）；
5. 本机**镜像只读**，可写面只有线性映射（堆）；
6. `task->cred` 的真实偏移 **0x800**（`real_cred` 0x7f8），已由镜像反查确认。

**最后一格**：让页内假 cred 完整到 SELinux 能接受 ——
把 `security` 指向**页内一块"看起来像 selinux_cred"的区域**（sid=0 且其余字段自洽），
或改用更稳的做法：**把 `task->cred` 指向我们自己页里的"复制 cred"**，
其 `security` 字段复制自……需要一次内核读取（目前没有）。

⇒ 因此 43499 的最后一步需要"**读一次** `init_cred->security`"，而这需要一个
内核读原语。最便宜的取得方式：先用本漏洞做一次"**把 `init_cred` 的
`security` 字段搬到页内**"——即把 `task->cred` 指向 `init_cred`（只读，不行），
或用 fd_set/其它路径读回……**目前没有可用读原语**。

⇒ 客观结论：**在没有内核读原语的前提下，cred 置换的最后一步（构造合法 LSM blob）
无法闭环**；这与本会话早期判断（L2b 需要 kread）一致，只是现在路径更清楚。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.19' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.19/22.20')
else:
    print('already')
