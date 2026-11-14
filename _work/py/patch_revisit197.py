p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 19.7 静态分析结果（重要，且推翻 §19.5 的"命中"判断）

反汇编 `__arm64_sys_rt_sigreturn`（镜像偏移 `0x91fd4`，栈帧 **0x230**）后，
调用点清清楚楚：

```
0x92800  mov  w2, #0x200          ; size = 512
0x92804  add  x0, sp, #0x10       ; dst = sp + 0x10   ← fpsimd 局部变量
0x9280c  bl   __arch_copy_from_user
0x92900  bl   fpsimd_update_current_state
```

⇒ **512 字节的目标是 `sp + 0x10`，位于 sigreturn 那个浅帧里**（0x230 帧内的
`0x10..0x210`）。

而受害 waiter 在 **futex 路径的更深帧**里（`__arm64_sys_futex → do_futex →
futex_lock_pi/requeue_pi → rt_mutex_*`）。

⇒ **sigreturn 的拷贝区比 futex 的 waiter 帧"浅"整整一串调用帧**，两者大概率**不重叠**。
因此 §19.5 里把 `AT=0/8` 的软锁死解释为"拷贝覆盖到 waiter"**是不成立的**：
那次锁死更可能是**踩坏了别的栈数据**（futex/调度相关的帧）。

### 19.8 由此得到的结论

1. `rt_sigreturn` 的盖章**深度是固定的、且偏浅**，无法直接充当"往 futex waiter
   帧里灌数据"的手段（除非让受害帧变得更浅，或换一个走更深路径的 syscall）；
2. 参照流程的 L3 更可能是**用它来布置载荷/伪帧**（其文本也把 fd_set 布荷放在
   L2' 之后），而不是用 fpsimd 去盖 futex waiter；
3. 所以**盖章仍应回到 fd_set（pselect）那条路**，把力气放在提高它的命中率上，
   而不是继续扫 sigreturn 的偏移（那 8 次扫描的失败现在有了合理解释）。

**建议的下一步**：
* 保持 sigreturn 模块（它对"载荷持久化/伪帧"仍有用）；
* 回到 pselect 命中率：把消费者改成"每轮只打一发、并让它的 syscall 落在
  pselect 阻塞窗口内"（已有 `GLK_ONE_CALL`），配合多次 attempt（`GLK_ONE_SHOT` 关掉），
  用 boot_id 判据统计多少次 attempt 里能命中一次；
* 一旦命中率足够（例��� ≥50%），就走已验证的判据链到 L2b。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 19.7' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 19.7/19.8')
else:
    print('already')
