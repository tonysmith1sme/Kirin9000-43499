p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.16 第 39 轮：干净差分给出确定答案 —— **arm 的 store 根本没落地**

用设计 A（`GLK_CRED_FF`：页内 `0x900` 填 `0xff`，arm 目标 = `task+0x820`，
值 = `page+0x900`）：

```
arm_child pc=ffffff8306f18900  target=ffffff801c7335e0   （= task+0x820 ✓）
witness uid=2000 euid=2000 gid=2000                      ← 期望 4294967295
```

⇒ 若 store 落地，`task->cred` 会指向全 `0xff` 的假 cred，`getuid()` 必为
`0xffffffff`。实际仍是 2000 ⇒ **`!child`（arm）臂的 store 没有执行**。

### 22.17 由此得到的最终图景（本会话的诚实结论）

| 形状 | store 是否被证明 | 依据 |
|---|---|---|
| **clean**（`pc=1, rb_right=R, rb_left=0`） | ✅ 是 | 毒值 R 必崩、良性 R 存活（3/3，pipe 握手后确定性） |
| **arm**（`pc=P, rb_right=0, rb_left=T`） | ❌ **否** | 0xff 差分读数不变；此前的"毒值证明"被 `pc+8` 污染 |

⇒ **43499 的写能力目前只被证明在"clean 形状、目标 ≡ lock+8（页内/静态窗口）"上**；
"任意目标 T"这一臂还没真正跑通。

### 22.18 下一步（明确、单一）

把 arm 臂跑通。已知线索：

* 同一个函数里 `clean` 臂能落地、`arm` 不能 ⇒ 差异只在
  `tree = {pc, right=0, left=T}` 与 `{pc=1, right=R, left=0}`；
* `clean` 臂走的是 `!tmp`（`rb_left == 0`）分支，`arm` 走的是 `!child`
  （`rb_right == 0` 且 `rb_left != 0`）分支；
* 说明问题很可能在 **`!child` 分支之前的 `RB_EMPTY_NODE` 判定或 `rb_leftmost` 调整**——
  值得逐指令对照 `rb_erase+0x0..0xa4` 的两条路径，确认 `!child` 分支是否真被执行
  （用 pstore 的寄存器 dump 对照 `x21`（pc）与 `x19`（child））。

⇒ 在此之前，"改 cred"与 L2b 都无法落地；这一条是通往一切后续的前置。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.16' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.16-22.18')
else:
    print('already')
