p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 13.13 找到并修掉了"触发器回归"（本轮最重要的工程结论）

用**设备上 2026-10-31 的旧二进制**做环境对照（干净重启协议，3/3 存活），
再对比当前源码构建的二进制（`GLK_NO_STAMP` 也 3/3 死）⇒ **回归在源码里**。
文件级二分：`git checkout -- src/core/route/select_stack_route.cpp`（退回 HEAD，
丢掉该文件上累积的 +245 行改动）后重编 ⇒ **`GLK_NO_STAMP` 3/3 存活** ✅

⇒ **`select_stack_route.cpp` 里 11-12 那批改动会破坏触发路径**（这也是为什么
之前"同一形状一次 panic 一次 15 轮无事"）。

于是在 **HEAD 之上只重加最小改动**（`_work/py/patch_head_clean.py` +
`patch_head_twopass.py`）：

1. `GLK_SHIFT` 覆盖 `pselect_waiter_shift()`；
2. compact 表加 `GLK_CLEAN`：`tree={pc=1, rb_right=R, rb_left=0}`、`pi_*` 归零、
   `lock=GLK_LOCK_ZERO?零窗口:ashmem槽-8`、`prio=139`；
3. `GLK_TWO_PASS`：第一趟 shift=4（task/lock/prio），第二趟 shift=8
   （`tree_entry` 的 0x00/0x08/0x10 + `pi_tree` 的 0x18/0x20）。

**验证（干净重启协议，每死一次 `adb reboot`）**：

| 段 | 配置 | 结果 |
|---|---|---|
| 1 | `GLK_NO_STAMP` | **2/2 存活** ✅（最小改动没破坏触发） |
| 2 | `GLK_CLEAN + TWO_PASS + LOCK_ZERO + CLEAN_ZEROVAL`（良性写） | **0/3 存活** ❌ |
| 3 | 同上 + `GLK_CLEAN_POISON`（毒值） | **2/2 挂** ✅ 符合预期 |

段 2/3 对照说明：**写确实执行了**（毒值必挂），而良性写也挂 ⇒ 死因在写之后的
链尾。按 §13.5 的字段布局，`lock` 用 .bss 窗口（`0x3d2e808`）时
`owner = *(lock+0x18) = *(0x3d2e820)` 在运行时**未必是 0** ⇒ 链继续进 [10]–[12]
⇒ `get_task_struct(伪指针)` ⇒ panic。

⇒ **唯一剩下的门槛被收敛成一句**：需要一个**运行时确实全零**的
`lock` 窗口（`+0x00` 的 4 字节 / `+0x10` / `+0x18` 全 0），而它的 `+0x08`
就是我们要写的槽。.bss 盲选不可靠（0x3d2e8xx 段显然被别的变量用着了）。

**下一步（明确、便宜）**：把 sweep（`GLK_SWEEP`/`GLK_SWEEP_IDX`，我的备份在
`_work/dev/backup_select_stack_route.cpp`）重加到 HEAD 版上，用
`GLK_LOCK_ZERO` 的等价形式扫 5–10 个 .bss 窗口候选，判据是"存活"（而不是 fault），
每个候选最坏一次重启 ⇒ 找到第一个真正的全零窗口即可。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 13.13 找到并修掉了' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 13.13')
else:
    print('already')
