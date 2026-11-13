p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 13.7 候选扫描与"触发器本身的偶发 panic"（本轮最后一段）

给 `select_stack_route` 加了 `GLK_SWEEP`（每个 attempt 换一个候选 .data 偏移，
配 `GLK_CLEAN_POISON` 当判据：fault ⇒ 该候选的 `wait_lock` 为 0、擦除真的执行）
+ `GLK_SWEEP_IDX` 用环境变量自身当计数器（不新增全局）。

上机结果：

| 运行 | 内容 | 结果 |
|---|---|---|
| sweep#1 | 15 个候选（kobj_sysfs_ops 持有者、bpf_*、functions_type、extensions_*…） | 前 7 次执行全部"无 fault"，**第 8 次堆喷阶段确定性死亡** |
| sweep#2 | 同上 | **同样死在第 8 次堆喷** ⇒ 确定性 |
| 单候选 `3ad8470` | 15 次全用同一候选 | `setups=0`：**第一次堆喷就死，路由根本没启动** |

⇒ 两条结论：
1. 前 7 个候选**不是有效锚点**（`wait_lock` 非 0，链在 trylock 自旋）；
2. 更关键：**触发/堆喷阶段本身会偶发 panic**（这次 1 次即死，之前
   `GLK_NO_STAMP` 又能连续 15 次无事）⇒ 任何 A/B 判据都被这个噪声淹没。

也就是说：**写机制已经证明是活的**（§13.4-A 的 poison fault），现在卡的是
**触发器的稳定性**，而不是写路径。这和 98260 撞的是同一堵墙——**观测面**：
拿不到 dmesg/pstore 就看不出那 1/1..1/8 的 panic 发生在哪个函数。

### 13.8 留给下一轮的工具

* `GLK_TWO_PASS` + `GLK_SHIFT`：两趟盖章，让 `tree_entry` 真正被写下（**关键修复**）；
* `GLK_CLEAN`：`pc=1 / rb_right=R / rb_left=0` + 零窗口 lock 的干净形状；
* `GLK_CLEAN_POISON`：把 R 换成非映射地址 ⇒ fault 即"擦除执行"的判据；
* `GLK_SWEEP` / `GLK_SWEEP_IDX`：按 attempt 轮换候选锚点（含取模回绕）；
* `_work/py/push_verify.py` / `run_*.py`：push→sha256 校验→同会话运行（防落盘残文件）；
* `_work/py/find_fops_slot.py` / `find_triggerable.py`：从镜像里筛"邻域全零"的
  指针槽（109 个）与"看起来可触发"的子集（13 个）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 13.7 候选扫描' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 13.7/13.8')
else:
    print('already')
