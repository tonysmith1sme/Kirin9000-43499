p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 15.12 观测面确认全封（用户约束：无 BL 解锁 root、无工程机、无第二台设备）

逐条测试（uid 2000，本机）：

| 通道 | 结果 |
|---|---|
| `/sys/fs/pstore` | Permission denied |
| `/dev/kmsg` | EXISTS 但 Permission denied |
| `/sys/kernel/tracing` | 只有 `README`（0444），events 目录不可见 |
| `/sys/kernel/debug` | 空 |
| `/dev/block/by-name/*` | 全部不可读（含 `bootfail_info`、`dfx`） |
| `logcat -b kernel` | 0 行；`Kernel panic` 关键字 0 命中 |

⇒ **没有任何可用于定位 fault 的通道。**

### 15.13 这一轮的最后一个假设 + 一个坏消息

**假设**：`!child` 臂不写 root ⇒ `rb_leftmost` 保持 0 ⇒ 随后 `rt_mutex_enqueue()`
把我们节点插成 cached leftmost ⇒ 链在 `[9]` 发现 top waiter 变化 ⇒
`wake_up_process(waiter->task)`，而 `task` 指向 payload 页 ⇒ panic。
为此新增 `GLK_TASK_INIT`（把 `task` 指向 `init_task`——它是 `TASK_RUNNING`，
`try_to_wake_up()` 会立即返回）。

**实测**：`GLK_ARM_CHILD + GLK_TASK_INIT + 可写 parent + 可写目标` ⇒ **仍然 DIED** ✗

**坏消息（关键）**：同一发**干净形状控制组**
（`GLK_CLEAN + OWNER_ZERO + LOCK_ZERO + ZEROVAL`）这一轮**也 DIED**，
而它在第 7 轮曾连续 15 次存活（当时带 `GLK_TWO_PASS`）。

⇒ 也就是说：**在不带 `GLK_TWO_PASS` 的当前配置下，连"已知良性"的干净形状也会挂**，
而两次运行之间我并没有改它的逻辑（只加了几个 env 分支）。**没有内核日志就无法
区分"我们的写"与"别处的 fault"，试错已经不能收敛。**

### 15.14 43499 在本机（受限条件下）的最终结论

* 机制侧**已完成**：触发器稳定、盖章落点已量化、写路径的形状与约束已推导、
  `!child` 臂已证明会执行 store、L2b 的消费者（`/dev/uinput`、`/dev/uhid`）已找到；
* 阻塞侧**不可解**：① 唯一满足"三零点"的 4 个 fops 槽对应节点全不可开；
  ② 绕开约束的 `!child` 臂拿不到“存活”的配置；③ 没有日志 ⇒ 无法再定位。
* **结论：在"只有这台设备 + 无 root + 无日志"的条件下，43499 到此为止。**
  重开条件（任一即可）：BL 解锁/工程样机、可读 pstore 或 kmsg 的 build、
  或另一台 pageblock/miscdevice 布局不同的设备。

### 15.15 复用资产（换环境后立刻可用）

* 触发与几何：`GLK_NO_STAMP` / `GLK_POISON_LOCK` / `GLK_POISON`（已实现并可量化）；
* 写形状：`GLK_CLEAN`（固定槽）+ `GLK_ARM_CHILD`（任意目标）两套，含
  `GLK_TARGET_OFF/RAW`、`GLK_PARENT_OFF/RAW`、`GLK_LOCK_ZERO`、`GLK_TASK_INIT`；
* 设备侧：`/dev` 可达性探针（`openprobe`）、`/dev/uinput` 行为探针（`uinp`）、
  92 个 fops 槽清单（`list_all_fops_slots.py`）、109 个邻域全零锚点（`anchors.md`）；
* 测量协议：hash 校验推送（`push_verify.py`）、冷重启协议（`stats2.py`）、
  统计框架（`baseline.py` / `anchor_sweep.py` / `run_env.py`）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 15.12' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 15.12-15.15')
else:
    print('already')
