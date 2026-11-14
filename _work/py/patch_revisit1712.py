p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.12 第 19 轮：**任意目标写打通**（假顶层 waiter 方案成功）

**方案**：`GLK_FAKE_TOP` —— 在我们页里造第二个 `rt_mutex_waiter`
（`+0xE20`，`lock` 字段指向我们自己的 lock），并把 `waiters.rb_leftmost` 指向它。
`rt_mutex_top_waiter()` 在擦除前后都返回同一个对象 ⇒ 链在 `[9]` 走
"prerequeue == top" 的短路，**不调 `wake_up_process()`**（那个 wake 在本机不可用：
`try_to_wake_up` 读 `*(task+0x9d0)`，而我们能命名的任何 task 该字段都是 0）。

**实测**：

| 配置 | 结果 |
|---|---|
| `CLEAN + TASK_OWNER + ONE_SHOT + FAKE_TOP + ARM_CHILD(TARGET_OFF=uinput)` | **SURVIVED** ✓（arm 首次存活） |
| 同上但 `TARGET_RAW=0xdead…`（毒值目标） | **DIED** ✓ |

⇒ **任意目标 8 字节写成立**：store 真的执行（毒值必崩），合法目标下链干净退出。

### 17.13 顺带发现：`data_alias` 对普通 .data 不可靠

用可读回执验证目标地址时发现：

* `TARGET_OFF=3eeac44`（`sysctl_bootid`）⇒ DIED
* `TARGET_OFF=3704648`（`pid_max`）⇒ DIED
* `TARGET_OFF=36e7178`（`netdev_max_backlog`，普通可写 int）⇒ DIED

⇒ 直接映射别名只对"物理偏移 == 镜像偏移"的页面成立，对普通 .data 会落到
错的物理页（多表现为 fault）。为此新增 `GLK_TARGET_IMAGE`：以
`profile::init_task()`（带 slide 的运行时地址）为锚点换算镜像偏移。

### 17.14 剩下的不稳定：像是"盖章 / 触发"的时序竞争

同一个 arm 配置，有时 SURVIVED、有时死在 `[9]` 的 wake
（`pc = queued_spin_lock_slowpath+0x164`，`lr = try_to_wake_up+0xa74`）。
而假顶层方案在逻辑上是确定性的（`rb_leftmost` 非空 ⇒ 入队不会改写它 ⇒
`prerequeue == top` ⇒ 不 wake），所以出现 wake 说明**那一次的链用的不是我们的锁**
⇒ 即 `waiter->lock` 的盖章与消费者线程的 `sched_setattr` 之间存在竞争：
消费者可能在第二趟盖章之前就跑了。

**下一步（唯一还没试过的方向）**：把消费者线程的启动点挪到**盖章完成之后**
（现有 `GLK_TWO_PASS` 会破坏 pi_tree，所以只需把"两趟 pselect 全部完成"作为
`consumer_go` 的前置条件），使每一次运行的链都用我们页里的锁 ⇒ 去掉这个竞争。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.12' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.12-17.14')
else:
    print('already')
