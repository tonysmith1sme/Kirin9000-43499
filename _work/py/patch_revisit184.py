p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 18.4 第 22 轮：偏移扫描遇到操作层面的阻碍（记录，未完成）

新增两个扫描旋钮：

* `GLK_SIGRETURN_FILL_RANGE=lo:hi` —— 只把 `vregs[lo..hi)` 填成页锁，其余留 0；
* `GLK_SIGRETURN_AT=i` —— 把完整的 11 字 waiter 形状铺到 `vregs[i..i+11)`
  （`pc=1`、`rb_right=R`、`rb_left=0`、`task=<真实 owner>`、`lock=<页锁>`、`prio=139`）。
  命中 ⇒ 擦除正常、运行存活；未命中 ⇒ `waiter->lock=0` ⇒ NULL fault。

**实测受阻的原因（不是内核问题）**：

1. 每次 panic 后设备重启，`adb push` 与启动过程竞争 ⇒ **连续多次 `hash-mismatch`**
   （推送的二进制与本地 sha256 不一致 ⇒ 该次运行是空操作，结论无效）；
2. pstore 的新鲜度判据不可靠：我们自己的 `sigreturn ... range/at` 打印**没有**出现在
   pstore 里（panic 时环形缓冲未落盘），而 `soft lockup` 计数在跨 boot 累积到 12–20 条，
   无法判断某条日志属于哪一次运行。

**因此需要先把测量通道修好，再继续扫描**，具体做法：

* 推送后**必须**在同一个 adb 会话里 `sha256sum` 校验（`bisect2.py` 已有
  `push_verify()`，但 `run_env.py` 没有；统一改用前者）；
* 判定改用**运行本身的存活性**（SURVIVED/DIED 来自 boot_id 对比，不依赖 pstore）；
* 由于 `vregs` 是 16 字节对齐的，`waiter+0x00` 只能落在 4 种 residue 上 ⇒
  粗扫步长取 2 个字（16 字节）即可，最多 32 次、预期 ~10 次命中。

### 18.5 本轮的净产出

* **`sigreturn` 盖章机制已验证可用**（基线存活 / fill-lock 载荷导致 futex spinlock
  软锁死 ⇒ 拷贝覆盖到 waiter 帧且被内核消费）；
* 三个扫描旋钮（FILL_RANGE / AT / POISON）与独立的 `bisect2.py`（含校验推送、
  boot_id 对比）都已就位；
* 唯一剩下的是"哪个 vregs 下标对应 `waiter+0x00`"这一件测量工作。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 18.4' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 18.4/18.5')
else:
    print('already')
