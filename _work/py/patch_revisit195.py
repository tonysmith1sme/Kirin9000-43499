p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 19.5 第 24 轮：偏移已经收窄到低区间

用 `GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_AT=i` 做单点探测，判定改成三类：

| 现场 | 含义 |
|---|---|
| **SURVIVED** | 形状命中、链干净退出（我们要的结果） |
| **`glkZ` 软锁死 / hungtask** | 拷贝**覆盖到了** waiter，但铺进去的形状错位 ⇒ 自旋 |
| **NULL fault（fast panic）** | 没覆盖到 waiter（`waiter->lock` 仍为 0） |

实测：

* `AT=8` ⇒ **`watchdog: BUG: soft lockup - CPU#4 stuck ... [glkZ]`** → hungtask panic
  ⇒ **命中**（与之前 fill-lock 的确认命中同类）；
* `AT=0` ⇒ 同类现场 ⇒ 也覆盖到了。

⇒ 结论：**512B 拷贝确实覆盖 waiter 帧，偏移落在 vregs 低区间（≲8 个字 = 64 B）**，
剩下的是把 11 字形状对齐到准确下标，让"覆盖但不自旋"变成"覆盖且干净"。

### 19.6 操作层面的现实（必须记录）

* 每次未命中/错位都会触发 **watchdog 软锁死 → hungtask panic → 重启**，
  单次成本 ~2–3 分钟，且连续 panic 会让设备退化；
* `adb push` 与重启过程竞争会产生 `hash-mismatch`（该次运行是空操作）；
* PowerShell 内联 `adb shell` 里的 `$(...)` 会被本地解释 ⇒ 探测脚本必须**落成 .sh 再 push**
  （已有 `_work/dev/sigone.sh`）。

⇒ 剩余扫描应作为**一批受控运行**执行：
`python _work/py/sigsweep.py 0 2 4 6`（步长 2 字，含校验推送与 boot_id 判定），
命中即停；两批之间让设备冷却。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 19.5' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 19.5/19.6')
else:
    print('already')
