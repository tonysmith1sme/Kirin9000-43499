p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.9 第 35 轮：cred 路线的两个"非写"障碍

跑 `GLK_TARGET_TASK_CRED=1` 的完整日志暴露了两件与"写"无关的事：

```
pselect post-select attempt=1/1 compact=1 +200ms ret=0
pselect route done calls=1 success=0 status=2 clean=1/1 step=33 errno=0
[route] route_done status=2 ... calls=1 success=0
PI route did not produce a verified write
W2: cred attempt 15 route failed; backing off
child uid = 2000
```

1. **`GLK_DRIVE` 下 `consumer_success` 永远是 0**
   （drive 走 `futex_lock_pi`，返回 -1 时不计成功）⇒ route 判定失败（step=33）⇒
   harness 认为"没写成功"⇒ W2 重试 15 轮后放弃。
   **但只要写真的落到 `task->cred`，uid 就该已经变 0** —— 结果是 2000 ⇒ 写没生效（或假 cred 不对）。
2. **该配置下 `arm_child ...` 诊断行没有出现** ⇒ `arm_child` 分支没进，
   即这次运行的 fd_set 并不是按 arm 形状盖的（与之前能打出该行的运行不一致）。

⇒ 这两条都是**参数/簿记**问题，不是写原语问题。下一步很具体：

* 让 route 的成败判据在 `GLK_DRIVE` 下改为"`consumer_calls > 0` 即视为已驱动"，
  这样 W2 不会因为 success=0 而回退 15 轮；
* 排查为什么该配置下 arm 分支没生效（打印所有 `GLK_*` 是否真的进到进程里）；
* 然后再看 `getuid()`。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.9' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.9')
else:
    print('already')
