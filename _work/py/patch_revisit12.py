p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 12. 第 5 轮：**拿到第一个在本机稳定不崩的盖章形状**（2026-11-14 02:0x–02:1x）

### 12.1 先修了一个会骗人的测量问题

`adb push` 在设备 panic 前后会**留下哈希不符的残文件**（同尺寸、内容不同），
于是"二进制 rc=0 且零输出"被当成一次真实运行——**它其实根本没跑**。
所有实验现在走 `_work/py/push_verify.py`：push → `sha256sum` 与本地比对 → 同一次
adb 会话里立刻运行。之前 02:04–02:10 之间"no-stamp 也 panic"的结论是**错的**。

### 12.2 触发层：稳定

`GLK_NO_STAMP=1`（完全不盖章，只跑 pselect + CMP_REQUEUE_PI/EDEADLK 回滚 +
链入口）：**15/15 轮全部返回、设备未重启**（日志 36875 B，`route failed` ×15）。
⇒ 触发与链入口在本机是**可重复、不 panic** 的。

### 12.3 干净形状：稳定（首次）

`GLK_CLEAN`（`tree = {pc=1, rb_right=R, rb_left=0}`，`lock = T-8` 落在全零窗口，
`pi_tree` 全零，`prio=139`，`R` = 可写全零窗口）：

| 配置 | 轮数 | 结果 |
|---|---|---|
| `GLK_CLEAN=1 GLK_CLEAR_PANIC=1`（mode=Zero，T=零窗口+8） | 15 | **全部存活，未重启** |
| `GLK_CLEAN=1 GLK_CLEAR_PANIC=1`（T = `ashmem_misc.fops` 槽，R = `fake_fops`） | 15 | **全部存活，未重启** |
| `GLK_CLEAN=1`（mode=Credential，同上目标） | 4 | **全部存活，未重启**，但报 `PI route did not produce a verified write` |

⇒ 写路径**已经稳定**（这是之前所有轮次都没做到的）；`rt_mutex_dequeue()` 之后的
`rt_mutex_enqueue()` 在"root 被写成黑色 R、R 的子树为 0、走右支不更新 rb_leftmost"
的配置下不再炸。

### 12.4 现在缺的只有"落地验证"

* 框架的 oracle 是"子进程 uid"（`verify_w2_stage`），看不到"8 字节写是否落地"；
* 天然可读的目标（`sysctl_bootid`、`kptr_restrict`、`panic_on_oops` …）全部过不了
  "邻域全零"这条：写地址必须是 `lock+8`，于是 `*(u32*)(T-8)`（trylock）、
  `*(u64*)(T+8)`（rb_leftmost）、`*(u64*)(T+0x10)`（owner）都必须是 0，
  而可读变量的邻居几乎都是别的变量；
* 系统枚举了 400 个可读 sysctl，镜像里邻域全零的只有 3 个
  （`netdev_max_backlog` / `netdev_tstamp_prequeue` / `netdev_rss_key`），
  但它们的邻居在**运行时**分别是 `rfs_needed`(可能 1)、`rfs_cpu_mask`、
  `ptype_all`（list_head 自指，必然非 0）⇒ 仍需另找验证手段。

**下一轮的唯一任务**：给写路径做一个"落地判据"。三个候选：
1. **行为判据**：T = `ashmem_misc.fops`，写完后 `open("/dev/ashmem")` 走
   `file->f_op`，用 `errno`/耗时/`read()` 返回值区分（最贴近 L2b，不需要可读内存）；
2. **重复写搭表**：既然形状稳定，把 8 字节写重复 N 次，在已知可写 .data
   （例如 `ashmem_misc` 附近的零区）里逐字拼出一张最小 fops 表，再用行为判据验证；
3. **故障判据**：把 `R` 改成非映射地址 ⇒ 若写路径真的执行到 `R->__rb_parent_color`
   就必然 fault/重启；反之说明链没走到我们的节点（用一次重启换一个"是否命中"的答案）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 12. 第 5 轮' not in s:
    if anchor in s:
        s = s.replace(anchor, add + anchor, 1)
    else:
        s = s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §12')
else:
    print('already')
