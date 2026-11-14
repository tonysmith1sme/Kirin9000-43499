p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.4 第 28 轮：perf 取 slide 已实现（采样正常），但地址还没对上

实现内容：

* `perf_kaslr_slide_probe()`：`PERF_TYPE_SOFTWARE`/`CPU_CLOCK`、`exclude_user=1`，
  采样 `PERF_SAMPLE_IP`；**IP 需要还原 tag**（`ip |= 0x0f << 56`，
  与 `perf_find_task()` 的注释一致）；内核地址范围要放宽到
  `0xffffff80_00000000 .. 0xffffffff_00000000`（本机 KASLR 会把 text 推到
  `0xffffffe4…`，原来的 `0xffffffc0..0xffffffd0` 太窄，导致 `samples=0`）；
* 投票：把 `ip - base - fn_start` **向下取整到 2 MiB**（KASLR 粒度）后再计数，
  否则每个采样都投给略有不同的值（实测加了取整后 128/128 一致）；
* `GLK_TARGET_IMAGE` 改为 `kImageTextBase + slide + off`。

实测：

| 项 | 结果 |
|---|---|
| ring 采样 | `events=936 samples=936`，IP 形如 `0xffffffe1059741b0` ✓ |
| 投票 | `votes=128 best=0x20f3400000`（2 MiB 对齐 ✓） |
| 打 `uinput_misc.fops` | **SURVIVED**（链走完） |
| 打 `netdev_max_backlog`（可读回执） | DIED |
| 打 `sysctl_bootid`（可读回执） | SURVIVED，但 **boot_id 未变** |

⇒ 写入**机制**已经被毒值实验证明（写向 `0xdead…` 必崩），
所以现在的问题**只在地址**：slide 或偏移还差一点（最可能是 slide 差了 2 MiB 的整数倍，
或采样到的 IP 属于另一个映射）。

### 21.5 下一步（便宜且决定性）：用可读回执**标定 slide**

以 `sysctl_bootid`（偏移 `0x3eeac44`，`/proc/sys/kernel/random/boot_id` 可读）为探针，
对 `slide + k*2MiB`（k = −2..+2）各打一发：

* 哪一发让 `boot_id` 变成非 UUID 的乱码 ⇒ 那一个就是正确的（slide ± k*2MiB）✓
* 5 发以内即可标定，之后 `uinput_misc.fops` 一次即成。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.4' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.4/21.5')
else:
    print('already')
