"""Append round-47: ported the upstream pipe-reclaim station, tested, negative."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

## 30. 第 47 轮：把上游的 pipe 回收站接进来（对照 GitHub 总览项目的 43499 段）

### 30.1 外部资料给出的对照

`lokey0905/rootWithoutUnlockBootloaderList` §1.7 对 43499 的描述与本机实测一致
（proxy-lock rollback、`remove_waiter()` 用错 `current`、留下 dangling
`pi_blocked_on`；Android 5.10/6.1/6.6/6.12 视 backport 而定；不是 BL 解锁）。
它点名了三个 Android 适配项目，其中 `Linuxoid-cn/CVE-2026-43499-Poc-Analysis`
自称 arm64 适配框架。

更关键的是：**工作区里就有上游 exploit 源码**
（`CyberMeowfia/IonStack/CVE-2026-43499/exploit/src/`），它的站流程和我们的顺序不同：

```
杀 mm spray → close(memfd) → sendmsg(payload skb) → 泄漏 → base
→ shape_pipe_cache() → 开 drain pipes → close(skb 两端)
→ 开 PIPE_RECLAIM pipes   ← 用 pipe_buffer 把这一页重新收回并钉住
```

也就是说上游是"**先占页、后泄漏、再用 pipe 把页钉住**"，我们是
"先泄漏、后占页、只靠 skb frag"。本轮把后两步补上做对照。

### 30.2 本轮实现（三个开关）

| 开关 | 作用 |
|---|---|
| `GLK_PIPE_STATION=1` | 关掉 reclaim 两端（**只关 socket，不销毁 base/fake_* 簿记**），再开 8 个 pipe 各写一页，尝试把刚放掉的 skb 页收回 |
| `GLK_PIPE_SRC_OFF=<hex>` | pipe 从哪里取字节；块基址在缓冲区里的偏移是 `0xE80`（`payload_delta` 为负） |
| `GLK_CRED_PAGE_OFF=<hex>` | 假 cred 放到页内其它偏移（只钉住一个 4 KiB 页时，字段必须都落在这页里） |

过程中修掉一处自己造成的 bug：最初用 `close_reclaim_sockets()` 关 socket，它连带
`heap.current.destroy()`，把 route 后面要读的 base/fake_* 全清了，导致
`payload arm mismatch` 连续重试。改成只关 `reclaim_sv[0..1]`。

### 30.3 实测

```
arm_child pc=ffffff8231940200 target=... base=ffffff8231940000
pipe station: 8/8 pages taken
prepare_kernel_page ok attempt=1 +705ms
→ 崩在 from_kuid_munged（lr: dubai_find_or_register_proc_entry_locked）
   x0 = 0x7fe7096758（用户地址），不是 marker
```

`pipe station: 8/8` 说明回收动作确实执行了；但 `base+0x200` 的 `user_ns` 仍是用户态
指针 ⇒ **pipe 拿到的不是那一页**。

### 30.4 判定

到此为止，同一判据（marker）已被下列全部尝试否定：
泄漏偏移（9 个）、settle（2）、send-early、分片几何（2）、**pipe 回收**。
"页内容归我" 这一环在我们的 harness 上始终不成立。

一个仍未验证的可能：上游回收的是 **order-0 页切片**，而我们钉住的是 32 KiB 块里的
任意一页；若块根本没有整块还给 buddy（§26 已证块里始终有活 mm），pipe 只会拿到
别处的新页。也就是说 **pipe 回收不是独立可修的一环，它仍然依赖"整块对象全释放"**。

### 30.5 结论（不变，但证据更全）

> 43499 在本机的能力上限仍是"任意指针写"。要越过它，必须先解决
> **"泄漏到的 slab 与我们要放数据的页是同一个、且整块已释放"** 这件事；
> 这是本机（5.10.43 / 镜像只读 / KernelSnitch 只给 mm_struct）的结构性缺口，
> 不是开关组合能给出来的。
>
> 想再进一步，正确的输入是 `Linuxoid-cn/CVE-2026-43499-Poc-Analysis` 与
> `x-spy/CVE-2026-43499-popsicle` 这两个 Android 适配项目的**站实现**（它们面向
> 6.12，但 slab/页的配对写法可以直接读），而不是继续在这台机器上扫参数。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
