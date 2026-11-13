# 接手文档（第 2 轮）—— NOP-AN00 / CVE-2026-98260

> 本文件**取代** `HANDOFF-98260.md`（第 1 轮）的 §5.2 / §5.4 / §5.5 / §5.8 / §11。
> 设备没有重启：boot_id 仍是 `415a9c82-1bf9-424a-9aaf-b0d5b50c54eb`，
> slide 仍是 **`0x2738880000`**（text `0xffffffe748880000`，
> `sysctl_bootid` = `0xffffffe74c76ac44`，已用 kallsyms.json 复核，
> `OFF_SYSCTL_BOOTID 0x3eeac44` 正确）。

---

## 0. 一句话现状

**泄漏链路已用实验证实存在**（`--demo-reuse` 稳定复现 tree corruption），
**释放原语已重新推导并修正**（不是第 1 轮写的那个），
**SLUB 侧的丢弃规则已全部量清**（本文件 §3，第一次拿到确定数值），
**跨 cache 介质已换成真正同阶的 kmalloc-256（IPv6 组播源过滤列表）**。
现在只卡在最后一环：**被丢弃的 order-1 slab 块没有回到我们喷洒所取的那条
buddy 空闲链上**（最可能是 pageblock migratetype，见 §6）。

---

## 1. 第 1 轮文档里被证伪的四条

| 第 1 轮的说法 | 实测结论 |
|---|---|
| §5.2/§5.4：原语是 `pc=0 && rb_left=0 ⇒ *(u64*)head = rb_right`，`head` 取 `ctmr->head`(node+0x20) | **错**。`cleanup_timerqueue()` 里的 `head` 是**函数入参**（`&pct->bases[i].tqhead`，真实内核地址），不是对象里的字段。`cpu_timer_dequeue()` 才用 `ctmr->head`，而它只对**活着的** k_itimer 可达（id 已从 idr 删除 / 目标线程已死，永不可达）。所以 `node+0x20` 这个字段**在可达路径上根本不读**。真正原语见 §2。 |
| §5.5：`/dev/ptmx` + write 落 **kmalloc-512** | **错**。`tty_buffer_alloc()` 是 `size=ALIGN_MASK(n,255)` → `kmalloc(0x20 + 2*size)`（`struct tty_buffer` 头是 **0x20**，不是 0x18；数据在对象 +0x20）。实测：n≤256 → `kmalloc(544)` → **kmalloc-1k**；256<n≤512 → `kmalloc(1056)` → **kmalloc-2k**。`kmalloc-512` 的增长是 `open()` 自身的噪声（对照组同样增长）。 |
| §5.5/§5.8(b)：pty 上限被吃满 | 方向对但不是主因：**kmalloc-1k 有 ~5700 个空闲对象**，4095 个 pty 根本到不了新 slab；`kmalloc-2k` 空闲 ~590 个，2k 才勉强可达。 |
| §11：先改 `wait_drain(80,3000)` + `PTMX_LEN 488` | 有效但无关大局；真正的坑是 §3/§4。 |

---

## 2. 真实写原语（源码 + 实测一致）

可达路径是 **reap**：

```
waitpid(victim) → release_task → __exit_signal
  → posix_cpu_timers_exit(tsk) → cleanup_timers(&tsk->posix_cputimers)
    → cleanup_timerqueue(&base->tqhead):
         while ((node = timerqueue_getnext(head))) {      // head->rb_leftmost
             timerqueue_del(head, node);                  // 真 head
             ctmr = container_of(node, struct cpu_timer, node);
             ctmr->head = NULL;
         }
  timerqueue_del → rb_erase_cached(node, &head->rb_root) → rb_erase():
     child = node->rb_right;  tmp = node->rb_left;
     if (!tmp)        { ... }                       // 写 root，目标不可控
     else if (!child) {                             // ★ 我们要的这一支
         tmp->__rb_parent_color = pc = node->__rb_parent_color;
         parent = __rb_parent(pc);                  // pc=0 → NULL
         __rb_change_child(node, tmp, NULL, root);  // 只写 root->rb_node
         rebalance = NULL;                          // __rb_is_black(0)==0
     }
```

⇒ 载荷只需要 **三个 qword**：

| 相对 node | 值 | 作用 |
|---|---|---|
| +0x00 `pc` | **0** | 红色 + parent NULL（不触发 `WARN_ON_ONCE`，`rb_next()` 返回 NULL，不进 `__rb_erase_color`） |
| +0x08 `rb_right` | **0** | 必须为 0 才会走上面那一支 |
| +0x10 `rb_left` | **T** | `*(u64 *)T = 0`，**T 只被写、不被解引用** |

节点偏移仍是 `k*0x118 + 0x80`（Image 复核过：`posix_cpu_timer_set` 读
`[x0,#0xa0]`=head、`[x20,#0x98]`=node.expires ⇒ node=0x80）。

> 误报风险：把 `rb_left` 填 0（第 1 轮 5 字模型的写法）会走到 `!tmp` 分支，
> **不会产生任意写**。必须 `pc=0, rb_right=0, rb_left=T`。

---

## 3. SLUB 丢弃规则（本轮实测，`tailtest` 工具）

设备 `posix_timers_cache`：objsize 280、29 objs/slab、2 pages/slab ⇒ **order-1**。
`kmalloc-256`：256/32/2 ⇒ **也是 order-1**（这是唯一能同阶命中的档位）。

实测结论（`_work/dev/tailtest <prefill> <tail> <pushers> <mode>`）：

1. **释放 < 14 个 slab 的量 ⇒ 一个 slab 都不会被丢弃。** 空 slab 会被
   `put_cpu_partial()` 冻结在 CPU 私有 partial 列表上，冻结的 slab 走
   `if (likely(!n))` 分支，**永不 discard**。
   `s->cpu_partial` 对 280B 对象是 **13 个对象**；`pobjects` 每 push 一个
   slab 只 +1（该 slab push 时的空闲数），所以要 **>13 次 slab 冻结**才触发
   drain（`__unfreeze_partials`），drain 时才把**此刻已经空**的 slab 丢弃。
2. **`tail=406`（14 slab）+ 90 pushers ⇒ 545→537（8 个 slab 归还）。**
   `tail=232`（8 slab）⇒ 545→545（0 个）。阈值行为已被两侧夹住。
3. **顺序很关键**：必须让 victim 所在 slab 在 drain 之前就已经空。
   第 1 轮"一次性释放全部 prefill"会丢掉 ~470 个 slab（但见 §6 的合并问题）。
4. 空 slab 一旦 **unfreeze 到 node partial 列表**（非冻结），后续把它清空的
   那次 free 会走 `!new.inuse && nr_partial >= min_partial` ⇒ **直接 discard**。
5. 多页 slab 的页是 `__GFP_COMP` 的（`s->allocflags |= __GFP_COMP`），
   `__free_slab()` 用 `compound_order()` 拿到 order=1，**两页都归还**（无泄漏）。
6. buddy 侧：`order==0` 走 pcp，`order>=1` 走 `__free_pages_ok` → buddy；
   `add_to_free_list()` 是 `list_add`（**LIFO，头部**）；
   `CONFIG_SHUFFLE_PAGE_ALLOCATOR` **未开**（LIFO 没被随机化）。

本文件附带的 `timer98260.c` 已按这套规则实现 free 时序（见 §5 的 phase 1/2/3）。

---

## 4. 介质：换成同阶的 IPv6 组播源过滤列表（重大改进）

搜索结论（`_work/dev/m256probe`、`ptmxland`、`xaorder`）：

| 介质 | 落地 cache | 阶 | 内容可控 | 结论 |
|---|---|---|---|---|
| **`setsockopt(IPPROTO_IPV6, MCAST_MSFILTER)`，`gf_numsrc=15`** | **kmalloc-256**（32 objs/2 pages） | **order-1** | **240 字节**（15×`in6_addr`，位于对象 +8） | ✅ **选它**（无需特权，已实测 800/800 成功） |
| `/dev/ptmx` write 512B | kmalloc-2k（16/8pages） | order-3 | 512B（对象 +0x20） | 备选，需 ~590 个对象才到新 slab |
| `/dev/ptmx` write 192B | kmalloc-1k | order-3 | 256B | ❌ 5700 空闲对象，4095 pty 上限够不到 |
| `AF_UNIX` 7872B skb | kmalloc-8k（4/8pages） | order-3 | 7872B | 几何最干净（1 对象=1 个 posix slab），但要 order-3 合并 |
| `TCP_MD5SIG` | — | — | — | ❌ EPROTONOSUPPORT |
| `IP_MSFILTER`(v4) | kmalloc-64 | order-0 | 40B | ❌ 覆盖槽位太少 |
| `fsetxattr` | — | — | 最大只有 **2048**（E2BIG） | ❌ 拿不到 order≥4 的大块 |

`ip6_mc_sf_socklist` 对象布局：`[0,8)` = `sl_max/sl_count`（内核写，值 15），
`[8,248)` = 我们的 15 个地址（**240 字节全可控**），`[248,256)` = 残留。
所以节点落在 `o = (k*0x118 + 0x80) % 256` 处时：

* `o ∈ [8,224]` ⇒ 3 个字段都在可控区（**25/29 个槽位**）
* `o ∈ {0, 232, 240, 248}` ⇒ 不可用（`pc` 被 `sl_max/sl_count` 覆盖、或字段溢出，
  其中 `o=0` 会得到 `pc = 0x0000000F0000000F` ⇒ 非空 parent ⇒ 崩溃，
  所以 **4/29 ≈ 14% 的槽位是有风险的**）

---

## 5. 本轮新增/修改的代码（`work/timer-98260/src/timer98260.c`）

* **原语修正**：`build_grid(buf, len, hdr, objsz, target)` 只写 3 个 qword
  （`pc=0 / rb_right=0 / rb_left=T`），并按介质做坐标映射
  （MSF: `hdr=8, objsz=256`；skb: `hdr=0, objsz=8192`；ptmx: `hdr=0x20, objsz=2048`）。
* **介质**：`MSF`（默认）/ `SKB=1` / `PTMX=1` 三种；MSF 走
  `msf_prepare()`（**窗口前**建 socket + JOIN，避免 filp/inode 的 order-1 分配抢块）
  + `msf_apply()`（窗口内只做 `MCAST_MSFILTER`）。
* **free 时序**（MSF 分支，`--prefill 14000 --pushers 90`）：
  * phase 1：`timer_delete(g_push[0])` —— 让 victim slab 冻结到 CPU partial
  * phase 2：**14 个间隔 116 对象（4 slab）的 58 对象块** —— 每次恰好清空 1 个
    slab、只是"擦到"它两侧的邻居（保证被清空的 slab **互不相邻**，不会在 buddy
    里合并），同时凑够 >13 次冻结触发 drain
  * phase 3：清空 victim slab（`prefill[PN-29..PN-1]` + `g_push[1..28]`），
    它的最后一次 free 走直接 discard
  * `g_push[29..89]`、`prefill[<PN-87]` **故意不释放**，作为上下两侧的 guard
* `free_prefill()` 有 `g_guarded` 保护，不会把本轮 guard 释放掉。
* `--poisonall`：**回收探测器**。整个介质对象填 `0xdead000000001000`，
  只要 victim 槽位真的被我们的对象覆盖，reap 时的 `rb_next()`/parent 解引用
  必然 fault ⇒ 设备 oops/重启。**这是"喷洒到底有没有落地"唯一可靠的判据**
  （比 boot_id oracle 强：oracle 只能看到"落地且槽位正确"）。
* `--poison`：只毒化网格以外（用于区分"落地但槽位不对"）。
* `--groom`（默认开）：`dup2(0, 8191/16383/32767)` 撑大 fdtable，制造
  order-4/5/6 的 UNMOVABLE 分配去 steal pageblock 并重标 migratetype。
* `--retake N`：喷洒后追加 N 个 posix timer 的诊断（判"块对同 cache 是否可见"）。
* `--tail` / `--msf-pre` / `--msf-slabs` / `--msf-stages` / `--msf-stage-ms` /
  `--msf-chunks`：MSF 路径的全部旋钮。

新增工具（`_work/dev/`）：`tailtest`（丢弃规则）、`m256probe`（介质落点）、
`ptmxland`（ptmx 落点 + 对照组）、`xaorder`（xattr 上限/order 探测）。

---

## 6. 现在的唯一阻塞点：丢弃后的块没回到我们取的那条链（已定性）

### 6.1 实测序列

`--msf-*` 全开 + `--poisonall`（全对象毒化，命中必 fault），单轮：

```
slab[zombie] active=16298 objs=16298 slabs=562      # cache 恰好满
window prefill[13971..13999] + push[0..28], 14 spaced chunks
stage 0  posix=562 kmalloc256=205 ...
stage 1  posix=548 ...          ← 14~15 个 slab 全部在这 20ms 内被丢弃
stage 2.. posix=548 kmalloc256 -> 257 (new 52)
reaped -- erase fired
boot_id 未变、设备未重启 → poison 从未触发 → 我们的对象从未覆盖 victim 槽位
```

去掉 chunks 只跑窗口段时，丢弃数**恰好是 1**（就是 victim 那个 slab）。

### 6.2 已排除的解释（都有数字）

| 解释 | 排除依据 |
|---|---|
| 被别的进程抢走 | **后台 slab 分配速率实测 = 0（`churn 1000 4`：−8…0 个/秒）**；而且 52~171 次连续 order-1 slab 分配 vs 15 个候选块全部错开，概率上说不通 |
| buddy 合并 | chunks 之间保留 116 对象（4 slab）间隔，清空的 slab 两侧邻居仍占用 |
| pcp | `free_the_page()` 只在 order==0 走 pcp，order-1 直接 `__free_pages_ok` → buddy |
| SLUB 页泄漏 | `s->allocflags |= __GFP_COMP`（order≠0 时），`__free_slab()` 用 `compound_order()` 拿到 1，两页都归还 |
| 从链尾插入 | `buddy_merge_likely()` 对孤立块为 false → `add_to_free_list()`（list_add，头部） |
| 异阶/合并后错阶 | 已改成**跨三阶喷洒**（kmalloc-256/512/1k，对应 1/2/4 个 slab 合并，见 §5），仍不中 |
| 要 RECLAIMABLE 档 | 唯一可用的 order-1 RECLAIMABLE 介质是 dentry 外部名（`fs/dcache.c:1727`，`__GFP_RECLAIMABLE`），但路径名不能含 `\0`，而我们的载荷**必须**有 8 个零字节（`rb_right=0` 或 `rb_left=0`）⇒ 不可用 |

### 6.3 定性结论（源码级）

根因是 **migratetype 泄漏**，不是我们漏了哪一步：

1. `can_steal_fallback()`（`mm/page_alloc.c:2606`）在本树里**没有**
   `start_mt == MIGRATE_UNMOVABLE → true` 这一条（老内核有），所以 order-1
   UNMOVABLE 请求 fallback 时 `whole_block = false`。
2. 于是 `steal_suitable_fallback()` 走到 `single_page:` 分支
   （`move_to_free_list(page, zone, current_order, start_type)`）——**只把那一块
   挪到 UNMOVABLE 链上，pageblock 的标签仍然是 MOVABLE**。
3. ⇒ `free_area[1][UNMOVABLE]` 里混着"MOVABLE 标签页块"出来的块；posix 的 slab
   很可能就是从这种块上切出来的。
4. slab 被丢弃时 `__free_one_page()` 用 `get_pfnblock_migratetype()` 取标签 ⇒
   块回到 **`free_area[1][MOVABLE]`**。
5. 而**内核里不存在 order-1 的 MOVABLE slab 分配**（所有 slab cache 都是
   UNMOVABLE/RECLAIMABLE）；匿名页是 order-0 MOVABLE，走 pcp，只有在
   `free_area[0][MOVABLE]` 恰好为空时才会向下切进 order-1 —— 实测 2 万页
   （80 MB）也没触发。

⇒ **在这台机器的当前内存状态下，被丢弃的 posix slab 页没有任何用户可达的分配
能接住。** 这不是调参能解决的，是环境/标签决定的。

### 6.4 已试过的"改标签"办法（都不行 / 没好结果）

* `dup2(0, 8191/16383/32767)` 撑 fdtable → order-4/5/6 UNMOVABLE 分配去 steal
  pageblock（`--groom 1`，默认开）：确认执行（`groom: fdtable expanded x3`），
  **无命中**。
* `--groom 2`：先用 ~77 MiB 的 order-3 skb 抽干高阶 UNMOVABLE 链，逼 fallback：
  **无命中**。
* `--drain N`：先用 posix cache 自己的 order-1 分配（N 个 timer，保留）抽干
  `free_area[1..3][UNMOVABLE]`，让真正的 prefill 下降：
  `--drain 15000` 跑通、14 个 slab 丢弃、11 个新 order-1 slab，**仍无命中**。
  （`--drain 30000` 在测试里没跑完，不作为结论。）
* 跨阶喷洒（kmalloc-256/512/1k = order-1/2/3）+ 匿名页（order-0 MOVABLE）+
  skb（order-3）+ ptmx（order-3）：**全部无命中**。

### 6.5 本轮踩到的坑（会伪装成"内核挂死"）

`msf_apply_n()` 里 `struct gf_u` 的 `gf_slist[]` 原来只有 `MSF_NUMSRC`(15) 项，
但三阶喷洒会传 `numsrc = 31 / 63` ⇒ **写 63×128 字节，栈被打穿**。
症状极其误导：`usleep()` 永久挂死（wchan = `__arm64_sys_nanosleep`，
`/proc/<pid>/syscall` = 101）、`socks=10`、`anon=4096` 之类的乱数。
已修为 `gf_slist[64]` + `GF_OPTLEN(n)`。**以后再遇到"nanosleep 不返回"，
先怀疑自己栈被踩，不要怀疑内核。**

### 6.6 结论

在**这台机器的当前内存状态**（uid 2000 / SELinux enforcing / ~420 MB 空闲 /
load 45 / 后台 slab churn ≈ 0）下，被丢弃的 posix slab 页**没有任何用户可达的
分配能接住**。这不是调参问题：只要它的 pageblock 标签不是 UNMOVABLE，它回去的
那条链就永远不会被 slab 分配读到，而 order-1 的 MOVABLE slab 分配在内核里不存在。

---


### 6.7 最终实验：MOVABLE 匿名页也接不住（2026-11-14 01:4x）

按 `__rmqueue_smallest()` 的降阶逻辑，order-0 的 MOVABLE 请求在
`free_area[0][MOVABLE]` 与 pcp 都空时，会从 `free_area[1][MOVABLE]` 的**链头**切半，
而我们的块正是 `list_add` 进链头的。于是做了三组真机实验
（`--pre-pressure` / `--spray`，payload 是干净 grid，oracle = boot_id 归零）：

| 实验 | 参数 | 结果 |
|---|---|---|
| A 先预压再丢弃 | 预压 55000 页（220 MB，当时 MemFree 仅 95 MB）+ 丢弃后 4000 页 | 14 个 slab 丢弃、无命中 |
| B 预压更足 | 预压 70000 页（280 MB，MemFree 353 MB）+ 丢弃后 9000 页 | 14 个丢弃、无命中 |
| C 不预压、丢弃后打穿 | 丢弃后一次性 **90000 页（360 MB）** | 14 个丢弃、无命中 |

实验 C 是最强的一次：90,000 次缺页必然耗尽 order-0 库存并触发数万次 order-1+ 切分，
如果块在 MOVABLE 链上，**链头一定被吃到**。

⇒ **块不在 `free_area[1][MOVABLE]`。** 结合“UNMOVABLE 的 order-1 slab 喷洒
（17–171 个新 slab）全部不中”，唯一自洽的解释是：
**这些 posix slab 生在 `MIGRATE_RECLAIMABLE` 标签的 pageblock 里**，
丢弃后回到 `free_area[1][RECLAIMABLE]`，只有 `__GFP_RECLAIMABLE` 的分配看得见。

而用户可达的 order-1 RECLAIMABLE 介质只有 dentry 外部名一类，路径名不能含 `\0`，
而我们的 payload（`pc=0 / rb_right=0`）必须有 8 个零字节 ⇒ **结构性不可用**。

**98260 的最终判定：逻辑层全通，卡在 pageblock 标签（RECLAIMABLE）上，本机不可调参解决。**


### 6.8 最后一击：把页块重标、再让 posix 长在重标块里 —— 仍然不中

前几轮的 `--groom 1` 有个结构性错误：它在**本进程**里 `dup2` 扩张 fdtable，
于是那些被整块 steal 并重标过的 order-4/5/6 页块**一直被攥着**，posix 根本拿不到。
本轮加了 `--groom 3`：在**子进程**里扩张、`_exit()` 归还，让释放的高阶块落回
`free_area[N][UNMOVABLE]`，随后的 order-1 prefill 会去切它 ⇒ posix 的 slab 应该
生在被重标成 UNMOVABLE 的页块里 ⇒ 丢弃后回到 `free_area[1][UNMOVABLE]` ⇒
kmalloc-256 喷洒应该吃到。

实测（`--groom 3`，groom2 的 100 MiB order-3 skb 也照跑：

```
groom2: 12800 queued skb objects (100 MiB) to force fallback
groom3: forked fdtable expansion, arrays released (order-4/5/6 -> UNMOVABLE lists)
window prefill[13971..13999] + push[0..28], 14 spaced chunks
stage 0..5  posix 493 -> 479（14 个 slab 丢弃）, kmalloc256 192 -> 201（9 个新 slab）
reaped -- erase fired; boot_id 未变
```

**仍然不中。** 于是把所有方向汇总：

| 尝试 | 侧 | 结果 |
|---|---|---|
| order-1 kmalloc-256/512/1k 喷洒（11–171 个新 slab） | UNMOVABLE | ✗ |
| 匿名页（最大 90,000 页 / 360 MB） | MOVABLE | ✗ |
| skb（order-3）、ptmx（order-3） | UNMOVABLE | ✗ |
| fdtable 重标（本进程攥着 / 子进程归还）、skb 抽干高阶 | UNMOVABLE | ✗ |
| dentry 外部名 | RECLAIMABLE | 结构不可用（不能含 `\0`） |

⇒ 唯一自洽的结论：这些 posix slab 页块丢弃后落在**用户态根本读不到的迁移类型**上，
最可能是 **`MIGRATE_RECLAIMABLE`** 或 **`MIGRATE_CMA`**（Kirin 手机有 CMA 堆，
slab 从 CMA 页块 steal 时标签会保留 `MIGRATE_CMA`，释放后只有 `dma_alloc_*` 能取）。

**98260 最终判定：五层逻辑（触发 / 泄漏 / 写原语 / 同阶介质 / 丢弃时序）全部实测打通，
唯一不通过的是 buddy 层的迁移类型，本机无用户态可达分配能接住。**

---

## 7. 下一步

§6 已经把能做的都做了，**不建议继续在这台机器上追 98260 的回收**。
如果以后要重开，只有两条路有意义：

1. **换环境**：在一台 pageblock 未被 MOVABLE 污染的机器/重置后的设备上重跑同一套
   harness（代码已经全备好），或者先把设备内存压到低水位再跑（提高整块 steal
   的概率）。
2. **换原语**：放弃"跨 cache 回收"，去找一条不需要页回收的 98260 变体
   （例如让泄漏的 node 落在**活着的** task 的 `posix_cputimers` 上，
   走 `cpu_timer_dequeue()` 的 `ctmr->head` 路径 —— 本轮已确认该路径存在，
   但需要 `SIGKILL` 之外的 `mmap_read_lock_killable` 中断方式，
   而 `__fatal_signal_pending()` 只认 SIGKILL，所以暂时无解）。

已经做完、不要重跑的：
* `--retake`、RECLAIMABLE 档、跨阶喷洒、匿名页、skb、ptmx、`--groom 1/2`、
  `--drain 15000`：全部试过（§6.2/§6.4），全部无命中。
* 后台 churn = 0 ⇒ "别人抢走"不是原因。
* 栈踩了会伪装成 usleep 挂死（§6.5），别再被它骗一次。

几何备用方案（等落地成功后再管）：MSF 介质覆盖 25/29 槽位，`o ∈ {0,232,240,248}`
的 4 个槽位不可控；要 100% 需要一个"对象头部 ≤8 字节且可整块控制"的 order-1
介质，或 order-3 介质（kmalloc-8k 一个对象正好等于一个 posix slab，28/29 覆盖）。

打通后的即时验证：`--target bootid` 变 `00000000-…`；随后 `--target enforcing`
（`selinux_state` 写 0）做有意义的 PoC。

---

## 8. 复现命令（本机当前状态可直接跑）

```powershell
cd E:\Kirin9000-43499
$clang="_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe"
& $clang --target=aarch64-linux-android29 -O2 -g0 -w -static -fPIE `
         -I work\timer-98260\src work\timer-98260\src\timer98260.c `
         -o _work\dev\t98260 -pthread
adb push _work\dev\t98260 /data/local/tmp/t98260
adb shell "chmod 755 /data/local/tmp/t98260"
```

```sh
# 回收探测器（命中即 fault）
./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --pushers 90 \
    --msf-pre 1400 --msf-slabs 100 --msf-stages 12 --msf-stage-ms 20 \
    --spray 6000 --poisonall --rounds 1
# 泄漏验证（不需要回收；reuse-n 必须 >= 32，8 个太小）
./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --pushers 90 \
    --demo-reuse --reuse-n 32 --rounds 1
# 丢弃规则
./tailtest 14000 406 90 tail     # 545 -> 537
./tailtest 14000 232 90 tail     # 545 -> 545
```

---

## 9. 设备操作纪律（补充）

1. 本轮所有实验都没有重启设备；`panic_on_oops` 对 uid 2000 **不可读**
   （`/proc/sys/kernel/panic_on_oops` EACCES）。`--poisonall` 触发 fault
   是"可能 panic 的"，跑之前先确认 slide/目标地址无误。
2. 复杂 shell 一律写成 `.sh` 再 `adb shell 'sh …'`（PowerShell 会吞 `$()`/`|`/引号）。
3. `--demo-reuse` 用 `--reuse-n 8` 会得到"无损坏"的假阴性；**32 才稳定复现**。
4. 每轮会**故意泄漏** ~13k 个 posix timer（guard）和 2~3 个 kmalloc-256 slab，
   多轮跑下来 cache 会变大（本轮见到 562 → 1045 slabs），这是设计使然。
