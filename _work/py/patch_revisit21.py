p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 21. 第 27 轮：**确定性的干净 8 字节写成立**（关键里程碑）

### 21.1 突破口是"换入口"，不是"改形状"

`GLK_DRIVE` 让消费者用 **`futex_lock_pi`（side futex）**驱动链 ⇒ 从
**`task_blocks_on_rt_mutex`（chwalk=0）** 进入，**末尾没有 deboost**，
因此 §20.3 那个 `BUG_ON(w->lock != lock)`（伪造节点仍挂在真实树里）**不会再被触发** ✓

### 21.2 实测（同一配方，成对对照）

配方：
`GLK_CLEAN + OWNER_ZERO + RELEASE_PIPE + FAKE_TOP + ONE_CALL + NO_FALLBACK +
TASK_OWNER + ONE_SHOT + DRIVE`

| 目标 | 结果 | 含义 |
|---|---|---|
| 毒值 `R`（0xdead…） | **DIED** | 擦除 + store 确实执行 ✓ |
| 良性 `R`（页内干净窗口） | **SURVIVED** | 链干净退出 ✓ |
| `!child` 臂 + 毒值目标 | **DIED** | 任意目标写确实执行 ✓ |
| `!child` 臂 + `uinput_misc.fops` | **SURVIVED** | 链完整走完 ✓ |

⇒ **这是本项目第一次拿到"确定性、可重复、成对可控"的 8 字节任意目标写。**

### 21.3 剩下的唯一问题是目标地址

探针显示 `uinput` 行为未变（`ioctl` 仍返回 0）⇒ 写没落到
`uinput_misc.fops` 上。原因已定位：**`clean_alias`（直接映射别名）到不了普通 `.data`**
（此前 `netdev_max_backlog`/`pid_max`/`sysctl_bootid` 都因此 fault 过），
而 `profile::init_task()` 返回的是**未加 slide** 的镜像地址。

⇒ 需要一个**运行时 text base（KASLR slide）**。获取方式（参照流程 L1 的做法）：

* `perf_event_open` + `exclude_kernel=0` 采样，拿内核 IP；
* 对一次已知 syscall（如 `getpid`）采样，最低 IP 必在 `el0_svc_common`/该 syscall 内，
  与镜像偏移相减即得 slide；
* 之后所有 `TARGET_OFF` 用 `KIMAGE_TEXT_BASE + slide + off`。

harness 里没有现成的 slide 字段（`slide_*_image()` 是"镜像地址"，需要内核读才能求 slide），
所以这一步需要新写一个 perf 采样取 slide 的小模块（约 100 行）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 21. 第 27 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §21')
else:
    print('already')
