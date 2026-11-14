p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.12 第 37 轮：witness 不再报 uid —— 说明 cred 真的被换掉了

用 `GLK_CRED_FAKE`（按 `init_cred` 的真实布局写页内假 cred）跑：

```
arm_child pc=ffffff8377f49080   target=ffffff829430c520 (= task+0x820)
[route] route_done status=0 ...
（之后 witness 的 uid 行不再出现；harness 走完 15 轮后 child uid = 2000）
```

而在加入 `GLK_CRED_FAKE` 之前，同样的配置**能**打出 `witness uid=2000`。

⇒ witness 线程在拿到新 cred 之后**没能再打印**（线程死掉/挂住），
这本身就是"**`task->cred` 已被替换**"的旁证（与此前的毒值差分一致）。

### 22.13 最后一步：把假 cred 补齐

布局已确认，缺的是四个**指针字段**（镜像里 `init_cred` 的这几项在运行时才填）：

| 字段 | 建议值 | 说明 |
|---|---|---|
| `user` | 保持 0 | `getuid()` 不读；先验证再补 |
| `user_ns` | `&init_user_ns`（镜像 `0x3703510` ✓） | 只读镜像地址，仅被解引用 ✓ |
| `group_info` | `&init_groups`（镜像 `0x3704978` ✓） | 同上 |
| `security` | 页内清零区（sid 0 ⇒ kernel SID） | SELinux 放行 |

⇒ 补上这三个（`user_ns`/`group_info`/`security`）后，witness 应能正常跑出
`uid=0` 而不是消失。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.12' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.12/22.13')
else:
    print('already')
