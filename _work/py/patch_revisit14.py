p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 14. 第 7 轮：**写进真实内核指针槽，且不崩**（2026-11-14 04:0x）

### 14.1 判据换了：触发修好之后，"存活"= 成功

§13 里"存活"是假阴性（触发器坏了，链根本没跑）。触发器修好后语义反过来了：
一次运行里链跑了 15 个 attempt，**只要全程不 panic**，就说明
`rt_mutex_dequeue()` 擦除了我们的节点、执行了 store、并且在
`[9] if (!rt_mutex_owner(lock))` 干净返回。

### 14.2 锚点扫描（8 个，良性值，干净重启协议）

| 锚点 | 语义 | 结果 |
|---|---|---|
| `36f6aa8` | `cpuregs_kobj_type.sysfs_ops` | **SURVIVED** ✅ |
| `3ad8420` | `extensions_type.ct_group_ops` | **SURVIVED** ✅ |
| `30d9ac8` | `functions_type` | **SURVIVED** ✅ |
| `3c3fa60` | `ipc_mdev_driver.pm` | **SURVIVED** ✅ |
| `3c41150` | `chip_usb_misc_ctrl_driver.pm` | **SURVIVED** ✅ |
| `30581e8` | `bpf_map_seq_info` | **SURVIVED** ✅ |
| `3ad8470` | `extensions_name_type.ct_group_ops` | 挂 ❌ |
| `3ad84b8` | `extension_details_type.ct_item_ops` | 挂 ❌ |

⇒ **6/8 可用**。语义最好的是 `cpuregs_kobj_type.sysfs_ops`：它属于
`struct kobj_type`，只要**读一个 sysfs 属性**（uid 2000 可读）就会走
`ktype->sysfs_ops->show()`。

### 14.3 R 必须是"页尾全零"的地址

`R` 同时是写入值 + 随后 `rt_mutex_enqueue()` 走查的节点。`fake_fops` 指向
file_operations 表，`+0x08/+0x10` 是 `.llseek`/`.read` 表项 ⇒ 非零 ⇒ 走查踏进去 ⇒
panic（实测：`36f6aa8` + `fake_fops` = DIED）。

于是新增 `GLK_CLEAN_SAFE_R`：把 R 设成 `payload_base + 0xF00`（同一页里未被使用的
尾部，全零）⇒

```
anchor=36f6aa8 variant=safer -> SURVIVED
```

**这一步的意义**：链把**一个指向我们自己页面的指针**写进了
`cpuregs_kobj_type.sysfs_ops`（真实内核指针槽），并且干净退出。
这正是参照流程 L2b 的前提条件。

### 14.4 下一步

1. **触发验证**：读该 kobj 的 sysfs 属性 ⇒ 内核走 `sysfs_ops->show`；
   把 `payload_base+0xF00+0x00`（show）填成**同签名的真函数**（CFI 要求），
   就能得到一个"受控调用"；`+0x08`（store）同理；
2. 若要 kread/kwrite 台，需要把落点换成**file_operations 指针槽**
   （`.read = configfs_read` / `.write = configfs_write_bin` 同签名），
   而 6 个可用锚点里目前没有 `*_fops` 槽 ⇒ 从剩余 103 个里继续扫
   （判据同上：存活）；
3. 拿到 kread/kwrite 之后：HKIP 只写 `cap_effective` → `setuid(0)` →
   改 `cred->security` 的 SID → su 网关。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 14. 第 7 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §14')
else:
    print('already')
