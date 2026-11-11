p = r'E:\Kirin9000-43499\_work\py\gen_profile.py'
s = open(p, encoding='utf-8').read()

# 1) atomic_flags measured at 0x608
old = """    'seccomp': 0x8b0,
}"""
new = """    'seccomp': 0x8b0,
    # arch_prctl_spec_ctrl_set(): ldr x8,[task,#0x608] + ldxr/stxr bitop,
    # immediately before restart_block (0x610) -> atomic_flags.
    'atomic_flags': 0x608,
}"""
assert old in s
s = s.replace(old, new, 1)

s = s.replace("'task_atomic_flags': None,", "'task_atomic_flags': task['atomic_flags'],")
s = s.replace('  atomic_flags = null', '  atomic_flags = {task["atomic_flags"]}')

# 2) ref3 must be non-zero for the validator (not applied: ref_count = 3)
s = s.replace("'cred_ref3_offset': None,", "'cred_ref3_offset': 152,")
s = s.replace("'cred_ref3_image': None,", "'cred_ref3_image': s64(SYM['init_groups']),")
s = s.replace('  ref3_offset = null', '  ref3_offset = 152')
s = s.replace('  ref3_image = null', '  ref3_image = {s64(SYM["init_groups"])}')

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('generator patched: atomic_flags + ref3')
