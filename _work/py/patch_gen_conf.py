p = r'E:\Kirin9000-43499\_work\py\gen_profile.py'
s = open(p, encoding='utf-8').read()

old = """route {{
  select_stack {{
    # fd_set bitmaps sit 0x30 bytes (6 words) BELOW the freed rt_mutex_waiter
    # (do_futex waiter @ S-0x1d0, core_sys_select stack_fds @ S-0x200).
    waiter_shift = -6
  }}
}}"""
new = """route {{
  select_stack {{
    # compact_waiter selects the field table whose rt_mutex_waiter layout
    # matches this 5.10 kernel (tree 0x00 / pi_tree 0x18 / task 0x30 /
    # lock 0x38); the non-compact 6.6 table would overwrite task/lock with
    # pi_right/pi_left.  global_word = shift + 2 + off/8, and the fd_set sits
    # 0x30 bytes (6 words) below the freed waiter -> shift = +4.
    waiter_shift = 4
    compact_waiter = 1
  }}
}}"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('gen_profile.py: shift=4 + compact_waiter=1')
