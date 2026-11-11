p = r'E:\Kirin9000-43499\_work\py\gen_bin.py'
s = open(p, encoding='utf-8').read()

s = s.replace('("route_wait_ms", 1000)', '("route_wait_ms", 2000)')
s = s.replace('("setup_settle_us", 50000)', '("setup_settle_us", 100000)')
s = s.replace('("w2_attempts", 15)', '("w2_attempts", 2)')
s = s.replace('("enter_delay_us", 50000), ("timeout_us", 200000)',
              '("enter_delay_us", 50000), ("timeout_us", 400000)')
s = s.replace('("max_calls", 1), ("burst_calls", 1)',
              '("max_calls", 3), ("burst_calls", 1)')

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('execution timings switched to the on-device tuned set')
