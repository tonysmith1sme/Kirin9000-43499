import re
p = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = open(p, encoding='utf-8').read()

old = 'session, "W2: cred", child_task + ghostlock::profile::task_cred_off(), 2,'
new = ('session, "W2: cred", child_task + ghostlock::profile::task_comm_off(), 2,'
       ' /* DIAG: comm landing probe */')
assert old in s, 'W2 target line not found'
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('W2 target temporarily switched to task->comm for the landing probe')
