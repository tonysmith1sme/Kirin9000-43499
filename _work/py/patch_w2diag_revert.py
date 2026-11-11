p = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = open(p, encoding='utf-8').read()
s = s.replace(
    'session, "W2: cred", child_task + ghostlock::profile::task_comm_off(), 2,'
    ' /* DIAG: comm landing probe */',
    'session, "W2: cred", child_task + ghostlock::profile::task_cred_off(), 2,')
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('W2 target restored to task->cred')
