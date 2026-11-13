p = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = open(p, encoding='utf-8').read()
old = """        session.heap.init();
        support::disable_rseq_for_thread();"""
new = """        session.heap.init();
        support::disable_rseq_for_thread();
        /* P1: publish a real owner task_struct before any payload page is
         * built, otherwise the write layout falls back to init_task (idle). */
        (void) support::start_owner_witness();"""
assert old in s, 'run_setup anchor not found'
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('witness call wired into run_setup')
