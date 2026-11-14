import difflib

backup = open(r"_work\dev\backup_select_stack_route.cpp", encoding='utf-8', errors='replace').read().splitlines()
cur = open(r"ghostlock-app\src\core\route\select_stack_route.cpp", encoding='utf-8', errors='replace').read().splitlines()

sm = difflib.SequenceMatcher(None, cur, backup)
added = []
for tag, i1, i2, j1, j2 in sm.get_opcodes():
    if tag in ('replace', 'insert'):
        added.extend(backup[j1:j2])

keys = ('nfds', 'NFDS', 'words_per_set', 'alloca', 'pad', 'stack', 'volatile',
        'pselect', 'select(', 'delay', 'usleep', 'nanosleep', 'sched_yield',
        'retry', 'attempt')
print("interesting lines present only in the backup:", len([a for a in added if any(k in a for k in keys)]))
for a in added:
    if any(k in a for k in keys):
        print("  " + a.strip()[:150])
