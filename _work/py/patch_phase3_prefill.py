#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add --phase3-prefill 0/1: with 0, phase 3 only frees push[1..28], i.e. only
the victim's own slab can still be emptied, so the post-baseline drop answers
"does the victim slab get discarded" without ambiguity."""
import io

P = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = io.open(P, encoding='utf-8').read()

# struct field
OLD1 = '    int drain_wait_ms; /* sleep between phase 2 and phase 3 so the'
NEW1 = ('    int phase3_prefill; /* 1 = phase 3 also frees the previous prefill slab */\n'
        '    int drain_wait_ms; /* sleep between phase 2 and phase 3 so the')
assert OLD1 in s
s = s.replace(OLD1, NEW1, 1)

# default
OLD2 = '    cfg.drain_wait_ms = 0;'
NEW2 = '    cfg.drain_wait_ms = 0;\n    cfg.phase3_prefill = 1;'
assert OLD2 in s
s = s.replace(OLD2, NEW2, 1)

# gate the phase-3 prefill loop
OLD3 = '''        for (int i = pn - 29; i < pn; i++)              /* phase 3 */'''
NEW3 = '''        for (int i = pn - 29; cfg->phase3_prefill && i < pn; i++) /* phase 3 */'''
assert OLD3 in s
s = s.replace(OLD3, NEW3, 1)

# CLI
OLD4 = '''        else if (!strcmp(argv[i], "--drain-wait") && i + 1 < argc)
            cfg.drain_wait_ms = atoi(argv[++i]);'''
NEW4 = OLD4 + '''
        else if (!strcmp(argv[i], "--phase3-prefill") && i + 1 < argc)
            cfg.phase3_prefill = atoi(argv[++i]);'''
assert OLD4 in s
s = s.replace(OLD4, NEW4, 1)

io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('--phase3-prefill added')
